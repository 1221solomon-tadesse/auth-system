import { Injectable, UnauthorizedException, BadRequestException } from '@nestjs/common';
import { UsersService } from '../users/users.service';
import { JwtService } from '@nestjs/jwt';
import { MailService } from '../mail/mail.service';
import * as bcrypt from 'bcrypt';
import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';
import { ResetPasswordDto } from './dto/reset-password.dto';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { RefreshToken } from '../users/entities/refresh-token.entity';
import { ConfigService } from '@nestjs/config';
import { randomBytes } from 'crypto';

@Injectable()
export class AuthService {
  constructor(
    private usersService: UsersService,
    private jwtService: JwtService,
    private mailService: MailService,
    private configService: ConfigService,
    @InjectRepository(RefreshToken)
    private refreshTokenRepository: Repository<RefreshToken>,
  ) {}

  async register(registerDto: RegisterDto) {
    const existingUser = await this.usersService.findByEmail(registerDto.email);
    if (existingUser) {
      throw new BadRequestException('User already exists');
    }

    const salt = await bcrypt.genSalt();
    const passwordHash = await bcrypt.hash(registerDto.password, salt);
    
    const verificationToken = randomBytes(32).toString('hex');

    const newUser = await this.usersService.create({
      email: registerDto.email,
      passwordHash,
      verificationToken,
    });

    await this.mailService.sendVerificationEmail(newUser.email, verificationToken);

    return { message: 'Registration successful. Please check your email to verify your account.' };
  }

  async verifyEmail(token: string) {
    const user = await this.usersService.findByVerificationToken(token);
    if (!user) {
      throw new BadRequestException('Invalid or expired verification token');
    }

    user.isEmailVerified = true;
    user.verificationToken = null;
    await this.usersService.save(user);

    return { message: 'Email successfully verified' };
  }

  async login(loginDto: LoginDto) {
    const user = await this.usersService.findByEmail(loginDto.email);
    if (!user) {
      throw new UnauthorizedException('Invalid credentials');
    }

    const isPasswordValid = await bcrypt.compare(loginDto.password, user.passwordHash);
    if (!isPasswordValid) {
      throw new UnauthorizedException('Invalid credentials');
    }

    if (!user.isEmailVerified) {
      throw new UnauthorizedException('Please verify your email before logging in');
    }

    return this.generateTokens(user.id, user.email);
  }

  async forgotPassword(email: string) {
    const user = await this.usersService.findByEmail(email);
    if (!user) {
      return { message: 'If an account with that email exists, a password reset link has been sent.' };
    }

    const resetToken = randomBytes(32).toString('hex');
    const tokenHash = await bcrypt.hash(resetToken, 10);
    
    user.passwordResetToken = tokenHash;
    user.passwordResetExpires = new Date(Date.now() + 3600000); // 1 hour
    await this.usersService.save(user);

    await this.mailService.sendPasswordResetEmail(user.email, resetToken);

    return { message: 'If an account with that email exists, a password reset link has been sent.' };
  }

  async resetPassword(resetPasswordDto: ResetPasswordDto) {
    const user = await this.usersService.findByEmail(resetPasswordDto.email);
    if (!user || !user.passwordResetToken || !user.passwordResetExpires) {
      throw new BadRequestException('Invalid token or email');
    }

    if (user.passwordResetExpires < new Date()) {
      throw new BadRequestException('Token has expired');
    }

    const isTokenValid = await bcrypt.compare(resetPasswordDto.token, user.passwordResetToken);
    if (!isTokenValid) {
      throw new BadRequestException('Invalid token');
    }

    const salt = await bcrypt.genSalt();
    user.passwordHash = await bcrypt.hash(resetPasswordDto.newPassword, salt);
    user.passwordResetToken = null;
    user.passwordResetExpires = null;
    
    // Revoke all existing refresh tokens for security
    await this.refreshTokenRepository.update({ userId: user.id }, { isRevoked: true });

    await this.usersService.save(user);

    return { message: 'Password has been reset successfully' };
  }

  async generateTokens(userId: string, email: string) {
    const payload = { sub: userId, email };
    
    const accessToken = this.jwtService.sign(payload, {
      secret: this.configService.get<string>('JWT_ACCESS_SECRET') || 'access_secret',
      expiresIn: '15m',
    });

    const rawTokenStr = randomBytes(40).toString('hex');
    const refreshTokenString = `${userId}.${rawTokenStr}`;
    const tokenHash = await bcrypt.hash(rawTokenStr, 10);
    
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7); // 7 days

    const refreshToken = this.refreshTokenRepository.create({
      userId,
      tokenHash,
      expiresAt,
    });
    
    await this.refreshTokenRepository.save(refreshToken);

    return {
      accessToken,
      refreshToken: refreshTokenString,
    };
  }

  async refreshTokens(oldRefreshTokenString: string) {
    if (!oldRefreshTokenString.includes('.')) {
      throw new UnauthorizedException('Invalid refresh token format');
    }

    const [userId, rawTokenStr] = oldRefreshTokenString.split('.');
    
    const userTokens = await this.refreshTokenRepository.find({
      where: { userId },
      order: { createdAt: 'DESC' },
    });

    let matchedToken: RefreshToken | null = null;
    for (const token of userTokens) {
      if (await bcrypt.compare(rawTokenStr, token.tokenHash)) {
        matchedToken = token;
        break;
      }
    }

    if (!matchedToken) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    // Reuse detection
    if (matchedToken.isRevoked) {
      // Token was already used/revoked, meaning someone is trying to reuse it!
      // Revoke ALL tokens for this user immediately
      await this.refreshTokenRepository.update({ userId }, { isRevoked: true });
      throw new UnauthorizedException('Token reuse detected. All sessions revoked. Please log in again.');
    }

    // Check expiration
    if (matchedToken.expiresAt < new Date()) {
      throw new UnauthorizedException('Refresh token has expired');
    }

    // Rotate the token
    matchedToken.isRevoked = true;
    
    const user = await this.usersService.findById(userId);
    if (!user) throw new UnauthorizedException('User not found');

    const tokens = await this.generateTokens(user.id, user.email);
    
    // Set replaced by token for tracking
    const newRawToken = tokens.refreshToken.split('.')[1];
    const newHash = await bcrypt.hash(newRawToken, 10);
    matchedToken.replacedByToken = newHash; // Roughly tracking, not strict hash matching
    
    await this.refreshTokenRepository.save(matchedToken);

    return tokens;
  }

  async logout(userId: string, refreshTokenString: string) {
    if (refreshTokenString && refreshTokenString.includes('.')) {
      const [tokenUserId, rawTokenStr] = refreshTokenString.split('.');
      if (userId === tokenUserId) {
        const userTokens = await this.refreshTokenRepository.find({ where: { userId } });
        for (const token of userTokens) {
          if (await bcrypt.compare(rawTokenStr, token.tokenHash)) {
            token.isRevoked = true;
            await this.refreshTokenRepository.save(token);
            break;
          }
        }
      }
    }
  }
}
