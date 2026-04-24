import { Injectable, Logger } from '@nestjs/common';
import * as nodemailer from 'nodemailer';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class MailService {
  private transporter: nodemailer.Transporter;
  private readonly logger = new Logger(MailService.name);

  constructor(private configService: ConfigService) {
    this.transporter = nodemailer.createTransport({
      host: this.configService.get<string>('SMTP_HOST') || 'smtp.ethereal.email',
      port: this.configService.get<number>('SMTP_PORT') || 587,
      auth: {
        user: this.configService.get<string>('SMTP_USER'),
        pass: this.configService.get<string>('SMTP_PASS'),
      },
    });
  }

  async sendVerificationEmail(email: string, token: string) {
    const url = `http://localhost:3000/auth/verify-email?token=${token}`;

    try {
      const info = await this.transporter.sendMail({
        from: '"Auth System" <noreply@example.com>',
        to: email,
        subject: 'Verify your email address',
        html: `<p>Please click the link below to verify your email address:</p><p><a href="${url}">${url}</a></p>`,
      });
      this.logger.log(`Verification email sent: ${nodemailer.getTestMessageUrl(info) || info.messageId}`);
    } catch (error) {
      this.logger.error(`Failed to send verification email to ${email}`, error);
    }
  }

  async sendPasswordResetEmail(email: string, token: string) {
    // In a real app, this would link to a frontend form.
    // For this demo, we'll just show the token so the user can use it in the API.
    try {
      const info = await this.transporter.sendMail({
        from: '"Auth System" <noreply@example.com>',
        to: email,
        subject: 'Password Reset Request',
        html: `<p>Your password reset token is: <strong>${token}</strong></p><p>Use this token to reset your password.</p>`,
      });
      this.logger.log(`Password reset email sent: ${nodemailer.getTestMessageUrl(info) || info.messageId}`);
    } catch (error) {
      this.logger.error(`Failed to send password reset email to ${email}`, error);
    }
  }
}
