import 'server-only';

import nodemailer, { type Transporter } from 'nodemailer';

import { env } from '../env';

export interface TransactionalEmail {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

export interface EmailSender {
  send(message: TransactionalEmail): Promise<void>;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export class NodemailerSmtpEmailSender implements EmailSender {
  private transporter: Transporter | null = null;

  private getTransporter(): Transporter {
    if (this.transporter !== null) {
      return this.transporter;
    }

    const hasCredentials = Boolean(env.SMTP_USER && env.SMTP_PASSWORD);
    this.transporter = nodemailer.createTransport({
      host: env.SMTP_HOST,
      port: env.SMTP_PORT,
      secure: env.SMTP_PORT === 465,
      ...(hasCredentials
        ? {
            auth: {
              user: env.SMTP_USER!,
              pass: env.SMTP_PASSWORD!,
            },
          }
        : {}),
    });
    return this.transporter;
  }

  public async send(message: TransactionalEmail): Promise<void> {
    try {
      await this.getTransporter().sendMail({
        from: env.EMAIL_FROM,
        to: message.to,
        subject: message.subject,
        text: message.text,
        html: message.html,
        signal: AbortSignal.timeout(10_000),
      });
    } catch (err) {
      // Never log recipient addresses, reset URLs, or tokens (HANDOFF §4).
      // In production, surface transport failures; in local/test without Mailpit running,
      // avoid breaking enumeration-safe password-reset responses.
      if (env.NODE_ENV === 'production') {
        throw new Error('Failed to send transactional email', { cause: err });
      }
    }
  }
}

export function buildPasswordResetEmail(input: {
  readonly appName: string;
  readonly recipientEmail: string;
  readonly recipientName: string;
  readonly resetUrl: string;
  readonly expiresInMinutes: number;
}): TransactionalEmail {
  const safeAppName = escapeHtml(input.appName);
  const safeRecipientName = escapeHtml(input.recipientName.trim() || 'there');
  const safeResetUrl = escapeHtml(input.resetUrl);

  const subject = `Reset your ${input.appName} password`;
  const text = [
    `Hello ${input.recipientName.trim() || 'there'},`,
    '',
    `We received a request to reset your ${input.appName} password.`,
    `Use the single-use link below within ${input.expiresInMinutes} minutes:`,
    '',
    input.resetUrl,
    '',
    'If you did not request a password reset, you can safely ignore this email.',
  ].join('\n');

  const html = [
    `<p>Hello ${safeRecipientName},</p>`,
    `<p>We received a request to reset your <strong>${safeAppName}</strong> password.</p>`,
    `<p>This single-use link expires in <strong>${input.expiresInMinutes} minutes</strong>:</p>`,
    `<p><a href="${safeResetUrl}">Reset password</a></p>`,
    '<p>If you did not request a password reset, you can safely ignore this email.</p>',
  ].join('');

  return {
    to: input.recipientEmail,
    subject,
    text,
    html,
  };
}

export function buildOrganizationInviteEmail(input: {
  readonly appName: string;
  readonly recipientEmail: string;
  readonly organizationName: string;
  readonly inviterName: string;
  readonly roleLabel: string;
  readonly acceptUrl: string;
  readonly expiresInDays: number;
}): TransactionalEmail {
  const safeAppName = escapeHtml(input.appName);
  const safeOrgName = escapeHtml(input.organizationName.trim() || 'an organization');
  const safeInviterName = escapeHtml(input.inviterName.trim() || 'A team owner');
  const safeRoleLabel = escapeHtml(input.roleLabel);
  const safeAcceptUrl = escapeHtml(input.acceptUrl);

  const subject = `Invitation to join ${input.organizationName.trim()} on ${input.appName}`;
  const text = [
    `Hello,`,
    '',
    `${input.inviterName.trim() || 'A team owner'} invited you to join "${input.organizationName.trim()}" on ${input.appName} as ${input.roleLabel}.`,
    `This invitation expires in ${input.expiresInDays} days.`,
    '',
    'Open the link below to accept your invitation:',
    input.acceptUrl,
    '',
    'If you were not expecting this invitation, you can safely ignore this email.',
  ].join('\n');

  const html = [
    '<p>Hello,</p>',
    `<p><strong>${safeInviterName}</strong> invited you to join <strong>${safeOrgName}</strong> on <strong>${safeAppName}</strong> with the role <strong>${safeRoleLabel}</strong>.</p>`,
    `<p>This invitation expires in <strong>${input.expiresInDays} days</strong>:</p>`,
    `<p><a href="${safeAcceptUrl}">Accept invitation</a></p>`,
    '<p>If you were not expecting this invitation, you can safely ignore this email.</p>',
  ].join('');

  return {
    to: input.recipientEmail,
    subject,
    text,
    html,
  };
}

export function buildAuditResponderInviteEmail(input: {
  readonly appName: string;
  readonly recipientEmail: string;
  readonly organizationName: string;
  readonly auditTitle: string;
  readonly inviterName: string;
  readonly acceptUrl: string;
  readonly expiresInDays: number;
}): TransactionalEmail {
  const safeAppName = escapeHtml(input.appName);
  const safeOrgName = escapeHtml(input.organizationName.trim() || 'an organization');
  const safeAuditTitle = escapeHtml(input.auditTitle.trim() || 'an audit');
  const safeInviterName = escapeHtml(input.inviterName.trim() || 'An audit lead');
  const safeAcceptUrl = escapeHtml(input.acceptUrl);

  const subject = `Evidence request invitation for "${input.auditTitle.trim()}" on ${input.appName}`;
  const text = [
    'Hello,',
    '',
    `${input.inviterName.trim() || 'An audit lead'} from "${input.organizationName.trim()}" invited you as an Auditee Responder for the audit "${input.auditTitle.trim()}" on ${input.appName}.`,
    `This invitation expires in ${input.expiresInDays} days.`,
    '',
    'Open the link below to accept your audit-scoped invitation and access the Responder Portal:',
    input.acceptUrl,
    '',
    'If you were not expecting this invitation, you can safely ignore this email.',
  ].join('\n');

  const html = [
    '<p>Hello,</p>',
    `<p><strong>${safeInviterName}</strong> from <strong>${safeOrgName}</strong> invited you as an <strong>Auditee Responder</strong> for the audit <strong>${safeAuditTitle}</strong> on <strong>${safeAppName}</strong>.</p>`,
    `<p>This invitation expires in <strong>${input.expiresInDays} days</strong>:</p>`,
    `<p><a href="${safeAcceptUrl}">Accept responder invitation</a></p>`,
    '<p>If you were not expecting this invitation, you can safely ignore this email.</p>',
  ].join('');

  return {
    to: input.recipientEmail,
    subject,
    text,
    html,
  };
}

let activeEmailSender: EmailSender | null = null;

export function getEmailSender(): EmailSender {
  if (activeEmailSender === null) {
    activeEmailSender = new NodemailerSmtpEmailSender();
  }
  return activeEmailSender;
}

export function setEmailSenderForTesting(sender: EmailSender | null): void {
  activeEmailSender = sender;
}
