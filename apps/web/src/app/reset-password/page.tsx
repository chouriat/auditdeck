import { AuthShell } from '../../components/auth/AuthShell';
import { ResetPasswordForm } from '../../components/auth/ResetPasswordForm';
import { env } from '../../env';

export interface ResetPasswordPageProps {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}

function firstQueryParam(value: string | string[] | undefined): string | null {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(value) && typeof value[0] === 'string') {
    const trimmed = value[0].trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

export default async function ResetPasswordPage({ searchParams }: ResetPasswordPageProps) {
  const resolved = await searchParams;
  const token = firstQueryParam(resolved['token']);
  const tokenError = firstQueryParam(resolved['error']);

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Choose a new password"
      description="Set a strong password of at least 12 characters for your account."
    >
      <ResetPasswordForm token={token} tokenError={tokenError} />
    </AuthShell>
  );
}
