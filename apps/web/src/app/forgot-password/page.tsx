import { AuthShell } from '../../components/auth/AuthShell';
import { ForgotPasswordForm } from '../../components/auth/ForgotPasswordForm';
import { env } from '../../env';

export default function ForgotPasswordPage() {
  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Reset your password"
      description="Enter your email address to receive a single-use reset link valid for 30 minutes."
    >
      <ForgotPasswordForm />
    </AuthShell>
  );
}
