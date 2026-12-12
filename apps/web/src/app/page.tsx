import Link from 'next/link';
import { redirect } from 'next/navigation';

import { SignOutButton } from '../components/auth/SignOutButton';
import { env } from '../env';
import { getPageSession, isMfaSetupRequired } from '../server/session';

export default async function HomePage() {
  const actor = await getPageSession();
  if (actor && isMfaSetupRequired(actor)) {
    redirect('/mfa/setup');
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-16">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">{env.APP_NAME}</h1>
          <p className="mt-2 text-base text-slate-600">
            Security audit workspace for websites, web APIs, and mobile applications.
          </p>
        </div>

        {actor ? (
          <SignOutButton />
        ) : (
          <div className="flex items-center gap-3">
            <Link
              href="/sign-in"
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Sign in
            </Link>
            <Link
              href="/sign-up"
              className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Create account
            </Link>
          </div>
        )}
      </div>

      {actor ? (
        <section
          aria-label="Active workspace session"
          className="mt-8 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-xs font-medium tracking-wide text-slate-500 uppercase">
                Active organization
              </p>
              <p className="mt-1 text-lg font-semibold text-slate-900">{actor.organization.name}</p>
              <p className="mt-0.5 text-sm text-slate-600">
                Signed in as <strong>{actor.user.name}</strong> ({actor.user.email}) · Role:{' '}
                <strong>{actor.membership.role}</strong>
              </p>
            </div>

            <div className="flex flex-col items-start gap-2 sm:items-end">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-950">
                <span aria-hidden="true">{actor.user.mfaEnabled ? '✓' : '○'}</span>
                <span>{actor.user.mfaEnabled ? 'MFA enabled' : 'MFA optional'}</span>
              </span>
              <Link
                href="/mfa/setup"
                className="text-xs font-medium text-slate-700 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Manage MFA &amp; recovery codes
              </Link>
            </div>
          </div>
        </section>
      ) : null}
    </main>
  );
}
