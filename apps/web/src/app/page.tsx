import { APP_NAME } from '@auditdeck/core';

export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-16">
      <h1 className="text-3xl font-semibold tracking-tight">{APP_NAME}</h1>
      <p className="mt-2 text-base text-slate-600">
        Security audit workspace for websites, web APIs, and mobile applications.
      </p>
    </main>
  );
}
