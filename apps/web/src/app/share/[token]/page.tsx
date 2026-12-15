import { notFound } from 'next/navigation';

import { PublicSharedReportClient } from '../../../components/portal/PublicSharedReportClient';
import { env } from '../../../env';
import { resolvePublicShareLinkReportOrNull } from '../../../server/services/share-links';

export const dynamic = 'force-dynamic';

export interface PublicSharePageProps {
  readonly params: Promise<{ readonly token: string }>;
}

export default async function PublicSharePage({ params }: PublicSharePageProps) {
  const { token } = await params;
  const sharedReport = await resolvePublicShareLinkReportOrNull(token);

  if (!sharedReport) {
    notFound();
  }

  return <PublicSharedReportClient appName={env.APP_NAME} sharedReport={sharedReport} />;
}
