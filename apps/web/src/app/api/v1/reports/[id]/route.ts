import { z } from 'zod';

import { BadRequestError } from '../../../../../server/errors';
import { handler } from '../../../../../server/handler';
import {
  downloadReportMarkdownForOrg,
  downloadReportPdfForOrg,
  getReportSnapshotJsonForOrg,
} from '../../../../../server/services/reports';

type ReportRouteParams = { readonly id: string };

const ReportFormatQuerySchema = z.strictObject({
  format: z.enum(['md', 'pdf', 'json']).optional(),
});

function parseReportIdAndFormat(
  rawIdParam: string,
  queryFormat?: 'md' | 'pdf' | 'json',
): {
  readonly reportId: string;
  readonly format: 'md' | 'pdf' | 'json';
} {
  const trimmed = rawIdParam.trim();
  if (trimmed.endsWith('.md')) {
    const reportId = trimmed.slice(0, -'.md'.length).trim();
    if (reportId.length === 0) {
      throw new BadRequestError('Invalid report ID');
    }
    return { reportId, format: 'md' };
  }
  if (trimmed.endsWith('.pdf')) {
    const reportId = trimmed.slice(0, -'.pdf'.length).trim();
    if (reportId.length === 0) {
      throw new BadRequestError('Invalid report ID');
    }
    return { reportId, format: 'pdf' };
  }
  if (trimmed.length === 0) {
    throw new BadRequestError('Invalid report ID');
  }
  return {
    reportId: trimmed,
    format: queryFormat ?? 'json',
  };
}

export const GET = handler<typeof ReportFormatQuerySchema, 'required', ReportRouteParams>(
  {
    input: ReportFormatQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    const { reportId, format } = parseReportIdAndFormat(params.id, input.format);

    if (format === 'md') {
      const downloaded = await downloadReportMarkdownForOrg({
        orgId,
        reportId,
        actorRole: role,
        actorUserId: userId,
      });

      return new Response(downloaded.markdown, {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `attachment; filename="${downloaded.fileName}"`,
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    if (format === 'pdf') {
      const downloaded = await downloadReportPdfForOrg({
        orgId,
        reportId,
        actorRole: role,
        actorUserId: userId,
      });

      const body = new Uint8Array(downloaded.pdfBytes);
      return new Response(body, {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `attachment; filename="${downloaded.fileName}"`,
          'Content-Length': String(body.byteLength),
          'X-Content-Type-Options': 'nosniff',
        },
      });
    }

    return getReportSnapshotJsonForOrg({
      orgId,
      reportId,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
