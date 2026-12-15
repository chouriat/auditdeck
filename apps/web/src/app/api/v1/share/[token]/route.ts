import { NextResponse } from 'next/server';
import { z } from 'zod';

import { ApiError, RateLimitedError } from '../../../../../server/errors';
import { handler } from '../../../../../server/handler';
import { extractClientIp, getPublicShareRateLimiter } from '../../../../../server/rate-limit';
import {
  downloadPublicShareLinkMarkdown,
  downloadPublicShareLinkPdf,
  resolvePublicShareLinkReport,
} from '../../../../../server/services/share-links';

type ShareTokenRouteParams = { readonly token: string };

const PublicShareFormatQuerySchema = z.strictObject({
  format: z.enum(['md', 'pdf', 'json']).optional(),
});

function throwShareLinkNotFound(): never {
  throw new ApiError({
    code: 'NOT_FOUND',
    status: 404,
    message: 'Share link not found',
  });
}

function parseTokenAndFormat(
  rawTokenParam: string,
  queryFormat?: 'md' | 'pdf' | 'json',
): {
  readonly token: string;
  readonly format: 'md' | 'pdf' | 'json';
} {
  const trimmed = rawTokenParam.trim();
  if (trimmed.endsWith('.md')) {
    const token = trimmed.slice(0, -'.md'.length).trim();
    if (token.length === 0) {
      throwShareLinkNotFound();
    }
    return { token, format: 'md' };
  }
  if (trimmed.endsWith('.pdf')) {
    const token = trimmed.slice(0, -'.pdf'.length).trim();
    if (token.length === 0) {
      throwShareLinkNotFound();
    }
    return { token, format: 'pdf' };
  }
  if (trimmed.length === 0) {
    throwShareLinkNotFound();
  }
  return {
    token: trimmed,
    format: queryFormat ?? 'json',
  };
}

export const GET = handler<typeof PublicShareFormatQuerySchema, 'none', ShareTokenRouteParams>(
  {
    auth: 'none',
    input: PublicShareFormatQuerySchema,
  },
  async ({ params, input, request }) => {
    const { token, format } = parseTokenAndFormat(params.token, input.format);
    const clientIp = extractClientIp(request.headers);
    const rateDecision = await getPublicShareRateLimiter().consume(
      `share:${clientIp}`,
      format === 'pdf' ? 5 : 1,
    );
    if (!rateDecision.allowed) {
      throw new RateLimitedError(
        rateDecision.retryAfterSeconds,
        'Too many share link requests. Please wait before trying again.',
      );
    }

    if (format === 'md') {
      const downloaded = await downloadPublicShareLinkMarkdown(token);
      return new Response(downloaded.markdown, {
        status: 200,
        headers: {
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `attachment; filename="${downloaded.fileName}"`,
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'X-Robots-Tag': 'noindex, nofollow',
        },
      });
    }

    if (format === 'pdf') {
      const downloaded = await downloadPublicShareLinkPdf(token);
      const body = new Uint8Array(downloaded.pdfBytes);
      return new Response(body, {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': `attachment; filename="${downloaded.fileName}"`,
          'Content-Length': String(body.byteLength),
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          'X-Robots-Tag': 'noindex, nofollow',
        },
      });
    }

    const report = await resolvePublicShareLinkReport(token);
    const response = NextResponse.json(report, { status: 200 });
    response.headers.set('Referrer-Policy', 'no-referrer');
    response.headers.set('X-Robots-Tag', 'noindex, nofollow');
    return response;
  },
);
