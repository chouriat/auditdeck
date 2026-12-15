import { type NextRequest, NextResponse } from 'next/server';

import { env } from './env';
import {
  applySecurityHeaders,
  buildContentSecurityPolicy,
  CSP_NONCE_HEADER,
  evaluateCookieCsrf,
  generateCspNonce,
  resolveS3ConnectSrcOrigins,
} from './server/security-headers';

export function proxy(request: NextRequest): NextResponse {
  const nonce = generateCspNonce();
  const csp = buildContentSecurityPolicy({
    nonce,
    nodeEnv: env.NODE_ENV,
    connectSrcOrigins: resolveS3ConnectSrcOrigins({
      s3Endpoint: env.S3_ENDPOINT,
      s3Bucket: env.S3_BUCKET,
      s3ForcePathStyle: env.S3_FORCE_PATH_STYLE,
    }),
  });

  const pathname = request.nextUrl.pathname;
  const isProtectedApiPath = pathname === '/api' || pathname.startsWith('/api/');

  if (isProtectedApiPath) {
    const csrf = evaluateCookieCsrf({
      method: request.method,
      headers: request.headers,
      appUrl: env.APP_URL,
      nodeEnv: env.NODE_ENV,
      additionalTrustedUrls: [env.BETTER_AUTH_URL],
    });

    if (!csrf.allowed) {
      const denied = NextResponse.json(
        {
          code: 'FORBIDDEN',
          message: 'Cross-origin request blocked',
          error: {
            code: 'FORBIDDEN',
            message: 'Cross-origin request blocked',
          },
        },
        { status: 403 },
      );
      denied.headers.set('Cache-Control', 'no-store');
      applySecurityHeaders(denied.headers, {
        nodeEnv: env.NODE_ENV,
        appUrl: env.APP_URL,
        csp,
      });
      return denied;
    }
  }

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set(CSP_NONCE_HEADER, nonce);
  requestHeaders.set('Content-Security-Policy', csp);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  applySecurityHeaders(response.headers, {
    nodeEnv: env.NODE_ENV,
    appUrl: env.APP_URL,
    csp,
  });

  if (pathname === '/share' || pathname.startsWith('/share/')) {
    response.headers.set('Referrer-Policy', 'no-referrer');
    response.headers.set('Cache-Control', 'no-store');
    response.headers.set('X-Robots-Tag', 'noindex, nofollow');
  }

  return response;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
