#!/usr/bin/env node
/* global console, process, fetch, URL */
// Checks a live AuditDeck deployment's HTTP security headers (PLAN 7.1/7.2 verify step).
//   node scripts/check-security-headers.mjs https://audit.example.com
// Exit code 0 when the grade is A or better. The grade follows securityheaders.com's method
// (six headers: A when all are present, A+ when there are no warnings either); it is an
// approximation, so confirm with https://securityheaders.com once the site is public.

const REQUIRED = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];
const PATHS = ['/', '/sign-in', '/sign-up', '/api/v1/me'];
const GRADES = ['A+', 'A', 'B', 'C', 'D', 'E', 'F'];

function usage() {
  console.error('usage: node scripts/check-security-headers.mjs https://your-domain [--insecure]');
  process.exit(2);
}

const target = process.argv[2];
if (!target || !/^https:\/\//.test(target)) usage();
if (process.argv.includes('--insecure')) {
  // For a staging host with a private CA only. Never needed for a public site.
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
}
const origin = new URL(target).origin;

const failures = [];
const warnings = [];
const missingCounts = new Map();

function checkCsp(csp, where) {
  const directives = Object.fromEntries(
    csp
      .split(';')
      .map((d) => d.trim())
      .filter(Boolean)
      .map((d) => {
        const [name, ...values] = d.split(/\s+/);
        return [name.toLowerCase(), values];
      }),
  );
  const scriptSrc = directives['script-src'] ?? directives['default-src'] ?? [];
  if (scriptSrc.includes("'unsafe-eval'"))
    failures.push(`${where}: CSP script-src allows 'unsafe-eval'`);
  if (scriptSrc.includes("'unsafe-inline'") && !scriptSrc.some((v) => v.startsWith("'nonce-"))) {
    failures.push(`${where}: CSP script-src allows 'unsafe-inline' without a nonce`);
  }
  if (!directives['frame-ancestors']) failures.push(`${where}: CSP has no frame-ancestors`);
  if (!directives['object-src'] && !(directives['default-src'] ?? []).includes("'none'")) {
    warnings.push(`${where}: CSP has no object-src`);
  }
  if ((directives['style-src'] ?? []).includes("'unsafe-inline'")) {
    warnings.push(`${where}: CSP style-src allows 'unsafe-inline'`);
  }
}

function checkCookies(res, where) {
  for (const cookie of res.headers.getSetCookie()) {
    const name = cookie.split('=')[0];
    const lower = cookie.toLowerCase();
    if (!/;\s*secure/.test(lower)) failures.push(`${where}: cookie ${name} lacks Secure`);
    if (!/;\s*samesite=/.test(lower)) failures.push(`${where}: cookie ${name} lacks SameSite`);
    if (/session|auth/i.test(name) && !/;\s*httponly/.test(lower)) {
      failures.push(`${where}: session cookie ${name} lacks HttpOnly`);
    }
  }
}

async function checkPath(pathname) {
  const url = `${origin}${pathname}`;
  const res = await fetch(url, { redirect: 'manual' });
  const h = res.headers;
  const where = `${pathname} (${res.status})`;

  for (const name of REQUIRED) {
    if (!h.get(name)) {
      missingCounts.set(name, (missingCounts.get(name) ?? 0) + 1);
      failures.push(`${where}: missing ${name}`);
    }
  }
  const csp = h.get('content-security-policy');
  if (csp) checkCsp(csp, where);

  const hsts = h.get('strict-transport-security') ?? '';
  const maxAge = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
  if (hsts && maxAge < 31_536_000) failures.push(`${where}: HSTS max-age below one year`);
  if (hsts && !/includesubdomains/i.test(hsts))
    warnings.push(`${where}: HSTS without includeSubDomains`);

  if ((h.get('x-content-type-options') ?? 'nosniff').toLowerCase() !== 'nosniff') {
    failures.push(`${where}: X-Content-Type-Options is not nosniff`);
  }
  const xfo = (h.get('x-frame-options') ?? 'DENY').toUpperCase();
  if (xfo !== 'DENY' && xfo !== 'SAMEORIGIN') failures.push(`${where}: X-Frame-Options is ${xfo}`);
  if (h.get('x-powered-by'))
    failures.push(`${where}: X-Powered-By reveals ${h.get('x-powered-by')}`);
  if (/\d/.test(h.get('server') ?? '')) warnings.push(`${where}: Server header reveals a version`);
  const xss = h.get('x-xss-protection');
  if (xss && xss.trim() !== '0') warnings.push(`${where}: X-XSS-Protection should be absent or 0`);
  if (pathname.startsWith('/api/') && !/no-store/i.test(h.get('cache-control') ?? '')) {
    failures.push(`${where}: API response is cacheable (no Cache-Control: no-store)`);
  }
  checkCookies(res, where);
  return { pathname, status: res.status };
}

async function checkHttpRedirect() {
  const httpUrl = `http://${new URL(origin).host}/sign-in`;
  try {
    const res = await fetch(httpUrl, { redirect: 'manual' });
    const location = res.headers.get('location') ?? '';
    if (![301, 302, 307, 308].includes(res.status) || !location.startsWith('https://')) {
      failures.push(`http:// does not redirect to https:// (got ${res.status})`);
    }
  } catch {
    warnings.push(
      'http:// is not reachable (port 80 closed); HSTS preload or a redirect is recommended',
    );
  }
}

const results = [];
for (const p of PATHS) results.push(await checkPath(p));
await checkHttpRedirect();

const missingHeaders = REQUIRED.filter((name) => missingCounts.has(name)).length;
let grade = GRADES[Math.min(missingHeaders + 1, GRADES.length - 1)];
if (missingHeaders === 0 && warnings.length === 0 && failures.length === 0) grade = 'A+';
if (missingHeaders === 0 && failures.length > 0) grade = 'B';

console.log(`Security headers for ${origin}`);
for (const r of results) console.log(`  checked ${r.pathname} -> HTTP ${r.status}`);
for (const f of failures) console.log(`  FAIL ${f}`);
for (const w of warnings) console.log(`  WARN ${w}`);
console.log(`Grade: ${grade} (securityheaders.com method, approximate)`);
process.exit(grade === 'A+' || grade === 'A' ? 0 : 1);
