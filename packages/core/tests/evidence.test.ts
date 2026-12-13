import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AllowedEvidenceKindValues,
  buildAttachmentContentDisposition,
  ConfirmEvidenceInputSchema,
  describeAuditActivityEntry,
  formatEvidenceByteSize,
  MAX_EVIDENCE_SIZE_BYTES,
  PresignEvidenceInputSchema,
  resolveDeclaredEvidenceKind,
  sanitizeEvidenceFileName,
  stripActivityMetaForensicDigests,
  toStorageSafeFileName,
  UpdateEvidenceInputSchema,
  verifyEvidenceMagicBytesAndContent,
} from '../src/index.js';

const encoder = new TextEncoder();

// Minimal valid 1x1 transparent PNG (67 bytes: 8-byte PNG signature + IHDR + IDAT + IEND)
const VALID_PNG_BYTES = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
  0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
  0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
  0x42, 0x60, 0x82,
]);

const VALID_JPEG_BYTES = new Uint8Array([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0xff, 0xd9,
]);

// RIFF (4) + size (4) + WEBP (4) + VP8L (4) + minimal bitstream (4)
const VALID_WEBP_BYTES = new Uint8Array([
  0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x4c,
  0x04, 0x00, 0x00, 0x00,
]);

const VALID_PDF_BYTES = encoder.encode('%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n');

describe('Evidence allowlist, magic-byte verification & schemas (PLAN 4.4 / FR-33 / NFR-1)', () => {
  it('accepts all 7 allowed evidence kinds when magic bytes and content match declared format', () => {
    expect(AllowedEvidenceKindValues).toEqual(['png', 'jpeg', 'webp', 'pdf', 'txt', 'json', 'har']);

    const pngResult = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_PNG_BYTES,
      fileName: 'login-headers.png',
      declaredContentType: 'image/png',
    });
    expect(pngResult).toEqual({
      ok: true,
      kind: 'png',
      canonicalContentType: 'image/png',
      sanitizedFileName: 'login-headers.png',
      size: VALID_PNG_BYTES.byteLength,
    });

    const jpegResult = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_JPEG_BYTES,
      fileName: 'rack-photo.jpg',
      declaredContentType: 'image/jpeg',
    });
    expect(jpegResult).toMatchObject({
      ok: true,
      kind: 'jpeg',
      canonicalContentType: 'image/jpeg',
    });

    const webpResult = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_WEBP_BYTES,
      fileName: 'capture.webp',
      declaredContentType: 'image/webp',
    });
    expect(webpResult).toMatchObject({
      ok: true,
      kind: 'webp',
      canonicalContentType: 'image/webp',
    });

    const pdfResult = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_PDF_BYTES,
      fileName: 'signed-authorization.pdf',
      declaredContentType: 'application/pdf',
    });
    expect(pdfResult).toMatchObject({
      ok: true,
      kind: 'pdf',
      canonicalContentType: 'application/pdf',
    });

    const txtResult = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode('HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=63072000\r\n'),
      fileName: 'curl-headers.txt',
      declaredContentType: 'text/plain; charset=utf-8',
    });
    expect(txtResult).toMatchObject({
      ok: true,
      kind: 'txt',
      canonicalContentType: 'text/plain',
    });

    const jsonResult = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode(JSON.stringify({ endpoint: '/api/v1/me', status: 200 })),
      fileName: 'probe.json',
      declaredContentType: 'application/json',
    });
    expect(jsonResult).toMatchObject({
      ok: true,
      kind: 'json',
      canonicalContentType: 'application/json',
    });

    const harResult = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode(
        JSON.stringify({
          log: {
            version: '1.2',
            creator: { name: 'DevTools', version: '1.0' },
            entries: [],
          },
        }),
      ),
      fileName: 'session-trace.har',
      // Browsers frequently leave File.type empty for .har files
      declaredContentType: '',
    });
    expect(harResult).toMatchObject({
      ok: true,
      kind: 'har',
      canonicalContentType: 'application/har+json',
    });
  });

  it('rejects an .png upload whose actual bytes are HTML, SVG, JPEG, or plain text (PLAN 4.4 Verify)', () => {
    const htmlDisguisedAsPng = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode(
        '<!DOCTYPE html><html><body><script>alert(document.cookie)</script></body></html>',
      ),
      fileName: 'screenshot.png',
      declaredContentType: 'image/png',
    });
    expect(htmlDisguisedAsPng.ok).toBe(false);
    if (!htmlDisguisedAsPng.ok) {
      expect(htmlDisguisedAsPng.field).toBe('file');
      expect(htmlDisguisedAsPng.message).toMatch(/PNG magic-byte/i);
    }

    const svgDisguisedAsPng = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'),
      fileName: 'icon.png',
      declaredContentType: 'image/png',
    });
    expect(svgDisguisedAsPng.ok).toBe(false);

    const jpegDisguisedAsPng = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_JPEG_BYTES,
      fileName: 'wrong-ext.png',
      declaredContentType: 'image/png',
    });
    expect(jpegDisguisedAsPng.ok).toBe(false);
  });

  it('rejects disallowed extensions, MIME mismatches, corrupt PDFs/JSON/HAR, binary-as-TXT, empty files, and files > 25 MB', () => {
    expect(resolveDeclaredEvidenceKind('payload.html', 'text/html').ok).toBe(false);
    expect(resolveDeclaredEvidenceKind('vector.svg', 'image/svg+xml').ok).toBe(false);
    expect(resolveDeclaredEvidenceKind('archive.zip', 'application/zip').ok).toBe(false);
    expect(resolveDeclaredEvidenceKind('screenshot.png', 'text/html').ok).toBe(false);

    // HTML+PDF polyglot where %PDF- does not start at byte 0
    const polyglotPdf = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode('<html><script>alert(1)</script></html>\n%PDF-1.7\n%%EOF'),
      fileName: 'report.pdf',
      declaredContentType: 'application/pdf',
    });
    expect(polyglotPdf.ok).toBe(false);

    // Binary PNG disguised as .txt
    const pngAsTxt = verifyEvidenceMagicBytesAndContent({
      bytes: VALID_PNG_BYTES,
      fileName: 'notes.txt',
      declaredContentType: 'text/plain',
    });
    expect(pngAsTxt.ok).toBe(false);

    // Invalid UTF-8 sequences (overlong 0xC0 0xAF, surrogate half 0xED 0xA0 0x80, truncated 0xE2 0x82)
    expect(
      verifyEvidenceMagicBytesAndContent({
        bytes: new Uint8Array([0xc0, 0xaf]),
        fileName: 'overlong.txt',
        declaredContentType: 'text/plain',
      }).ok,
    ).toBe(false);
    expect(
      verifyEvidenceMagicBytesAndContent({
        bytes: new Uint8Array([0xed, 0xa0, 0x80]),
        fileName: 'surrogate.txt',
        declaredContentType: 'text/plain',
      }).ok,
    ).toBe(false);
    expect(
      verifyEvidenceMagicBytesAndContent({
        bytes: new Uint8Array([0xe2, 0x82]),
        fileName: 'truncated.txt',
        declaredContentType: 'text/plain',
      }).ok,
    ).toBe(false);

    // Invalid JSON
    const badJson = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode('{invalid json'),
      fileName: 'broken.json',
      declaredContentType: 'application/json',
    });
    expect(badJson.ok).toBe(false);

    // JSON object that lacks HAR `log.version` & `log.entries`
    const nonHarJson = verifyEvidenceMagicBytesAndContent({
      bytes: encoder.encode(JSON.stringify({ hello: 'world' })),
      fileName: 'not-a-har.har',
      declaredContentType: 'application/json',
    });
    expect(nonHarJson.ok).toBe(false);

    // Empty 0-byte upload
    expect(
      verifyEvidenceMagicBytesAndContent({
        bytes: new Uint8Array(0),
        fileName: 'empty.txt',
        declaredContentType: 'text/plain',
      }).ok,
    ).toBe(false);

    // Oversized > 25 MB upload
    expect(
      verifyEvidenceMagicBytesAndContent({
        bytes: new Uint8Array(MAX_EVIDENCE_SIZE_BYTES + 1),
        fileName: 'huge.png',
        declaredContentType: 'image/png',
      }).ok,
    ).toBe(false);
  });

  it('sanitizes filenames, formats attachment Content-Disposition safely, and validates Zod schemas', () => {
    expect(sanitizeEvidenceFileName('../../etc/passwd')).toBe('passwd');
    expect(sanitizeEvidenceFileName('C:\\temp\\capture "1".png')).toBe("capture '1'.png");
    expect(sanitizeEvidenceFileName('bad\r\nheader.png')).toBeNull();
    expect(sanitizeEvidenceFileName('..')).toBeNull();
    expect(toStorageSafeFileName("Screenshot 2026-12-13 (1)'.png")).toBe(
      'Screenshot_2026-12-13_1_.png',
    );

    expect(buildAttachmentContentDisposition('evidence-01.png')).toBe(
      'attachment; filename="evidence-01.png"',
    );
    expect(buildAttachmentContentDisposition('résumé;evil.pdf')).toBe(
      'attachment; filename="r_sum__evil.pdf"; filename*=UTF-8\'\'r%C3%A9sum%C3%A9%3Bevil.pdf',
    );

    expect(formatEvidenceByteSize(512)).toBe('512 B');
    expect(formatEvidenceByteSize(2048)).toBe('2.0 KB');
    expect(formatEvidenceByteSize(5 * 1024 * 1024)).toBe('5.00 MB');

    const parsedPresign = PresignEvidenceInputSchema.parse({
      auditId: 'aud_123',
      auditItemId: 'item_456',
      fileName: 'proof.png',
      contentType: 'image/png',
      size: 1024,
      sha256: 'A'.repeat(64),
    });
    expect(parsedPresign.sha256).toBe('a'.repeat(64));
    expect(parsedPresign.internalOnly).toBe(false);

    expect(
      PresignEvidenceInputSchema.safeParse({
        auditId: 'aud_123',
        fileName: 'too-big.png',
        size: MAX_EVIDENCE_SIZE_BYTES + 1,
        sha256: 'a'.repeat(64),
      }).success,
    ).toBe(false);

    expect(ConfirmEvidenceInputSchema.safeParse({ uploadToken: 'tok.sig' }).success).toBe(true);
    expect(UpdateEvidenceInputSchema.safeParse({ internalOnly: true }).success).toBe(true);
  });

  it('strips forensic ipHash digests from activity metadata and formats evidence activity labels', () => {
    const cleaned = stripActivityMetaForensicDigests({
      auditId: 'aud_1',
      itemKey: 'AC-01',
      fileName: 'headers.png',
      ipHash: '0123456789abcdef',
      nested: {
        ipHash: 'fedcba9876543210',
        keepMe: true,
      },
      onlyForensic: {
        clientIpHash: '0011223344556677',
      },
    });

    expect(cleaned).toEqual({
      auditId: 'aud_1',
      itemKey: 'AC-01',
      fileName: 'headers.png',
      nested: {
        keepMe: true,
      },
    });
    expect(Object.hasOwn(cleaned, 'ipHash')).toBe(false);

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.EVIDENCE_UPLOADED,
        entityType: 'Evidence',
        actorName: 'Nora',
        meta: { fileName: 'headers.png', itemKey: 'AC-01' },
      }),
    ).toBe('Nora uploaded evidence headers.png on item AC-01');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.EVIDENCE_UPDATED,
        entityType: 'Evidence',
        actorName: 'Nora',
        meta: { fileName: 'headers.png', internalOnly: true },
      }),
    ).toBe('Nora marked evidence headers.png as internal-only');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.EVIDENCE_DOWNLOADED,
        entityType: 'Evidence',
        actorName: 'Nora',
        meta: { fileName: 'headers.png' },
      }),
    ).toBe('Nora downloaded evidence headers.png');
  });
});
