import { z } from 'zod';

/** Maximum single evidence attachment size: 25 MB (SPEC FR-33). */
export const MAX_EVIDENCE_SIZE_BYTES = 25 * 1024 * 1024;

/** Presigned PUT upload URL lifetime: 5 minutes. */
export const EVIDENCE_UPLOAD_URL_TTL_SECONDS = 300;

/** Presigned GET download URL lifetime: 60 seconds (SPEC §7.3 & PLAN 4.4). */
export const EVIDENCE_DOWNLOAD_URL_TTL_SECONDS = 60;

/** Maximum sanitized filename length stored on `Evidence.fileName`. */
export const MAX_EVIDENCE_FILENAME_LENGTH = 200;

/** Strict allowlist of permitted evidence file formats (PLAN 4.4 & FR-33). */
export const AllowedEvidenceKindValues = [
  'png',
  'jpeg',
  'webp',
  'pdf',
  'txt',
  'json',
  'har',
] as const;

export const AllowedEvidenceKindSchema = z.enum(AllowedEvidenceKindValues);
export type AllowedEvidenceKind = z.infer<typeof AllowedEvidenceKindSchema>;

export const CANONICAL_CONTENT_TYPE_BY_KIND: Readonly<Record<AllowedEvidenceKind, string>> =
  Object.freeze({
    png: 'image/png',
    jpeg: 'image/jpeg',
    webp: 'image/webp',
    pdf: 'application/pdf',
    txt: 'text/plain',
    json: 'application/json',
    har: 'application/har+json',
  });

const ACCEPTED_DECLARED_MIMES_BY_KIND: Readonly<Record<AllowedEvidenceKind, readonly string[]>> =
  Object.freeze({
    png: Object.freeze(['image/png']),
    jpeg: Object.freeze(['image/jpeg', 'image/jpg', 'image/pjpeg']),
    webp: Object.freeze(['image/webp']),
    pdf: Object.freeze(['application/pdf']),
    txt: Object.freeze(['text/plain']),
    json: Object.freeze(['application/json', 'text/json']),
    har: Object.freeze(['application/har+json', 'application/json', 'text/json', 'text/plain']),
  });

const EXTENSION_TO_EVIDENCE_KIND: Readonly<Record<string, AllowedEvidenceKind>> = Object.freeze({
  '.png': 'png',
  '.jpg': 'jpeg',
  '.jpeg': 'jpeg',
  '.webp': 'webp',
  '.pdf': 'pdf',
  '.txt': 'txt',
  '.json': 'json',
  '.har': 'har',
});

/** Browser `<input type="file" accept="...">` filter matching `AllowedEvidenceKindValues`. */
export const EVIDENCE_FILE_INPUT_ACCEPT =
  '.png,.jpg,.jpeg,.webp,.pdf,.txt,.json,.har,image/png,image/jpeg,image/webp,application/pdf,text/plain,application/json,application/har+json';

const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IHDR = new Uint8Array([0x49, 0x48, 0x44, 0x52]); // "IHDR"
const JPEG_MAGIC = new Uint8Array([0xff, 0xd8, 0xff]);
const RIFF_MAGIC = new Uint8Array([0x52, 0x49, 0x46, 0x46]); // "RIFF"
const WEBP_MAGIC = new Uint8Array([0x57, 0x45, 0x42, 0x50]); // "WEBP"
const VP8_PREFIX = new Uint8Array([0x56, 0x50, 0x38]); // "VP8"
const PDF_MAGIC = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]); // "%PDF-"

function hasBytesAt(source: Uint8Array, offset: number, expected: Uint8Array): boolean {
  if (offset < 0 || source.byteLength < offset + expected.byteLength) {
    return false;
  }
  for (let i = 0; i < expected.byteLength; i += 1) {
    if (source[offset + i] !== expected[i]) {
      return false;
    }
  }
  return true;
}

function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Strips path components and validates an uploaded evidence filename so it cannot traverse
 * paths or inject HTTP header control sequences.
 */
export function sanitizeEvidenceFileName(rawFileName: string): string | null {
  if (typeof rawFileName !== 'string') {
    return null;
  }
  const baseName = (rawFileName.split(/[\\/]/).pop() ?? '').trim();
  if (
    baseName.length === 0 ||
    baseName.length > MAX_EVIDENCE_FILENAME_LENGTH ||
    baseName === '.' ||
    baseName === '..' ||
    hasControlCharacters(baseName)
  ) {
    return null;
  }

  return baseName.replace(/"/g, "'");
}

/**
 * Converts a sanitized display filename into a strictly URL-path-safe token (`[A-Za-z0-9._-]`)
 * for S3 object keys so SigV4 canonical URI signing has zero percent-encoding ambiguity.
 */
export function toStorageSafeFileName(sanitizedFileName: string): string {
  const replaced = sanitizedFileName.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '');
  return replaced.length > 0 ? replaced : 'evidence';
}

/**
 * Formats an attachment `Content-Disposition` value for 60-second presigned GET downloads
 * (`NFR-1`, `SPEC §7.3`, `PLAN 4.4`).
 */
export function buildAttachmentContentDisposition(rawFileName: string): string {
  const sanitized = sanitizeEvidenceFileName(rawFileName) ?? 'evidence.bin';
  const asciiFallback = sanitized
    .replace(/[^\x20-\x7e]/g, '_')
    .replace(/["\\;\r\n]/g, '_')
    .trim();
  const safeAscii = asciiFallback.length > 0 ? asciiFallback : 'evidence.bin';

  if (safeAscii === sanitized) {
    return `attachment; filename="${safeAscii}"`;
  }

  const encodedUtf8 = encodeURIComponent(sanitized).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `attachment; filename="${safeAscii}"; filename*=UTF-8''${encodedUtf8}`;
}

export function formatEvidenceByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export type DeclaredEvidenceResolution =
  | {
      readonly ok: true;
      readonly kind: AllowedEvidenceKind;
      readonly canonicalContentType: string;
      readonly sanitizedFileName: string;
      readonly storageSafeFileName: string;
    }
  | {
      readonly ok: false;
      readonly field: 'fileName' | 'contentType';
      readonly message: string;
    };

/**
 * Validates the declared `(fileName, contentType)` pair against the strict 7-type allowlist
 * (`png`, `jpeg`, `webp`, `pdf`, `txt`, `json`, `har`) before issuing a presigned PUT URL
 * and again prior to magic-byte inspection at confirm time.
 */
export function resolveDeclaredEvidenceKind(
  rawFileName: string,
  rawContentType?: string | null,
): DeclaredEvidenceResolution {
  const sanitizedFileName = sanitizeEvidenceFileName(rawFileName);
  if (!sanitizedFileName) {
    return Object.freeze({
      ok: false,
      field: 'fileName',
      message: 'File name must be a valid non-empty file name up to 200 characters',
    });
  }

  const lastDot = sanitizedFileName.lastIndexOf('.');
  const ext = lastDot > 0 ? sanitizedFileName.slice(lastDot).toLowerCase() : '';
  const kind = Object.hasOwn(EXTENSION_TO_EVIDENCE_KIND, ext)
    ? EXTENSION_TO_EVIDENCE_KIND[ext]!
    : null;

  if (!kind) {
    return Object.freeze({
      ok: false,
      field: 'fileName',
      message:
        'Unsupported evidence file type. Allowed formats: png, jpeg, webp, pdf, txt, json, har.',
    });
  }

  const rawMime = typeof rawContentType === 'string' ? rawContentType.trim() : '';
  const baseMime = (rawMime.split(';')[0] ?? '').trim().toLowerCase();

  if (baseMime.length > 0 && baseMime !== 'application/octet-stream') {
    const allowedMimes = ACCEPTED_DECLARED_MIMES_BY_KIND[kind];
    if (!allowedMimes.includes(baseMime)) {
      return Object.freeze({
        ok: false,
        field: 'contentType',
        message: `Declared content type "${baseMime}" does not match "${ext}" evidence format`,
      });
    }
  }

  return Object.freeze({
    ok: true,
    kind,
    canonicalContentType: CANONICAL_CONTENT_TYPE_BY_KIND[kind],
    sanitizedFileName,
    storageSafeFileName: toStorageSafeFileName(sanitizedFileName),
  });
}

/**
 * Pure ECMAScript RFC 3629 strict UTF-8 decoder that rejects NUL/binary C0 control bytes,
 * overlong sequences, UTF-16 surrogate halves (`U+D800..U+DFFF`), and code points `> U+10FFFF`
 * without relying on Node or DOM globals (`packages/core` has `types: []`).
 */
function decodeStrictUtf8Text(bytes: Uint8Array): string | null {
  const parts: string[] = [];
  const chunk: number[] = [];
  const len = bytes.byteLength;
  let i = 0;

  while (i < len) {
    const b0 = bytes[i]!;
    let codePoint: number;

    if (b0 <= 0x7f) {
      if (b0 !== 0x09 && b0 !== 0x0a && b0 !== 0x0d && (b0 < 0x20 || b0 === 0x7f)) {
        return null;
      }
      codePoint = b0;
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= len) {
        return null;
      }
      const b1 = bytes[i + 1]!;
      if ((b1 & 0xc0) !== 0x80) {
        return null;
      }
      codePoint = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= len) {
        return null;
      }
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        return null;
      }
      if ((b0 === 0xe0 && b1 < 0xa0) || (b0 === 0xed && b1 >= 0xa0)) {
        return null;
      }
      codePoint = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= len) {
        return null;
      }
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      const b3 = bytes[i + 3]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        return null;
      }
      if ((b0 === 0xf0 && b1 < 0x90) || (b0 === 0xf4 && b1 >= 0x90)) {
        return null;
      }
      codePoint = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      i += 4;
    } else {
      return null;
    }

    chunk.push(codePoint);
    if (chunk.length >= 4096) {
      parts.push(String.fromCodePoint(...chunk));
      chunk.length = 0;
    }
  }

  if (chunk.length > 0) {
    parts.push(String.fromCodePoint(...chunk));
  }

  return parts.join('');
}

function stripUtf8Bom(text: string): string {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function isValidHarDocument(parsed: unknown): boolean {
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return false;
  }
  const record = parsed as Record<string, unknown>;
  if (!Object.hasOwn(record, 'log')) {
    return false;
  }
  const log = record.log;
  if (typeof log !== 'object' || log === null || Array.isArray(log)) {
    return false;
  }
  const logRecord = log as Record<string, unknown>;
  return (
    typeof logRecord.version === 'string' &&
    logRecord.version.trim().length > 0 &&
    Array.isArray(logRecord.entries)
  );
}

export type EvidenceContentVerificationResult =
  | {
      readonly ok: true;
      readonly kind: AllowedEvidenceKind;
      readonly canonicalContentType: string;
      readonly sanitizedFileName: string;
      readonly size: number;
    }
  | {
      readonly ok: false;
      readonly field: 'file' | 'fileName' | 'contentType' | 'size';
      readonly message: string;
    };

/**
 * Performs strict server-side size, magic-byte, and structural verification on uploaded
 * evidence bytes (`PLAN 4.4`, `FR-33`, `NFR-1`, `SPEC §7.3`).
 *
 * Guarantees that disguised payloads — such as an HTML document uploaded with a `.png`
 * filename and `image/png` Content-Type — are rejected before creating an `Evidence` row.
 */
export function verifyEvidenceMagicBytesAndContent(input: {
  readonly bytes: Uint8Array;
  readonly fileName: string;
  readonly declaredContentType?: string | null;
}): EvidenceContentVerificationResult {
  const { bytes } = input;
  if (bytes.byteLength === 0) {
    return Object.freeze({
      ok: false,
      field: 'size',
      message: 'Evidence file must not be empty',
    });
  }
  if (bytes.byteLength > MAX_EVIDENCE_SIZE_BYTES) {
    return Object.freeze({
      ok: false,
      field: 'size',
      message: `Evidence file exceeds maximum allowed size of ${MAX_EVIDENCE_SIZE_BYTES} bytes (25 MB)`,
    });
  }

  const declared = resolveDeclaredEvidenceKind(input.fileName, input.declaredContentType);
  if (!declared.ok) {
    return declared;
  }

  switch (declared.kind) {
    case 'png': {
      const isValidPng =
        bytes.byteLength >= 24 &&
        hasBytesAt(bytes, 0, PNG_MAGIC) &&
        hasBytesAt(bytes, 12, PNG_IHDR);
      if (!isValidPng) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded file failed PNG magic-byte verification (content is not a valid PNG image)',
        });
      }
      break;
    }

    case 'jpeg': {
      const isValidJpeg = bytes.byteLength >= 4 && hasBytesAt(bytes, 0, JPEG_MAGIC);
      if (!isValidJpeg) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded file failed JPEG magic-byte verification (content is not a valid JPEG image)',
        });
      }
      break;
    }

    case 'webp': {
      const chunkFourthByte = bytes.byteLength >= 16 ? bytes[15] : undefined;
      const isValidWebp =
        bytes.byteLength >= 16 &&
        hasBytesAt(bytes, 0, RIFF_MAGIC) &&
        hasBytesAt(bytes, 8, WEBP_MAGIC) &&
        hasBytesAt(bytes, 12, VP8_PREFIX) &&
        (chunkFourthByte === 0x20 || chunkFourthByte === 0x4c || chunkFourthByte === 0x58);
      if (!isValidWebp) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded file failed WebP magic-byte verification (content is not a valid RIFF/WEBP image)',
        });
      }
      break;
    }

    case 'pdf': {
      const isValidPdf = bytes.byteLength >= 8 && hasBytesAt(bytes, 0, PDF_MAGIC);
      if (!isValidPdf) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded file failed PDF magic-byte verification (content must begin with %PDF-)',
        });
      }
      break;
    }

    case 'txt': {
      if (
        hasBytesAt(bytes, 0, PDF_MAGIC) ||
        (hasBytesAt(bytes, 0, RIFF_MAGIC) && hasBytesAt(bytes, 8, WEBP_MAGIC))
      ) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded file contains binary document/image magic bytes rather than plain text',
        });
      }
      const decoded = decodeStrictUtf8Text(bytes);
      if (decoded === null) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded TXT evidence failed UTF-8 text verification (contains binary or invalid UTF-8 bytes)',
        });
      }
      break;
    }

    case 'json': {
      const decoded = decodeStrictUtf8Text(bytes);
      if (decoded === null) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message: 'Uploaded JSON evidence is not valid UTF-8 text',
        });
      }
      try {
        JSON.parse(stripUtf8Bom(decoded));
      } catch {
        return Object.freeze({
          ok: false,
          field: 'file',
          message: 'Uploaded JSON evidence failed JSON syntax verification',
        });
      }
      break;
    }

    case 'har': {
      const decoded = decodeStrictUtf8Text(bytes);
      if (decoded === null) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message: 'Uploaded HAR evidence is not valid UTF-8 text',
        });
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(stripUtf8Bom(decoded));
      } catch {
        return Object.freeze({
          ok: false,
          field: 'file',
          message: 'Uploaded HAR evidence is not valid JSON',
        });
      }
      if (!isValidHarDocument(parsed)) {
        return Object.freeze({
          ok: false,
          field: 'file',
          message:
            'Uploaded HAR evidence must contain a valid HTTP Archive "log" object with "version" and "entries"',
        });
      }
      break;
    }

    default: {
      const exhaustive: never = declared.kind;
      throw new RangeError(`Unhandled evidence kind: ${String(exhaustive)}`);
    }
  }

  return Object.freeze({
    ok: true,
    kind: declared.kind,
    canonicalContentType: declared.canonicalContentType,
    sanitizedFileName: declared.sanitizedFileName,
    size: bytes.byteLength,
  });
}
