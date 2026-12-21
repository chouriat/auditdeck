import { CryptoDigestAlgorithm, digest, randomUUID } from 'expo-crypto';
import { Directory, File, Paths, UploadType } from 'expo-file-system';

import type { EvidenceFiles, PresignedUploader } from '../lib/sync-engine';

/**
 * Photos wait for upload in the app's private cache directory: never the shared photo library,
 * and excluded from iCloud and device backups (EH-06). They are deleted once the server has
 * confirmed them. Under severe storage pressure the OS may clear this folder; the queue then
 * reports the photo as missing instead of uploading nothing.
 */
function evidenceDirectory(): Directory {
  const dir = new Directory(Paths.cache, 'evidence');
  if (!dir.exists) {
    dir.create({ intermediates: true, idempotent: true });
  }
  return dir;
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface StoredPhoto {
  readonly id: string;
  readonly uri: string;
  readonly size: number;
  readonly sha256: string;
  readonly contentType: string;
}

/** Moves a captured photo into the private evidence folder and fingerprints it. */
export async function storeCapturedPhoto(
  sourceUri: string,
  mimeType: string | null | undefined,
): Promise<StoredPhoto> {
  const id = randomUUID();
  const contentType = mimeType === 'image/png' ? 'image/png' : 'image/jpeg';
  const extension = contentType === 'image/png' ? 'png' : 'jpg';
  const source = new File(sourceUri);
  const target = new File(evidenceDirectory(), `${id}.${extension}`);
  await source.move(target);
  const bytes = await target.bytes();
  const sha256 = toHex(await digest(CryptoDigestAlgorithm.SHA256, bytes));
  return { id, uri: target.uri, size: bytes.byteLength, sha256, contentType };
}

export const evidenceFiles: EvidenceFiles = {
  async exists(uri) {
    return new File(uri).exists;
  },
  async remove(uri) {
    const file = new File(uri);
    if (file.exists) {
      file.delete();
    }
  },
};

export const uploadToPresignedUrl: PresignedUploader = async (url, headers, fileUri) => {
  const result = await new File(fileUri).upload(url, {
    httpMethod: 'PUT',
    uploadType: UploadType.BINARY_CONTENT,
    headers: { ...headers },
  });
  return result.status;
};

/** Deletes every photo still waiting in the private folder (sign-out). */
export function deleteAllPendingPhotos(): void {
  const dir = new Directory(Paths.cache, 'evidence');
  if (dir.exists) {
    dir.delete();
  }
}
