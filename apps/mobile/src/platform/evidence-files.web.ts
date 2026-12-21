import type { EvidenceFiles, PresignedUploader } from '../lib/sync-engine';

/** Web preview only: photo capture is a native feature. */
export interface StoredPhoto {
  readonly id: string;
  readonly uri: string;
  readonly size: number;
  readonly sha256: string;
  readonly contentType: string;
}

export async function storeCapturedPhoto(): Promise<StoredPhoto> {
  throw new Error('Photo evidence is captured in the iOS and Android apps.');
}

export const evidenceFiles: EvidenceFiles = {
  async exists() {
    return false;
  },
  async remove() {},
};

export const uploadToPresignedUrl: PresignedUploader = async () => 0;

export function deleteAllPendingPhotos(): void {}
