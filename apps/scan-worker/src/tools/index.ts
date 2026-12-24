import { type ScanRunKind } from '@auditdeck/core';

import { nucleiTool } from './nuclei.js';
import { type ScanTool } from './tool.js';

export const SCAN_TOOLS: Partial<Readonly<Record<ScanRunKind, ScanTool>>> = {
  KNOWN_VULNERABILITIES: nucleiTool,
};
