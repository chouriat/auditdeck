import { type ScanRunKind } from '@auditdeck/core';

import { naabuTool } from './naabu.js';
import { nucleiTool } from './nuclei.js';
import { type ScanTool } from './tool.js';
import { zapActiveTool, zapPassiveTool } from './zap.js';

export const SCAN_TOOLS: Partial<Readonly<Record<ScanRunKind, ScanTool>>> = {
  KNOWN_VULNERABILITIES: nucleiTool,
  WEBSITE_PASSIVE: zapPassiveTool,
  WEBSITE_ACTIVE: zapActiveTool,
  OPEN_PORTS: naabuTool,
};
