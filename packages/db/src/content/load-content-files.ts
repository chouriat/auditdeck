import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { parse } from 'yaml';

import { loadContent, type LoadedContent } from '@auditdeck/core';

export function loadContentFromDir(dir: string): LoadedContent {
  const auditProfiles = parse(readFileSync(path.join(dir, 'audit-profiles.yaml'), 'utf8'));
  const frameworks = parse(readFileSync(path.join(dir, 'frameworks.yaml'), 'utf8'));

  const templatesDir = path.join(dir, 'templates');
  const templateFiles = readdirSync(templatesDir)
    .filter((fileName) => fileName.endsWith('.yaml') || fileName.endsWith('.yml'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const templates = templateFiles.map((fileName) =>
    parse(readFileSync(path.join(templatesDir, fileName), 'utf8')),
  );

  return loadContent({
    auditProfiles,
    frameworks,
    templates,
  });
}
