import {
  AuditProfilesConfigSchema,
  FrameworkCatalogSchema,
  TemplateContentSchema,
  type AuditProfilesConfig,
  type FrameworkCatalog,
  type TemplateContent,
} from './schemas.js';

export interface RawContentFiles {
  readonly auditProfiles: unknown;
  readonly frameworks: unknown;
  readonly templates: readonly unknown[];
}

export interface LoadedContent {
  readonly auditProfiles: AuditProfilesConfig;
  readonly frameworks: FrameworkCatalog;
  readonly templates: readonly TemplateContent[];
}

export interface ContentValidationIssue {
  readonly source: string;
  readonly path: readonly PropertyKey[];
  readonly message: string;
}

export class ContentValidationError extends Error {
  public readonly issues: readonly ContentValidationIssue[];

  constructor(issues: readonly ContentValidationIssue[]) {
    const formatted = issues
      .map((issue) => {
        const pathText = issue.path.length > 0 ? ` (${issue.path.map(String).join('.')})` : '';
        return `  - [${issue.source}]${pathText}: ${issue.message}`;
      })
      .join('\n');
    super(`Content validation failed with ${issues.length} issue(s):\n${formatted}`);
    this.name = 'ContentValidationError';
    this.issues = issues;
  }
}

export function loadContent(files: RawContentFiles): LoadedContent {
  const issues: ContentValidationIssue[] = [];

  const parsedProfiles = AuditProfilesConfigSchema.safeParse(files.auditProfiles);
  if (!parsedProfiles.success) {
    for (const issue of parsedProfiles.error.issues) {
      issues.push({
        source: 'audit-profiles',
        path: issue.path,
        message: issue.message,
      });
    }
  }

  const parsedFrameworks = FrameworkCatalogSchema.safeParse(files.frameworks);
  if (!parsedFrameworks.success) {
    for (const issue of parsedFrameworks.error.issues) {
      issues.push({
        source: 'frameworks',
        path: issue.path,
        message: issue.message,
      });
    }
  }

  if (files.templates.length === 0) {
    issues.push({
      source: 'templates',
      path: [],
      message: 'At least one template is required',
    });
  }

  const validTemplates: TemplateContent[] = [];
  for (const [idx, rawTemplate] of files.templates.entries()) {
    const parsedTemplate = TemplateContentSchema.safeParse(rawTemplate);
    if (!parsedTemplate.success) {
      for (const issue of parsedTemplate.error.issues) {
        issues.push({
          source: `templates[${idx}]`,
          path: issue.path,
          message: issue.message,
        });
      }
    } else {
      validTemplates.push(parsedTemplate.data);
    }
  }

  if (issues.length > 0 || !parsedProfiles.success || !parsedFrameworks.success) {
    throw new ContentValidationError(issues);
  }

  const auditProfiles = parsedProfiles.data;
  const frameworks = parsedFrameworks.data;

  const validControlRefs = new Set<string>();
  for (const framework of frameworks.frameworks) {
    for (const control of framework.controls) {
      validControlRefs.add(`${framework.key}/${control.id}`);
    }
  }

  const seenTemplateKeys = new Set<string>();
  const seenItemKeyToTemplate = new Map<string, string>();

  for (const template of validTemplates) {
    if (seenTemplateKeys.has(template.key)) {
      issues.push({
        source: `template:${template.key}`,
        path: ['key'],
        message: `Duplicate template key "${template.key}"`,
      });
    }
    seenTemplateKeys.add(template.key);

    for (const [areaIdx, area] of template.areas.entries()) {
      for (const [itemIdx, item] of area.items.entries()) {
        const existingTemplate = seenItemKeyToTemplate.get(item.key);
        if (existingTemplate !== undefined) {
          issues.push({
            source: `template:${template.key}`,
            path: ['areas', areaIdx, 'items', itemIdx, 'key'],
            message: `Duplicate item key "${item.key}" across templates "${existingTemplate}" and "${template.key}"`,
          });
        } else {
          seenItemKeyToTemplate.set(item.key, template.key);
        }

        for (const [ctrlIdx, controlRef] of (item.controls ?? []).entries()) {
          if (!validControlRefs.has(controlRef)) {
            issues.push({
              source: `template:${template.key}`,
              path: ['areas', areaIdx, 'items', itemIdx, 'controls', ctrlIdx],
              message: `Unknown control reference "${controlRef}" on item "${item.key}"`,
            });
          }
        }
      }
    }
  }

  for (const [objIdx, objective] of auditProfiles.objectives.entries()) {
    for (const [tplIdx, suggestedKey] of objective.suggestedTemplates.entries()) {
      if (!seenTemplateKeys.has(suggestedKey)) {
        issues.push({
          source: 'audit-profiles',
          path: ['objectives', objIdx, 'suggestedTemplates', tplIdx],
          message: `Unknown suggestedTemplate "${suggestedKey}" on objective "${objective.key}"`,
        });
      }
    }
  }

  for (const [recIdx, recommendation] of auditProfiles.recommendations.entries()) {
    for (const [tplIdx, suggestedKey] of (recommendation.suggestTemplates ?? []).entries()) {
      if (!seenTemplateKeys.has(suggestedKey)) {
        issues.push({
          source: 'audit-profiles',
          path: ['recommendations', recIdx, 'suggestTemplates', tplIdx],
          message: `Unknown suggestTemplates entry "${suggestedKey}" in recommendation #${recIdx + 1}`,
        });
      }
    }
  }

  if (issues.length > 0) {
    throw new ContentValidationError(issues);
  }

  return {
    auditProfiles,
    frameworks,
    templates: validTemplates,
  };
}
