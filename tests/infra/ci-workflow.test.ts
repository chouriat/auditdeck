import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

interface WorkflowStep {
  name?: string;
  uses?: string;
  run?: string;
  with?: Record<string, unknown>;
  'continue-on-error'?: boolean;
}

interface WorkflowJob {
  if?: string;
  'timeout-minutes'?: number;
  permissions?: Record<string, string>;
  services?: Record<
    string,
    {
      image?: string;
    }
  >;
  steps?: WorkflowStep[];
}

interface WorkflowFile {
  permissions?: Record<string, string>;
  on?: {
    push?: { branches?: string[] };
    pull_request?: { branches?: string[] };
  };
  jobs?: Record<string, WorkflowJob>;
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('.github/workflows/ci.yml pipeline (Task 0.3)', () => {
  const raw = readFileSync(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8');
  const workflow = parse(raw) as WorkflowFile;

  it('sets workflow permissions strictly to contents: read without job-level escalation', () => {
    expect(workflow.permissions).toEqual({ contents: 'read' });
    expect(workflow.on?.push?.branches).toContain('main');
    expect(workflow.on?.pull_request?.branches).toContain('main');

    for (const [jobName, job] of Object.entries(workflow.jobs ?? {})) {
      expect(
        job.permissions,
        `Job "${jobName}" must not override workflow permissions`,
      ).toBeUndefined();
    }
  });

  it('pins every GitHub Action by a 40-character commit SHA', () => {
    const usesSteps = Object.entries(workflow.jobs ?? {}).flatMap(([jobName, job]) =>
      (job.steps ?? [])
        .filter((step): step is WorkflowStep & { uses: string } => typeof step.uses === 'string')
        .map((step) => ({ jobName, uses: step.uses })),
    );

    expect(usesSteps.length).toBeGreaterThan(0);
    for (const { jobName, uses } of usesSteps) {
      expect(
        uses,
        `Action "${uses}" in job "${jobName}" must be pinned to a 40-char commit SHA`,
      ).toMatch(/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+@[0-9a-f]{40}$/);
    }
  });

  it('runs cached pnpm install, warn-only audit, lint, typecheck, unit tests, and build', () => {
    const verifySteps = workflow.jobs?.['verify']?.steps ?? [];

    const setupNode = verifySteps.find((s) => s.uses?.startsWith('actions/setup-node@'));
    expect(setupNode?.with?.['cache']).toBe('pnpm');

    const auditStep = verifySteps.find((s) => s.run?.includes('pnpm audit --prod'));
    expect(auditStep).toBeDefined();
    expect(auditStep?.['continue-on-error']).toBe(true);

    const runCommands = verifySteps.map((s) => s.run ?? '').join('\n');
    expect(runCommands).toContain('pnpm install --frozen-lockfile');
    expect(runCommands).toContain('pnpm lint');
    expect(runCommands).toContain('pnpm typecheck');
    expect(runCommands).toContain('pnpm test');
    expect(runCommands).toContain('pnpm build');
  });

  it('runs integration tests against a Postgres 16+ service container, Playwright E2E on PRs to main, and SHA-256-verified gitleaks', () => {
    const integrationJob = workflow.jobs?.['integration'];
    expect(integrationJob?.services?.['postgres']?.image).toMatch(/^postgres:(1[6-9]|[2-9]\d)\b/);
    expect(
      (integrationJob?.steps ?? []).some((s) =>
        s.run?.includes('playwright install --with-deps chromium'),
      ),
    ).toBe(true);
    expect(
      (integrationJob?.steps ?? []).some((s) => s.run?.includes('pnpm test:integration')),
    ).toBe(true);

    const e2eJob = workflow.jobs?.['e2e'];
    expect(e2eJob?.if).toContain("github.event_name == 'pull_request'");
    expect(e2eJob?.if).toContain("github.base_ref == 'main'");
    expect((e2eJob?.steps ?? []).some((s) => s.run?.includes('pnpm db:migrate'))).toBe(true);
    expect((e2eJob?.steps ?? []).some((s) => s.run?.includes('pnpm test:e2e'))).toBe(true);

    const gitleaksSteps = workflow.jobs?.['gitleaks']?.steps ?? [];
    const gitleaksRun = gitleaksSteps.map((s) => s.run ?? '').join('\n');
    expect(gitleaksRun).toContain('sha256sum -c');
    expect(gitleaksRun).toContain('gitleaks git --verbose --redact');
  });

  it('does not persist the GITHUB_TOKEN after checkout and bounds every job with a timeout', () => {
    const jobs = Object.entries(workflow.jobs ?? {});
    expect(jobs.length).toBeGreaterThan(0);

    for (const [jobName, job] of jobs) {
      expect(job['timeout-minutes'], `${jobName} must set timeout-minutes`).toBeGreaterThan(0);

      for (const step of job.steps ?? []) {
        if (step.uses?.startsWith('actions/checkout@')) {
          expect(
            step.with?.['persist-credentials'],
            `${jobName} checkout must set persist-credentials: false`,
          ).toBe(false);
        }
      }
    }
  });
});
