import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DEFAULT_MAX_LOCKFILE_BYTES } from './lockfileParsers';
import type { ActionInputs, ActionOutputs, LicenseFinding, SbomFormat, ScanResult } from './types';

export const MAX_ERROR_ANNOTATIONS = 50;
export const MAX_WARNING_ANNOTATIONS = 25;
export const MAX_SUMMARY_DENIED_ROWS = 50;
export const MAX_SUMMARY_WARN_ROWS = 25;

export const UPGRADE_FOOTER =
  '<sub>Need org-wide policy enforcement, PR comment waivers (<code>/licenseguard allow</code>), hardcoded secret blocking, and automated SOC2 / SBOM compliance APIs? Upgrade to the <a href="https://licenseguard.inoetic.com/?utm_source=github-action&amp;utm_medium=job-summary">LicenseGuard GitHub App</a> by <a href="https://inoetic.com/trust/">Inoetic</a>.</sub>';

export const DENIED_TIP_LINE =
  '> **Tip:** Need temporary audited PR exceptions (`/licenseguard allow <pkg> --expires YYYY-MM-DD`) or a starter `.licenseguard.yml`? [Get the free policy template & GitHub App updates](https://licenseguard.inoetic.com/?utm_source=github-action&utm_medium=denied-tip#waitlist).';

export function getRawInput(
  name: string,
  env: NodeJS.ProcessEnv = process.env
): string | undefined {
  const key = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const value = env[key];
  if (value === undefined) return undefined;
  return value.trim();
}

export function parseBooleanInput(raw: string | undefined, defaultValue: boolean, name: string): boolean {
  if (raw === undefined || raw === '') return defaultValue;
  const lower = raw.toLowerCase();
  if (lower === 'true' || lower === '1' || lower === 'yes') return true;
  if (lower === 'false' || lower === '0' || lower === 'no') return false;
  throw new Error(`Invalid boolean value for input "${name}": "${raw}". Expected true or false.`);
}

export function parsePositiveIntInput(
  raw: string | undefined,
  defaultValue: number,
  name: string
): number {
  if (raw === undefined || raw === '') return defaultValue;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive integer for input "${name}": "${raw}".`);
  }
  return parsed;
}

export function parseSbomFormatInput(raw: string | undefined): SbomFormat {
  if (raw === undefined || raw === '') return 'cyclonedx';
  const lower = raw.toLowerCase();
  if (lower === 'cyclonedx' || lower === 'spdx' || lower === 'both' || lower === 'none') {
    return lower;
  }
  throw new Error(
    `Invalid sbom-format "${raw}". Supported values: cyclonedx, spdx, both, none.`
  );
}

export function readActionInputs(env: NodeJS.ProcessEnv = process.env): ActionInputs {
  const workingDirectory = getRawInput('working-directory', env) || '.';
  const deniedLicensesRaw = getRawInput('denied-licenses', env);
  const warnLicensesRaw = getRawInput('warn-licenses', env);
  const denyPackagesRaw = getRawInput('deny-packages', env) ?? '';
  const failOnViolation = parseBooleanInput(
    getRawInput('fail-on-violation', env),
    true,
    'fail-on-violation'
  );
  const sbomFormat = parseSbomFormatInput(getRawInput('sbom-format', env));
  const sbomOutputDir = getRawInput('sbom-output-dir', env) || 'licenseguard-sbom';
  const maxLockfileBytes = parsePositiveIntInput(
    getRawInput('max-lockfile-bytes', env),
    DEFAULT_MAX_LOCKFILE_BYTES,
    'max-lockfile-bytes'
  );

  return {
    workingDirectory,
    deniedLicensesRaw,
    warnLicensesRaw,
    denyPackagesRaw,
    failOnViolation,
    sbomFormat,
    sbomOutputDir,
    maxLockfileBytes
  };
}

export function escapeCommandData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function escapeCommandProperty(value: string): string {
  return value
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export interface AnnotationProps {
  file?: string;
  line?: number;
  title?: string;
}

export function formatWorkflowCommand(
  level: 'error' | 'warning' | 'notice',
  message: string,
  props?: AnnotationProps
): string {
  const propParts: string[] = [];
  if (props?.file) {
    propParts.push(`file=${escapeCommandProperty(props.file)}`);
  }
  if (props?.line !== undefined && props.line >= 1) {
    propParts.push(`line=${Math.floor(props.line)}`);
  }
  if (props?.title) {
    propParts.push(`title=${escapeCommandProperty(props.title)}`);
  }

  const propSegment = propParts.length > 0 ? ` ${propParts.join(',')}` : '';
  return `::${level}${propSegment}::${escapeCommandData(message)}`;
}

export function writeGitHubOutputs(
  outputs: ActionOutputs,
  env: NodeJS.ProcessEnv = process.env
): void {
  const outputFile = env.GITHUB_OUTPUT;
  if (!outputFile) return;

  const entries: Array<[string, string]> = [
    ['status', outputs.status],
    ['total-dependencies', String(outputs.totalDependencies)],
    ['denied-count', String(outputs.deniedCount)],
    ['warn-count', String(outputs.warnCount)],
    ['sbom-cyclonedx-path', outputs.sbomCycloneDxPath],
    ['sbom-spdx-path', outputs.sbomSpdxPath]
  ];

  const lines: string[] = [];
  for (const [key, value] of entries) {
    if (!value.includes('\n') && !value.includes('\r')) {
      lines.push(`${key}=${value}`);
    } else {
      const delimiter = `ghadelimiter_${crypto.randomBytes(16).toString('hex')}`;
      lines.push(`${key}<<${delimiter}${os.EOL}${value}${os.EOL}${delimiter}`);
    }
  }

  fs.appendFileSync(outputFile, `${lines.join(os.EOL)}${os.EOL}`, 'utf8');
}

export function writeGitHubStepSummary(
  markdown: string,
  env: NodeJS.ProcessEnv = process.env
): void {
  const summaryFile = env.GITHUB_STEP_SUMMARY;
  if (!summaryFile) return;

  fs.appendFileSync(summaryFile, `${markdown}${os.EOL}`, 'utf8');
}

function escapeMarkdownCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function formatDependencyLabel(finding: LicenseFinding): string {
  const dep = finding.dependency;
  const base = `\`${dep.name}@${dep.version}\``;
  return dep.transitiveVia ? `${base} (transitive via \`${dep.transitiveVia}\`)` : base;
}

export function buildJobSummaryMarkdown(params: {
  scan: ScanResult;
  outputs: ActionOutputs;
  failOnViolation: boolean;
}): string {
  const { scan, outputs, failOnViolation } = params;

  let badge: string;
  if (outputs.status === 'fail') {
    badge = scan.coverageIncomplete && scan.deniedFindings.length === 0
      ? 'FAILED (INCOMPLETE COVERAGE)'
      : failOnViolation
        ? 'FAILED'
        : 'VIOLATIONS DETECTED (NON-BLOCKING)';
  } else if (scan.warnedFindings.length > 0) {
    badge = 'PASSED (WITH WARNINGS)';
  } else {
    badge = 'PASSED';
  }

  const sbomPaths: string[] = [];
  if (outputs.sbomCycloneDxPath) sbomPaths.push(`CycloneDX 1.5 (\`${outputs.sbomCycloneDxPath}\`)`);
  if (outputs.sbomSpdxPath) sbomPaths.push(`SPDX 2.3 (\`${outputs.sbomSpdxPath}\`)`);
  const sbomSummary = sbomPaths.length > 0 ? sbomPaths.join(', ') : 'Disabled (`none`)';

  const depsBreakdown =
    scan.inventoryFindings.length > 0
      ? `${outputs.totalDependencies} (${outputs.totalDependencies - scan.inventoryFindings.length} license-evaluated, ${scan.inventoryFindings.length} SBOM inventory-only)`
      : String(outputs.totalDependencies);

  const lines: string[] = [
    `## LicenseGuard OSS License & SBOM Check — **${badge}**`,
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| **Files Scanned** | ${scan.scannedFiles.length} |`,
    `| **Dependencies Scanned** | ${depsBreakdown} |`,
    `| **Denied Violations** | ${outputs.deniedCount} |`,
    `| **Warnings** | ${outputs.warnCount} |`,
    `| **Scan Coverage** | ${scan.coverageIncomplete ? 'Incomplete (lockfile size/entry cap exceeded)' : 'Complete'} |`,
    `| **SBOMs Generated** | ${sbomSummary} |`,
    `| **Scan Duration** | ${scan.durationMs}ms (deterministic, zero LLM tokens) |`,
    ''
  ];

  if (scan.coverageIncomplete && scan.coverageWarnings.length > 0) {
    lines.push('> [!WARNING]');
    lines.push('> **Incomplete Scan Coverage:** One or more lockfiles exceeded safety bounds and could not be fully scanned:');
    for (const warning of scan.coverageWarnings) {
      lines.push(`> - ${escapeMarkdownCell(warning)}`);
    }
    lines.push('');
  }

  if (scan.inventoryFindings.length > 0) {
    const countsByFile = new Map<string, number>();
    for (const f of scan.inventoryFindings) {
      const fp = f.dependency.filePath;
      countsByFile.set(fp, (countsByFile.get(fp) ?? 0) + 1);
    }
    const fileSummaries = [...countsByFile.entries()].map(
      ([fp, count]) => `\`${fp}\` (${count} ${count === 1 ? 'package' : 'packages'})`
    );
    lines.push('> [!NOTE]');
    lines.push(
      `> **SBOM Inventory Lockfiles:** Extracted ${scan.inventoryFindings.length} dependencies from ${fileSummaries.join(', ')}. These lockfile formats do not embed SPDX license metadata, so no false \`UNKNOWN\` violations were emitted; use \`deny-packages\` to block restricted packages across all lockfiles.`
    );
    lines.push('');
  }

  if (scan.deniedFindings.length > 0) {
    lines.push('### Denied Violations');
    lines.push('| Package | Ecosystem | License | Location | Reason |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of scan.deniedFindings.slice(0, MAX_SUMMARY_DENIED_ROWS)) {
      const d = f.dependency;
      lines.push(
        `| ${formatDependencyLabel(f)} | \`${d.ecosystem}\` | \`${f.evaluation.normalizedExpression}\` | \`${d.filePath}:${d.line}\` | ${escapeMarkdownCell(f.evaluation.reason)} |`
      );
    }
    if (scan.deniedFindings.length > MAX_SUMMARY_DENIED_ROWS) {
      lines.push(
        `| _...and ${scan.deniedFindings.length - MAX_SUMMARY_DENIED_ROWS} more denied violations_ | | | | |`
      );
    }
    lines.push('');
    lines.push(DENIED_TIP_LINE);
    lines.push('');
  }

  if (scan.warnedFindings.length > 0) {
    lines.push('### Warnings (Review Recommended)');
    lines.push('| Package | Ecosystem | License | Location |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of scan.warnedFindings.slice(0, MAX_SUMMARY_WARN_ROWS)) {
      const d = f.dependency;
      lines.push(
        `| ${formatDependencyLabel(f)} | \`${d.ecosystem}\` | \`${f.evaluation.normalizedExpression}\` | \`${d.filePath}:${d.line}\` |`
      );
    }
    if (scan.warnedFindings.length > MAX_SUMMARY_WARN_ROWS) {
      lines.push(
        `| _...and ${scan.warnedFindings.length - MAX_SUMMARY_WARN_ROWS} more warnings_ | | | |`
      );
    }
    lines.push('');
  }

  if (scan.deniedFindings.length === 0 && !scan.coverageIncomplete) {
    if (scan.scannedFiles.length === 0) {
      lines.push(
        'No supported manifests or lockfiles (`package-lock.json`, `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, `poetry.lock`) were found in the target directory.'
      );
    } else {
      lines.push('No prohibited copyleft licenses or denied packages were detected.');
    }
    lines.push('');
  }

  lines.push('---');
  lines.push(UPGRADE_FOOTER);

  return lines.join('\n');
}

export function formatOutputRelativePath(absFilePath: string, workspaceRoot: string): string {
  const rel = path.relative(workspaceRoot, absFilePath);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel.replace(/\\/g, '/');
  }
  return absFilePath.replace(/\\/g, '/');
}
