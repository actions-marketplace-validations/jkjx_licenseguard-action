import fs from 'node:fs';
import path from 'node:path';
import {
  buildJobSummaryMarkdown,
  formatOutputRelativePath,
  formatWorkflowCommand,
  MAX_ERROR_ANNOTATIONS,
  MAX_WARNING_ANNOTATIONS,
  readActionInputs,
  writeGitHubOutputs,
  writeGitHubStepSummary
} from './githubActions';
import {
  buildCycloneDxSbom,
  buildSbomComponentsFromFindings,
  buildSpdxSbom
} from './sbomExporter';
import { scanDirectory } from './scanner';
import { buildActionPolicy } from './spdxPolicyEngine';
import type { ActionOutputs, ScanResult } from './types';

export interface RunActionOptions {
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  writeStdout?: (line: string) => void;
}

export interface RunActionResult {
  scan: ScanResult;
  outputs: ActionOutputs;
  summaryMarkdown: string;
  exitCode: number;
}

function resolveRepoIdentity(
  env: NodeJS.ProcessEnv,
  workingDirectory: string,
  rootName?: string
): { organization: string; repository: string } {
  const ghRepo = env.GITHUB_REPOSITORY?.trim();
  const ghOwner = env.GITHUB_REPOSITORY_OWNER?.trim();

  if (ghRepo && ghRepo.includes('/')) {
    const [ownerFromRepo] = ghRepo.split('/', 2);
    return {
      organization: ghOwner || ownerFromRepo || 'local',
      repository: ghRepo
    };
  }

  const fallbackName = rootName || path.basename(path.resolve(workingDirectory)) || 'workspace';
  return {
    organization: ghOwner || 'local',
    repository: fallbackName
  };
}

export function runAction(options?: RunActionOptions): RunActionResult {
  const env = options?.env ?? process.env;
  const cwd = path.resolve(options?.cwd ?? process.cwd());
  const log = options?.writeStdout ?? ((line: string) => process.stdout.write(`${line}\n`));

  const inputs = readActionInputs(env);
  const resolvedWorkingDir = path.resolve(cwd, inputs.workingDirectory);
  const resolvedSbomDir = path.resolve(cwd, inputs.sbomOutputDir);

  const policy = buildActionPolicy({
    deniedLicensesRaw: inputs.deniedLicensesRaw,
    warnLicensesRaw: inputs.warnLicensesRaw,
    denyPackagesRaw: inputs.denyPackagesRaw
  });

  const scan = scanDirectory({
    workingDirectory: resolvedWorkingDir,
    workspaceRoot: cwd,
    policy,
    maxLockfileBytes: inputs.maxLockfileBytes,
    ignoreDirectories: [resolvedSbomDir]
  });

  // Generate requested SBOM files
  let sbomCycloneDxPath = '';
  let sbomSpdxPath = '';

  if (inputs.sbomFormat !== 'none') {
    const { organization, repository } = resolveRepoIdentity(env, resolvedWorkingDir, scan.rootName);
    const components = buildSbomComponentsFromFindings(scan.findings, repository);
    const generatedAt = new Date().toISOString();

    fs.mkdirSync(resolvedSbomDir, { recursive: true });

    if (inputs.sbomFormat === 'cyclonedx' || inputs.sbomFormat === 'both') {
      const cdxBom = buildCycloneDxSbom({
        organization,
        repository,
        rootVersion: scan.rootVersion,
        rootLicense: scan.rootLicense,
        components,
        generatedAt,
        toolVersion: '1.1.0'
      });
      const absCdxPath = path.join(resolvedSbomDir, 'sbom.cdx.json');
      fs.writeFileSync(absCdxPath, `${JSON.stringify(cdxBom, null, 2)}\n`, 'utf8');
      sbomCycloneDxPath = formatOutputRelativePath(absCdxPath, cwd);
    }

    if (inputs.sbomFormat === 'spdx' || inputs.sbomFormat === 'both') {
      const spdxDoc = buildSpdxSbom({
        organization,
        repository,
        rootVersion: scan.rootVersion,
        rootLicense: scan.rootLicense,
        components,
        generatedAt,
        toolVersion: '1.1.0'
      });
      const absSpdxPath = path.join(resolvedSbomDir, 'sbom.spdx.json');
      fs.writeFileSync(absSpdxPath, `${JSON.stringify(spdxDoc, null, 2)}\n`, 'utf8');
      sbomSpdxPath = formatOutputRelativePath(absSpdxPath, cwd);
    }
  }

  // Emit GitHub Actions workflow annotations
  if (scan.scannedFiles.length === 0) {
    log(
      formatWorkflowCommand(
        'notice',
        `No supported manifests or lockfiles found in "${inputs.workingDirectory}".`,
        { title: 'LicenseGuard: No lockfiles found' }
      )
    );
  }

  const errorLevel = inputs.failOnViolation ? 'error' : 'warning';

  for (const warning of scan.coverageWarnings) {
    const matchingFile = scan.truncatedLockfiles.find((f) => warning.includes(f));
    log(
      formatWorkflowCommand(errorLevel, warning, {
        file: matchingFile,
        line: matchingFile ? 1 : undefined,
        title: 'Incomplete Scan Coverage'
      })
    );
  }

  for (const finding of scan.deniedFindings.slice(0, MAX_ERROR_ANNOTATIONS)) {
    const dep = finding.dependency;
    const transitiveTag = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : '';
    log(
      formatWorkflowCommand(
        errorLevel,
        `${finding.evaluation.reason} Package: ${dep.ecosystem}/${dep.name}@${dep.version}${transitiveTag}.`,
        {
          file: dep.filePath,
          line: Math.max(1, dep.line),
          title: `Denied License/Package: ${finding.evaluation.normalizedExpression} (${dep.name}@${dep.version})`
        }
      )
    );
  }
  if (scan.deniedFindings.length > MAX_ERROR_ANNOTATIONS) {
    log(
      formatWorkflowCommand(
        'notice',
        `${scan.deniedFindings.length - MAX_ERROR_ANNOTATIONS} additional denied violations omitted from annotations; see Job Summary for details.`,
        { title: 'LicenseGuard Annotations Truncated' }
      )
    );
  }

  for (const finding of scan.warnedFindings.slice(0, MAX_WARNING_ANNOTATIONS)) {
    const dep = finding.dependency;
    const transitiveTag = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : '';
    log(
      formatWorkflowCommand(
        'warning',
        `${finding.evaluation.reason} Package: ${dep.ecosystem}/${dep.name}@${dep.version}${transitiveTag}.`,
        {
          file: dep.filePath,
          line: Math.max(1, dep.line),
          title: `License Review Required: ${finding.evaluation.normalizedExpression} (${dep.name}@${dep.version})`
        }
      )
    );
  }
  if (scan.warnedFindings.length > MAX_WARNING_ANNOTATIONS) {
    log(
      formatWorkflowCommand(
        'notice',
        `${scan.warnedFindings.length - MAX_WARNING_ANNOTATIONS} additional license warnings omitted from annotations; see Job Summary for details.`,
        { title: 'LicenseGuard Warnings Truncated' }
      )
    );
  }

  const hasViolation = scan.deniedFindings.length > 0 || scan.coverageIncomplete;
  const outputs: ActionOutputs = {
    status: hasViolation ? 'fail' : 'pass',
    totalDependencies: scan.findings.length,
    deniedCount: scan.deniedFindings.length,
    warnCount: scan.warnedFindings.length,
    sbomCycloneDxPath,
    sbomSpdxPath
  };

  writeGitHubOutputs(outputs, env);

  const summaryMarkdown = buildJobSummaryMarkdown({
    scan,
    outputs,
    failOnViolation: inputs.failOnViolation
  });
  writeGitHubStepSummary(summaryMarkdown, env);

  log(
    `LicenseGuard scanned ${scan.scannedFiles.length} file(s) and ${outputs.totalDependencies} dependencies in ${scan.durationMs}ms — status=${outputs.status}, denied=${outputs.deniedCount}, warnings=${outputs.warnCount}, coverage=${scan.coverageIncomplete ? 'incomplete' : 'complete'}.`
  );
  if (sbomCycloneDxPath) {
    log(`CycloneDX 1.5 SBOM written to ${sbomCycloneDxPath}`);
  }
  if (sbomSpdxPath) {
    log(`SPDX 2.3 SBOM written to ${sbomSpdxPath}`);
  }

  const exitCode = inputs.failOnViolation && hasViolation ? 1 : 0;
  return {
    scan,
    outputs,
    summaryMarkdown,
    exitCode
  };
}

if (typeof require !== 'undefined' && require.main === module) {
  try {
    const result = runAction();
    if (result.exitCode !== 0) {
      process.exitCode = result.exitCode;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stdout.write(
      `${formatWorkflowCommand('error', message, { title: 'LicenseGuard Action Error' })}\n`
    );
    process.exitCode = 1;
  }
}
