import fs from 'node:fs';
import path from 'node:path';
import {
  buildOversizedLockfileWarning,
  DEFAULT_MAX_LOCKFILE_BYTES,
  detectSupportedFileType,
  getEcosystemForFileType,
  isSupportedLockfile,
  parseSupportedFile
} from './lockfileParsers';
import { evaluateDependencies } from './spdxPolicyEngine';
import type {
  ActionPolicyConfig,
  Ecosystem,
  ManifestParseResult,
  ParsedDependency,
  ScanResult
} from './types';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'out',
  'target',
  '.next',
  '.nuxt',
  '.output',
  '.venv',
  'venv',
  '__pycache__',
  '.tox',
  '.pytest_cache',
  'vendor',
  '.yarn',
  '.pnpm-store',
  '.cargo',
  '.cache',
  'coverage'
]);

const MAX_WALK_DEPTH = 12;
const MAX_SCANNED_FILES = 500;

export interface ScanDirectoryOptions {
  workingDirectory: string;
  workspaceRoot?: string;
  policy: ActionPolicyConfig;
  maxLockfileBytes?: number;
  ignoreDirectories?: readonly string[];
}

function toPosixPath(filePath: string): string {
  return filePath.replace(/\\/g, '/');
}

function formatDisplayPath(fullPath: string, scanRoot: string, workspaceRoot: string): string {
  const relToWorkspace = path.relative(workspaceRoot, fullPath);
  if (
    relToWorkspace &&
    !relToWorkspace.startsWith('..') &&
    !path.isAbsolute(relToWorkspace)
  ) {
    return toPosixPath(relToWorkspace);
  }
  const relToScan = path.relative(scanRoot, fullPath);
  return toPosixPath(relToScan || path.basename(fullPath));
}

export function discoverSupportedFiles(
  scanRoot: string,
  ignoreAbsDirs: ReadonlySet<string> = new Set()
): string[] {
  const resolvedRoot = path.resolve(scanRoot);
  if (!fs.existsSync(resolvedRoot)) {
    throw new Error(`Working directory does not exist: ${scanRoot}`);
  }
  const rootStat = fs.statSync(resolvedRoot);
  if (!rootStat.isDirectory()) {
    throw new Error(`Working directory is not a directory: ${scanRoot}`);
  }

  const found: string[] = [];

  const walk = (currentDir: string, depth: number): void => {
    if (depth > MAX_WALK_DEPTH || found.length >= MAX_SCANNED_FILES) return;

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (found.length >= MAX_SCANNED_FILES) break;
      // Never traverse symlinks to avoid loops or escaping working-directory
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (IGNORED_DIRECTORIES.has(entry.name)) continue;
        if (ignoreAbsDirs.has(path.resolve(fullPath))) continue;
        walk(fullPath, depth + 1);
        continue;
      }

      if (entry.isFile() && detectSupportedFileType(entry.name) !== null) {
        found.push(fullPath);
      }
    }
  };

  walk(resolvedRoot, 0);
  found.sort((a, b) => a.localeCompare(b));
  return found;
}

/**
 * Deduplicates sibling direct `package.json` manifests when a corresponding lockfile
 * (`package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock`) was successfully parsed in the same directory.
 */
function deduplicateSiblingManifests(results: readonly ManifestParseResult[]): ParsedDependency[] {
  const packageLockDirs = new Set<string>();
  const lockfilePackagesByDirEco = new Map<string, Set<string>>();

  for (const res of results) {
    if (!res.isLockfile || res.exceededSizeLimit || res.dependencies.length === 0) continue;
    const dir = path.posix.dirname(toPosixPath(res.filePath));
    if (res.fileType === 'package-lock.json') {
      packageLockDirs.add(dir);
    }
    const key = `${dir}::${res.ecosystem}`;
    let pkgNames = lockfilePackagesByDirEco.get(key);
    if (!pkgNames) {
      pkgNames = new Set<string>();
      lockfilePackagesByDirEco.set(key, pkgNames);
    }
    for (const dep of res.dependencies) {
      pkgNames.add(dep.name.toLowerCase());
    }
  }

  const allDeps: ParsedDependency[] = [];
  for (const res of results) {
    if (res.fileType === 'package.json') {
      const dir = path.posix.dirname(toPosixPath(res.filePath));
      if (packageLockDirs.has(dir)) {
        continue;
      }
    }

    if (!res.isLockfile) {
      const dir = path.posix.dirname(toPosixPath(res.filePath));
      const lockedNames = lockfilePackagesByDirEco.get(`${dir}::${res.ecosystem}`);
      if (lockedNames && lockedNames.size > 0) {
        for (const dep of res.dependencies) {
          if (!lockedNames.has(dep.name.toLowerCase())) {
            allDeps.push(dep);
          }
        }
        continue;
      }
    }

    allDeps.push(...res.dependencies);
  }

  return allDeps;
}

/**
 * Deterministically scans a directory for supported manifests and lockfiles,
 * enforces `maxLockfileBytes` coverage gating, and evaluates SPDX licenses & `deny-packages`.
 */
export function scanDirectory(options: ScanDirectoryOptions): ScanResult {
  const start = performance.now();
  const scanRoot = path.resolve(options.workingDirectory);
  const workspaceRoot = path.resolve(options.workspaceRoot ?? process.cwd());
  const maxLockfileBytes =
    options.maxLockfileBytes !== undefined &&
    Number.isFinite(options.maxLockfileBytes) &&
    options.maxLockfileBytes > 0
      ? Math.floor(options.maxLockfileBytes)
      : DEFAULT_MAX_LOCKFILE_BYTES;

  const ignoreAbsDirs = new Set(
    (options.ignoreDirectories ?? []).map((dir) => path.resolve(dir))
  );

  const discoveredFullPaths = discoverSupportedFiles(scanRoot, ignoreAbsDirs);
  const scannedFiles: string[] = [];
  const parsedResults: ManifestParseResult[] = [];
  const directDepsByDirEco = new Map<string, Set<string>>();
  const lockfileQueue: Array<{ fullPath: string; displayPath: string }> = [];
  const truncatedLockfiles: string[] = [];
  const coverageWarnings: string[] = [];
  const parseWarnings: string[] = [];

  let rootName: string | undefined;
  let rootVersion: string | undefined;
  let rootLicense: string | undefined;

  // Pass 1: Direct manifests (`package.json`) so Pass 2 lockfiles know direct vs transitive deps
  for (const fullPath of discoveredFullPaths) {
    const displayPath = formatDisplayPath(fullPath, scanRoot, workspaceRoot);
    scannedFiles.push(displayPath);

    if (isSupportedLockfile(fullPath)) {
      lockfileQueue.push({ fullPath, displayPath });
      continue;
    }

    const stat = fs.statSync(fullPath);
    if (stat.size > maxLockfileBytes) {
      const warnMsg = buildOversizedLockfileWarning(displayPath, stat.size, maxLockfileBytes);
      truncatedLockfiles.push(displayPath);
      coverageWarnings.push(warnMsg);
      parsedResults.push({
        ecosystem: 'npm',
        filePath: displayPath,
        fileType: 'package.json',
        isLockfile: false,
        dependencies: [],
        parseWarnings: [warnMsg],
        truncated: true,
        exceededSizeLimit: true,
        byteLength: stat.size
      });
      continue;
    }

    const content = fs.readFileSync(fullPath, 'utf8');
    const result = parseSupportedFile(displayPath, content, { maxBytes: maxLockfileBytes });
    if (!result) continue;

    parsedResults.push(result);
    parseWarnings.push(...result.parseWarnings);

    // Record top-level package.json metadata for SBOM root component
    const isAtScanRoot = path.dirname(fullPath) === scanRoot;
    if (isAtScanRoot) {
      if (result.rootName && !rootName) rootName = result.rootName;
      if (result.rootVersion && !rootVersion) rootVersion = result.rootVersion;
      if (result.rootLicense && !rootLicense) rootLicense = result.rootLicense;
    }

    const dir = path.posix.dirname(toPosixPath(displayPath));
    const key = `${dir}::${result.ecosystem}`;
    let directSet = directDepsByDirEco.get(key);
    if (!directSet) {
      directSet = new Set<string>();
      directDepsByDirEco.set(key, directSet);
    }
    for (const dep of result.dependencies) {
      if (dep.isDirect !== false) {
        directSet.add(dep.name.toLowerCase());
      }
    }
  }

  // Pass 2: Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, `poetry.lock`)
  for (const { fullPath, displayPath } of lockfileQueue) {
    const fileType = detectSupportedFileType(fullPath);
    if (!fileType) continue;
    const ecosystem: Ecosystem = getEcosystemForFileType(fileType);

    // Enforce byte cap via fs.statSync BEFORE reading large files into memory
    const stat = fs.statSync(fullPath);
    if (stat.size > maxLockfileBytes) {
      const warnMsg = buildOversizedLockfileWarning(displayPath, stat.size, maxLockfileBytes);
      truncatedLockfiles.push(displayPath);
      coverageWarnings.push(warnMsg);
      parsedResults.push({
        ecosystem,
        filePath: displayPath,
        fileType,
        isLockfile: true,
        dependencies: [],
        parseWarnings: [warnMsg],
        truncated: true,
        exceededSizeLimit: true,
        byteLength: stat.size
      });
      continue;
    }

    const dir = path.posix.dirname(toPosixPath(displayPath));
    const siblingDirectDeps = directDepsByDirEco.get(`${dir}::${ecosystem}`);
    const content = fs.readFileSync(fullPath, 'utf8');
    const result = parseSupportedFile(displayPath, content, {
      maxBytes: maxLockfileBytes,
      ...(siblingDirectDeps ? { directDependencies: siblingDirectDeps } : {})
    });
    if (!result) continue;

    parsedResults.push(result);

    const isAtScanRoot = path.dirname(fullPath) === scanRoot;
    if (isAtScanRoot) {
      if (result.rootName && !rootName) rootName = result.rootName;
      if (result.rootVersion && !rootVersion) rootVersion = result.rootVersion;
      if (result.rootLicense && !rootLicense) rootLicense = result.rootLicense;
    }

    if (result.truncated || result.exceededSizeLimit) {
      truncatedLockfiles.push(displayPath);
      const detail =
        result.parseWarnings[0] ??
        `Lockfile "${displayPath}" exceeded safety limits; transitive scan incomplete.`;
      coverageWarnings.push(detail);
    } else {
      parseWarnings.push(...result.parseWarnings);
    }
  }

  const depsToEvaluate = deduplicateSiblingManifests(parsedResults);
  const findings = evaluateDependencies(depsToEvaluate, options.policy);

  const deniedFindings = findings.filter((f) => f.evaluation.decision === 'deny');
  const warnedFindings = findings.filter((f) => f.evaluation.decision === 'warn');
  const allowedFindings = findings.filter((f) => f.evaluation.decision === 'allow');
  const inventoryFindings = findings.filter((f) => f.evaluation.decision === 'inventory');

  const coverageIncomplete = truncatedLockfiles.length > 0;
  const durationMs = Math.max(1, Math.round(performance.now() - start));

  return {
    workingDirectory: scanRoot,
    scannedFiles,
    findings,
    deniedFindings,
    warnedFindings,
    allowedFindings,
    inventoryFindings,
    coverageIncomplete,
    truncatedLockfiles,
    coverageWarnings,
    parseWarnings,
    rootName,
    rootVersion,
    rootLicense,
    durationMs
  };
}
