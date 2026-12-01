import path from 'node:path';
import type {
  Ecosystem,
  LicenseSource,
  LockfileType,
  ManifestParseResult,
  ParsedDependency,
  SupportedFileType
} from './types';

export const DEFAULT_MAX_LOCKFILE_BYTES = 2 * 1024 * 1024; // 2 MiB DoS safety cap
export const DEFAULT_MAX_LOCKFILE_LINES = 100_000;
export const DEFAULT_MAX_LOCKFILE_PACKAGES = 10_000;

export interface LockfileParseOptions {
  /** Maximum byte size before refusing to parse (default: 2 MiB) */
  maxBytes?: number;
  /** Maximum line count before truncating line-based lockfiles (default: 100,000) */
  maxLines?: number;
  /** Maximum number of extracted package entries before truncating (default: 10,000) */
  maxPackages?: number;
  /** Optional set of direct dependency names from a sibling manifest (e.g. package.json) */
  directDependencies?: ReadonlySet<string>;
}

export interface LockfileEntry {
  packageName: string;
  version: string;
  licenseExpression?: string;
  licenseSource: LicenseSource;
  ecosystem: Ecosystem;
  line: number;
  isDev?: boolean;
  isDirect?: boolean;
  transitiveVia?: string;
}

export interface LockfileParseResult {
  lockfileType: LockfileType;
  ecosystem: Ecosystem;
  filePath: string;
  entries: LockfileEntry[];
  dependencies: ParsedDependency[];
  rootName?: string;
  rootVersion?: string;
  rootLicense?: string;
  truncated: boolean;
  exceededSizeLimit: boolean;
  byteLength: number;
  parseWarnings: string[];
}

const LOCKFILE_ECOSYSTEM_MAP: Readonly<Record<LockfileType, Ecosystem>> = {
  'package-lock.json': 'npm',
  'pnpm-lock.yaml': 'npm',
  'yarn.lock': 'npm',
  'Cargo.lock': 'rust',
  'go.sum': 'go',
  'poetry.lock': 'python'
};

/**
 * Detects whether a repository file path corresponds to one of the 6 supported lockfiles.
 */
export function detectLockfileType(filePath: string): LockfileType | null {
  const normalized = filePath.replace(/\\/g, '/');
  const lower = path.posix.basename(normalized).toLowerCase();

  if (lower === 'package-lock.json') return 'package-lock.json';
  if (lower === 'pnpm-lock.yaml') return 'pnpm-lock.yaml';
  if (lower === 'yarn.lock') return 'yarn.lock';
  if (lower === 'cargo.lock') return 'Cargo.lock';
  if (lower === 'go.sum') return 'go.sum';
  if (lower === 'poetry.lock') return 'poetry.lock';

  return null;
}

export function isSupportedLockfile(filePath: string): boolean {
  return detectLockfileType(filePath) !== null;
}

/**
 * Detects whether a repository file path is a supported lockfile or manifest for this Action.
 */
export function detectSupportedFileType(filePath: string): SupportedFileType | null {
  const lockType = detectLockfileType(filePath);
  if (lockType) return lockType;

  const normalized = filePath.replace(/\\/g, '/');
  const lower = path.posix.basename(normalized).toLowerCase();
  if (lower === 'package.json') return 'package.json';

  return null;
}

export function getEcosystemForFileType(fileType: SupportedFileType): Ecosystem {
  if (fileType === 'package.json') return 'npm';
  return LOCKFILE_ECOSYSTEM_MAP[fileType];
}

function resolveBounds(options?: LockfileParseOptions): {
  maxBytes: number;
  maxLines: number;
  maxPackages: number;
} {
  const maxBytes =
    options?.maxBytes !== undefined && Number.isFinite(options.maxBytes) && options.maxBytes > 0
      ? Math.floor(options.maxBytes)
      : DEFAULT_MAX_LOCKFILE_BYTES;
  const maxLines =
    options?.maxLines !== undefined && Number.isFinite(options.maxLines) && options.maxLines > 0
      ? Math.floor(options.maxLines)
      : DEFAULT_MAX_LOCKFILE_LINES;
  const maxPackages =
    options?.maxPackages !== undefined &&
    Number.isFinite(options.maxPackages) &&
    options.maxPackages > 0
      ? Math.floor(options.maxPackages)
      : DEFAULT_MAX_LOCKFILE_PACKAGES;

  return { maxBytes, maxLines, maxPackages };
}

export function buildOversizedLockfileWarning(
  filePath: string,
  byteLength: number,
  maxBytes: number
): string {
  return `Lockfile "${filePath}" (${byteLength} bytes) exceeded the ${maxBytes}-byte safety limit; transitive dependency scan skipped.`;
}

function checkByteSizeCap(
  lockfileType: LockfileType,
  filePath: string,
  content: string,
  maxBytes: number
): LockfileParseResult | null {
  const byteLength = Buffer.byteLength(content, 'utf8');
  if (byteLength <= maxBytes) {
    return null;
  }

  return {
    lockfileType,
    ecosystem: LOCKFILE_ECOSYSTEM_MAP[lockfileType],
    filePath,
    entries: [],
    dependencies: [],
    truncated: true,
    exceededSizeLimit: true,
    byteLength,
    parseWarnings: [buildOversizedLockfileWarning(filePath, byteLength, maxBytes)]
  };
}

function toParsedDependency(filePath: string, entry: LockfileEntry): ParsedDependency {
  return {
    name: entry.packageName,
    version: entry.version,
    ecosystem: entry.ecosystem,
    filePath,
    line: entry.line,
    ...(entry.licenseExpression !== undefined ? { license: entry.licenseExpression } : {}),
    licenseSource: entry.licenseSource,
    ...(entry.isDev !== undefined ? { isDev: entry.isDev } : {}),
    ...(entry.isDirect !== undefined ? { isDirect: entry.isDirect } : {}),
    ...(entry.transitiveVia !== undefined ? { transitiveVia: entry.transitiveVia } : {})
  };
}

function normalizeDirectSet(names?: ReadonlySet<string>): Set<string> {
  const result = new Set<string>();
  if (!names) return result;
  for (const name of names) {
    const trimmed = name.trim().toLowerCase();
    if (trimmed) result.add(trimmed);
  }
  return result;
}

function extractJsonLicense(rawLicense: unknown, rawLicenses?: unknown): string | undefined {
  if (typeof rawLicense === 'string') {
    const trimmed = rawLicense.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }

  if (Array.isArray(rawLicense)) {
    const parts = rawLicense
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object' && 'type' in item && typeof item.type === 'string') {
          return item.type.trim();
        }
        return '';
      })
      .filter((s) => s.length > 0);
    if (parts.length === 1) return parts[0];
    if (parts.length > 1) return `(${parts.join(' OR ')})`;
    return undefined;
  }

  if (rawLicense && typeof rawLicense === 'object' && 'type' in rawLicense) {
    const typeVal = (rawLicense as { type?: unknown }).type;
    if (typeof typeVal === 'string' && typeVal.trim().length > 0) {
      return typeVal.trim();
    }
  }

  if (Array.isArray(rawLicenses)) {
    return extractJsonLicense(rawLicenses);
  }

  return undefined;
}

function extractNpmPackageNameFromPath(pkgPath: string, explicitName?: string): string {
  if (explicitName && explicitName.trim().length > 0) {
    return explicitName.trim();
  }
  const marker = 'node_modules/';
  const idx = pkgPath.lastIndexOf(marker);
  if (idx >= 0) {
    return pkgPath.slice(idx + marker.length);
  }
  return pkgPath;
}

function buildJsonKeyLineIndex(lines: readonly string[], maxLines: number): Map<string, number> {
  const index = new Map<string, number>();
  const limit = Math.min(lines.length, maxLines);

  for (let i = 0; i < limit; i++) {
    const raw = lines[i];
    if (!raw || raw.length > 4096) continue;
    const trimmed = raw.trimStart();
    if (!trimmed.startsWith('"')) continue;
    const colonQuote = trimmed.indexOf('":');
    if (colonQuote <= 1) continue;
    const rawKey = trimmed.slice(0, colonQuote + 1);
    try {
      const key = JSON.parse(rawKey) as unknown;
      if (typeof key === 'string' && !index.has(key)) {
        index.set(key, i + 1);
      }
    } catch {
      // Ignore non-JSON lines
    }
  }

  return index;
}

function findLineNumber(lines: readonly string[], needle: string, startIndex = 0): number {
  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i];
    if (line !== undefined && line.includes(needle)) {
      return i + 1;
    }
  }
  return 1;
}

function findJsonKeyLine(lines: readonly string[], key: string, startIndex = 0): number {
  const escaped = JSON.stringify(key);
  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i];
    if (line !== undefined && line.includes(`${escaped}:`)) {
      return i + 1;
    }
  }
  return findLineNumber(lines, escaped, startIndex);
}

function stripTomlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteYamlOrYarnScalar(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    if (
      (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'"))
    ) {
      return trimmed.slice(1, -1).trim();
    }
  }
  return trimmed;
}

function splitLinesBounded(
  content: string,
  maxLines: number,
  filePath: string,
  warnings: string[]
): { lines: string[]; truncated: boolean } {
  const allLines = content.split(/\r?\n/);
  if (allLines.length > maxLines) {
    warnings.push(
      `Lockfile "${filePath}" exceeded the ${maxLines}-line safety cap (${allLines.length} lines); scan truncated.`
    );
    return { lines: allLines.slice(0, maxLines), truncated: true };
  }
  return { lines: allLines, truncated: false };
}

/**
 * 0. Node.js package.json direct manifest parser
 */
export function parsePackageJson(filePath: string, content: string): ManifestParseResult {
  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const dependencies: ParsedDependency[] = [];
  const lines = content.split(/\r?\n/);

  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(content) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return {
        ecosystem: 'npm',
        filePath,
        fileType: 'package.json',
        isLockfile: false,
        dependencies: [],
        parseWarnings: ['package.json root must be a JSON object'],
        truncated: false,
        exceededSizeLimit: false,
        byteLength
      };
    }
    parsed = raw as Record<string, unknown>;
  } catch (err) {
    return {
      ecosystem: 'npm',
      filePath,
      fileType: 'package.json',
      isLockfile: false,
      dependencies: [],
      parseWarnings: [`Invalid JSON in ${filePath}: ${(err as Error).message}`],
      truncated: false,
      exceededSizeLimit: false,
      byteLength
    };
  }

  const rootName =
    typeof parsed.name === 'string' && parsed.name.trim().length > 0
      ? parsed.name.trim()
      : undefined;
  const rootVersion =
    typeof parsed.version === 'string' && parsed.version.trim().length > 0
      ? parsed.version.trim()
      : undefined;
  const rootLicense = extractJsonLicense(parsed.license, parsed.licenses);

  const sections: Array<{ key: string; isDev: boolean }> = [
    { key: 'dependencies', isDev: false },
    { key: 'optionalDependencies', isDev: false },
    { key: 'peerDependencies', isDev: false },
    { key: 'devDependencies', isDev: true }
  ];

  const seen = new Set<string>();
  for (const section of sections) {
    const sectionObj = parsed[section.key];
    if (!sectionObj || typeof sectionObj !== 'object' || Array.isArray(sectionObj)) {
      continue;
    }
    const sectionStartLine = Math.max(0, findJsonKeyLine(lines, section.key) - 1);
    for (const [name, versionRaw] of Object.entries(sectionObj as Record<string, unknown>)) {
      if (typeof versionRaw !== 'string') continue;
      const version = versionRaw.trim();
      // Skip local workspace/file/link protocol references
      if (
        version.startsWith('workspace:') ||
        version.startsWith('file:') ||
        version.startsWith('link:')
      ) {
        continue;
      }
      const dedupeKey = `${name.toLowerCase()}@${version}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      dependencies.push({
        name,
        version: version || '*',
        ecosystem: 'npm',
        filePath,
        line: findJsonKeyLine(lines, name, sectionStartLine),
        licenseSource: 'manifest',
        isDev: section.isDev,
        isDirect: true
      });
    }
  }

  return {
    ecosystem: 'npm',
    filePath,
    fileType: 'package.json',
    isLockfile: false,
    dependencies,
    rootName,
    rootVersion,
    rootLicense,
    parseWarnings: warnings,
    truncated: false,
    exceededSizeLimit: false,
    byteLength
  };
}

/**
 * 1. npm package-lock.json (lockfileVersion 2 & 3 `packages` map + v1 fallback)
 * Reads embedded `license` fields directly with zero network lookups.
 */
export function parsePackageLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('package-lock.json', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const entries: LockfileEntry[] = [];
  let truncated = false;

  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(content) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return {
        lockfileType: 'package-lock.json',
        ecosystem: 'npm',
        filePath,
        entries: [],
        dependencies: [],
        truncated: false,
        exceededSizeLimit: false,
        byteLength,
        parseWarnings: ['package-lock.json root must be a JSON object']
      };
    }
    parsed = raw as Record<string, unknown>;
  } catch (err) {
    return {
      lockfileType: 'package-lock.json',
      ecosystem: 'npm',
      filePath,
      entries: [],
      dependencies: [],
      truncated: false,
      exceededSizeLimit: false,
      byteLength,
      parseWarnings: [`Invalid JSON in ${filePath}: ${(err as Error).message}`]
    };
  }

  const lines = content.split(/\r?\n/);
  const keyLineIndex = buildJsonKeyLineIndex(lines, maxLines);
  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);

  let rootName =
    typeof parsed.name === 'string' && parsed.name.trim().length > 0
      ? parsed.name.trim()
      : undefined;
  let rootVersion =
    typeof parsed.version === 'string' && parsed.version.trim().length > 0
      ? parsed.version.trim()
      : undefined;
  let rootLicense: string | undefined;
  const seen = new Set<string>();

  const packagesObj = parsed.packages;
  if (packagesObj && typeof packagesObj === 'object' && !Array.isArray(packagesObj)) {
    const packagesMap = packagesObj as Record<string, unknown>;

    // Extract root metadata and root-declared direct dependencies from packages[""] if present
    const rootMetaRaw = packagesMap[''];
    if (rootMetaRaw && typeof rootMetaRaw === 'object' && !Array.isArray(rootMetaRaw)) {
      const rootMeta = rootMetaRaw as Record<string, unknown>;
      if (!rootName && typeof rootMeta.name === 'string' && rootMeta.name.trim().length > 0) {
        rootName = rootMeta.name.trim();
      }
      if (
        !rootVersion &&
        typeof rootMeta.version === 'string' &&
        rootMeta.version.trim().length > 0
      ) {
        rootVersion = rootMeta.version.trim();
      }
      rootLicense = extractJsonLicense(rootMeta.license, rootMeta.licenses);

      for (const sectionKey of [
        'dependencies',
        'devDependencies',
        'optionalDependencies',
        'peerDependencies'
      ]) {
        const sec = rootMeta[sectionKey];
        if (sec && typeof sec === 'object' && !Array.isArray(sec)) {
          for (const depName of Object.keys(sec as Record<string, unknown>)) {
            directNames.add(depName.trim().toLowerCase());
          }
        }
      }
    }

    const hasExplicitDirectList = directNames.size > 0;

    for (const [pkgPath, metaRaw] of Object.entries(packagesMap)) {
      if (pkgPath === '') continue;
      if (!metaRaw || typeof metaRaw !== 'object' || Array.isArray(metaRaw)) {
        continue;
      }
      const meta = metaRaw as Record<string, unknown>;

      // Skip workspace link aliases pointing to local workspace directories
      if (meta.link === true) {
        continue;
      }

      if (entries.length >= maxPackages) {
        truncated = true;
        warnings.push(
          `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
        );
        break;
      }

      const explicitName = typeof meta.name === 'string' ? meta.name : undefined;
      const packageName = extractNpmPackageNameFromPath(pkgPath, explicitName);
      const version = typeof meta.version === 'string' ? meta.version.trim() : 'unknown';
      const licenseExpression = extractJsonLicense(meta.license, meta.licenses);
      const isDev = Boolean(meta.dev === true || meta.devOptional === true);

      const lastNodeModules = pkgPath.lastIndexOf('node_modules/');
      const isNestedNodeModules =
        lastNodeModules > 0 && pkgPath.slice(0, lastNodeModules).includes('node_modules/');
      const isDirect = isNestedNodeModules
        ? false
        : hasExplicitDirectList
          ? directNames.has(packageName.toLowerCase())
          : true;

      const dedupeKey = `${packageName}@${version}::${licenseExpression ?? ''}::${isDev}`;
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);

      const line = keyLineIndex.get(pkgPath) ?? 1;
      entries.push({
        packageName,
        version,
        licenseExpression,
        licenseSource: 'lockfile_embedded',
        ecosystem: 'npm',
        line,
        isDev,
        isDirect,
        ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
      });
    }
  } else if (
    parsed.dependencies &&
    typeof parsed.dependencies === 'object' &&
    !Array.isArray(parsed.dependencies)
  ) {
    // Lockfile v1 fallback (with recursion depth cap for DoS safety)
    const MAX_V1_DEPTH = 32;
    const walkV1 = (depsMap: Record<string, unknown>, depth: number): void => {
      if (depth > MAX_V1_DEPTH || truncated) return;
      for (const [packageName, metaRaw] of Object.entries(depsMap)) {
        if (truncated) return;
        if (!metaRaw || typeof metaRaw !== 'object' || Array.isArray(metaRaw)) {
          continue;
        }
        const meta = metaRaw as Record<string, unknown>;
        const version = typeof meta.version === 'string' ? meta.version.trim() : 'unknown';
        const licenseExpression = extractJsonLicense(meta.license, meta.licenses);
        const isDev = Boolean(meta.dev === true);
        const isDirect =
          depth === 0 &&
          (directNames.size === 0 || directNames.has(packageName.toLowerCase()));
        const dedupeKey = `${packageName}@${version}::${licenseExpression ?? ''}::${isDev}`;

        if (!seen.has(dedupeKey)) {
          if (entries.length >= maxPackages) {
            truncated = true;
            warnings.push(
              `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
            );
            return;
          }
          seen.add(dedupeKey);
          entries.push({
            packageName,
            version,
            licenseExpression,
            licenseSource:
              licenseExpression !== undefined ? 'lockfile_embedded' : 'lockfile_inventory_only',
            ecosystem: 'npm',
            line: keyLineIndex.get(packageName) ?? 1,
            isDev,
            isDirect,
            ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
          });
        }

        if (
          meta.dependencies &&
          typeof meta.dependencies === 'object' &&
          !Array.isArray(meta.dependencies)
        ) {
          walkV1(meta.dependencies as Record<string, unknown>, depth + 1);
        }
      }
    };

    walkV1(parsed.dependencies as Record<string, unknown>, 0);
  } else {
    warnings.push(`No packages or dependencies section found in ${filePath}`);
  }

  return {
    lockfileType: 'package-lock.json',
    ecosystem: 'npm',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    rootName,
    rootVersion,
    rootLicense,
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

function parsePnpmPackageKey(rawKey: string): { packageName: string; version: string } | null {
  let key = unquoteYamlOrYarnScalar(rawKey);
  if (key.startsWith('/')) {
    key = key.slice(1);
  }
  if (!key) return null;

  // Skip local workspace/file/link protocol keys
  if (
    key.startsWith('link:') ||
    key.startsWith('file:') ||
    key.startsWith('workspace:')
  ) {
    return null;
  }

  // Strip peer-dependency parenthetical suffix (pnpm v6/v9): `pkg@1.0.0(react@18.2.0)`
  const parenIdx = key.indexOf('(');
  if (parenIdx > 0) {
    key = key.slice(0, parenIdx);
  }

  if (key.startsWith('@')) {
    const firstSlash = key.indexOf('/');
    if (firstSlash <= 1 || firstSlash >= key.length - 1) return null;
    const afterScope = key.slice(firstSlash + 1);
    const nextAt = afterScope.indexOf('@');
    const nextSlash = afterScope.indexOf('/');

    if (nextAt > 0 && (nextSlash === -1 || nextAt < nextSlash)) {
      const packageName = key.slice(0, firstSlash + 1 + nextAt);
      const rawVersion = afterScope.slice(nextAt + 1);
      const version = (rawVersion.split('_')[0] ?? '').trim();
      if (!packageName || !version) return null;
      return { packageName, version };
    }

    if (nextSlash > 0) {
      const packageName = key.slice(0, firstSlash + 1 + nextSlash);
      const rawVersion = afterScope.slice(nextSlash + 1);
      const version = (rawVersion.split('_')[0] ?? '').trim();
      if (!packageName || !version) return null;
      return { packageName, version };
    }

    return null;
  }

  const firstAt = key.indexOf('@');
  const firstSlash = key.indexOf('/');

  if (firstAt > 0 && (firstSlash === -1 || firstAt < firstSlash)) {
    const packageName = key.slice(0, firstAt);
    const rawVersion = key.slice(firstAt + 1);
    const version = (rawVersion.split('_')[0] ?? '').trim();
    if (!packageName || !version) return null;
    return { packageName, version };
  }

  if (firstSlash > 0) {
    const packageName = key.slice(0, firstSlash);
    const rawVersion = key.slice(firstSlash + 1);
    const version = (rawVersion.split('_')[0] ?? '').trim();
    if (!packageName || !version) return null;
    return { packageName, version };
  }

  return null;
}

/**
 * 2. pnpm-lock.yaml pure zero-dependency parser (v5, v6, and v9 `packages:` entries).
 * Avoids full YAML graph expansion to stay immune to YAML alias/anchor billion-laughs bombs.
 */
export function parsePnpmLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('pnpm-lock.yaml', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;

  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries: LockfileEntry[] = [];
  const seen = new Set<string>();

  let topSection = '';
  let inImporterDepSection = false;
  let importerDepIndent = -1;
  let packageEntryIndent = -1;

  let currentPkg: {
    packageName: string;
    version: string;
    licenseExpression?: string;
    isDev: boolean;
    line: number;
  } | null = null;

  const flushCurrent = (): void => {
    if (!currentPkg) return;
    const dedupeKey = `${currentPkg.packageName}@${currentPkg.version}`;
    if (!seen.has(dedupeKey)) {
      if (entries.length >= maxPackages) {
        truncated = true;
        warnings.push(
          `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
        );
      } else {
        seen.add(dedupeKey);
        const isDirect = directNames.has(currentPkg.packageName.toLowerCase());
        entries.push({
          packageName: currentPkg.packageName,
          version: currentPkg.version,
          ...(currentPkg.licenseExpression !== undefined
            ? { licenseExpression: currentPkg.licenseExpression }
            : {}),
          licenseSource: 'lockfile_inventory_only',
          ecosystem: 'npm',
          line: currentPkg.line,
          isDev: currentPkg.isDev,
          isDirect,
          ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
        });
      }
    }
    currentPkg = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      flushCurrent();
      inImporterDepSection = false;
      importerDepIndent = -1;
      packageEntryIndent = -1;

      const colonIdx = trimmed.indexOf(':');
      topSection = colonIdx > 0 ? unquoteYamlOrYarnScalar(trimmed.slice(0, colonIdx)) : '';
      continue;
    }

    if (
      topSection === 'dependencies' ||
      topSection === 'devDependencies' ||
      topSection === 'optionalDependencies'
    ) {
      if (indent === 2 && trimmed.includes(':')) {
        const keyPart = trimmed.slice(0, trimmed.indexOf(':'));
        const depName = unquoteYamlOrYarnScalar(keyPart);
        if (depName) directNames.add(depName.toLowerCase());
      }
      continue;
    }

    if (topSection === 'importers') {
      if (
        trimmed === 'dependencies:' ||
        trimmed === 'devDependencies:' ||
        trimmed === 'optionalDependencies:'
      ) {
        inImporterDepSection = true;
        importerDepIndent = indent;
        continue;
      }
      if (inImporterDepSection) {
        if (indent <= importerDepIndent) {
          inImporterDepSection = false;
        } else if (indent === importerDepIndent + 2 && trimmed.includes(':')) {
          const keyPart = trimmed.slice(0, trimmed.indexOf(':'));
          const depName = unquoteYamlOrYarnScalar(keyPart);
          if (depName) directNames.add(depName.toLowerCase());
        }
      }
      continue;
    }

    if (topSection !== 'packages') continue;

    if (packageEntryIndent === -1) {
      packageEntryIndent = indent;
    }

    if (indent === packageEntryIndent && trimmed.endsWith(':')) {
      flushCurrent();
      if (truncated && entries.length >= maxPackages) break;

      const rawKey = trimmed.slice(0, -1).trim();
      const parsedKey = parsePnpmPackageKey(rawKey);
      if (parsedKey) {
        currentPkg = {
          packageName: parsedKey.packageName,
          version: parsedKey.version,
          isDev: false,
          line: i + 1
        };
      }
      continue;
    }

    if (currentPkg && indent > packageEntryIndent) {
      if (trimmed.startsWith('dev:')) {
        const val = unquoteYamlOrYarnScalar(trimmed.slice('dev:'.length)).toLowerCase();
        if (val === 'true') currentPkg.isDev = true;
      } else if (trimmed.startsWith('license:')) {
        const lic = unquoteYamlOrYarnScalar(trimmed.slice('license:'.length));
        if (lic) currentPkg.licenseExpression = lic;
      } else if (trimmed.startsWith('name:') && indent === packageEntryIndent + 2) {
        const explicitName = unquoteYamlOrYarnScalar(trimmed.slice('name:'.length));
        if (explicitName) currentPkg.packageName = explicitName;
      } else if (trimmed.startsWith('version:') && indent === packageEntryIndent + 2) {
        const explicitVer = unquoteYamlOrYarnScalar(trimmed.slice('version:'.length));
        if (explicitVer) currentPkg.version = explicitVer;
      }
    }
  }

  flushCurrent();

  return {
    lockfileType: 'pnpm-lock.yaml',
    ecosystem: 'npm',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

function extractYarnPackageNameFromHeader(headerWithoutColon: string): string | null {
  let candidate = headerWithoutColon.trim();
  if (!candidate) return null;

  candidate = unquoteYamlOrYarnScalar(candidate);

  const commaIdx = candidate.indexOf(',');
  if (commaIdx > 0) {
    candidate = candidate.slice(0, commaIdx).trim();
  }
  candidate = unquoteYamlOrYarnScalar(candidate);
  if (!candidate) return null;

  if (candidate.startsWith('@')) {
    const slashIdx = candidate.indexOf('/');
    if (slashIdx <= 1) return null;
    const atIdx = candidate.indexOf('@', slashIdx + 1);
    if (atIdx <= slashIdx + 1) return null;
    return candidate.slice(0, atIdx).trim();
  }

  const atIdx = candidate.indexOf('@');
  if (atIdx <= 0) return null;
  return candidate.slice(0, atIdx).trim();
}

/**
 * 3. yarn.lock pure zero-dependency parser supporting BOTH Yarn v1 (Classic) and Yarn Berry (v2/v3/v4).
 */
export function parseYarnLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('yarn.lock', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;

  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries: LockfileEntry[] = [];
  const seen = new Set<string>();

  let currentPkg: {
    packageName: string;
    version?: string;
    licenseExpression?: string;
    isWorkspaceRoot: boolean;
    line: number;
  } | null = null;
  let inSubSection = false;
  let blockIndent = -1;

  const flushCurrent = (): void => {
    if (!currentPkg) return;
    if (!currentPkg.isWorkspaceRoot && currentPkg.packageName && currentPkg.version) {
      const dedupeKey = `${currentPkg.packageName}@${currentPkg.version}`;
      if (!seen.has(dedupeKey)) {
        if (entries.length >= maxPackages) {
          truncated = true;
          warnings.push(
            `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
          );
        } else {
          seen.add(dedupeKey);
          const isDirect = directNames.has(currentPkg.packageName.toLowerCase());
          entries.push({
            packageName: currentPkg.packageName,
            version: currentPkg.version,
            ...(currentPkg.licenseExpression !== undefined
              ? { licenseExpression: currentPkg.licenseExpression }
              : {}),
            licenseSource: 'lockfile_inventory_only',
            ecosystem: 'npm',
            line: currentPkg.line,
            isDev: false,
            isDirect,
            ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
          });
        }
      }
    }
    currentPkg = null;
    inSubSection = false;
    blockIndent = -1;
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (!trimmed) {
      flushCurrent();
      continue;
    }
    if (trimmed.startsWith('#')) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      flushCurrent();
      if (truncated && entries.length >= maxPackages) break;

      if (trimmed === '__metadata:' || !trimmed.endsWith(':')) {
        continue;
      }

      const headerBody = trimmed.slice(0, -1).trim();
      const packageName = extractYarnPackageNameFromHeader(headerBody);
      if (packageName) {
        currentPkg = {
          packageName,
          isWorkspaceRoot: headerBody.includes('@workspace:.'),
          line: i + 1
        };
      }
      continue;
    }

    if (!currentPkg) continue;

    if (blockIndent === -1) {
      blockIndent = indent;
    }

    if (indent > blockIndent) {
      continue;
    }

    if (trimmed.endsWith(':')) {
      inSubSection = true;
      continue;
    }
    inSubSection = false;

    if (inSubSection) continue;

    const verBerry = /^version:\s*(.+)$/.exec(trimmed);
    if (verBerry && verBerry[1]) {
      currentPkg.version = unquoteYamlOrYarnScalar(verBerry[1]);
      continue;
    }
    const verV1 = /^version\s+["']([^"']+)["']$/.exec(trimmed);
    if (verV1 && verV1[1]) {
      currentPkg.version = verV1[1].trim();
      continue;
    }

    const resBerry = /^resolution:\s*(.+)$/.exec(trimmed);
    if (resBerry && resBerry[1]) {
      const resVal = unquoteYamlOrYarnScalar(resBerry[1]);
      if (resVal.includes('@workspace:')) {
        currentPkg.isWorkspaceRoot = true;
      }
      continue;
    }

    const licBerry = /^license:\s*(.+)$/.exec(trimmed);
    if (licBerry && licBerry[1]) {
      const lic = unquoteYamlOrYarnScalar(licBerry[1]);
      if (lic) currentPkg.licenseExpression = lic;
      continue;
    }
    const licV1 = /^license\s+["']([^"']+)["']$/.exec(trimmed);
    if (licV1 && licV1[1]) {
      currentPkg.licenseExpression = licV1[1].trim();
    }
  }

  flushCurrent();

  return {
    lockfileType: 'yarn.lock',
    ecosystem: 'npm',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

/**
 * 4. Rust Cargo.lock pure zero-dependency parser (`[[package]]` blocks).
 */
export function parseCargoLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('Cargo.lock', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;

  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries: LockfileEntry[] = [];
  const seen = new Set<string>();

  let inPackage = false;
  let currentName: string | undefined;
  let currentVersion: string | undefined;
  let currentLicense: string | undefined;
  let currentLine = 1;

  const flush = (): void => {
    if (currentName && currentVersion) {
      const dedupeKey = `${currentName}@${currentVersion}`;
      if (!seen.has(dedupeKey)) {
        if (entries.length >= maxPackages) {
          truncated = true;
          warnings.push(
            `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
          );
        } else {
          seen.add(dedupeKey);
          const isDirect = directNames.has(currentName.toLowerCase());
          entries.push({
            packageName: currentName,
            version: currentVersion,
            ...(currentLicense !== undefined ? { licenseExpression: currentLicense } : {}),
            licenseSource: 'lockfile_inventory_only',
            ecosystem: 'rust',
            line: currentLine,
            isDev: false,
            isDirect,
            ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
          });
        }
      }
    }
    currentName = undefined;
    currentVersion = undefined;
    currentLicense = undefined;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const clean = stripTomlComment(lines[i] ?? '').trim();
    if (!clean) continue;

    if (clean === '[[package]]') {
      flush();
      if (truncated && entries.length >= maxPackages) break;
      inPackage = true;
      currentLine = lineNum;
      continue;
    }

    if (clean.startsWith('[')) {
      flush();
      inPackage = false;
      continue;
    }

    if (!inPackage) continue;

    const nameMatch = /^name\s*=\s*["']([^"']+)["']/.exec(clean);
    if (nameMatch && nameMatch[1]) {
      currentName = nameMatch[1].trim();
      currentLine = lineNum;
      continue;
    }

    const verMatch = /^version\s*=\s*["']([^"']+)["']/.exec(clean);
    if (verMatch && verMatch[1]) {
      currentVersion = verMatch[1].trim();
      continue;
    }

    const licMatch = /^license\s*=\s*["']([^"']+)["']/.exec(clean);
    if (licMatch && licMatch[1]) {
      currentLicense = licMatch[1].trim();
    }
  }

  flush();

  return {
    lockfileType: 'Cargo.lock',
    ecosystem: 'rust',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

/**
 * 5. Go go.sum pure zero-dependency parser (module paths + normalized versions, deduplicating `/go.mod` lines).
 */
export function parseGoSumLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('go.sum', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;

  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries: LockfileEntry[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? '').trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#')) continue;

    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) {
      warnings.push(`Malformed go.sum line ${i + 1}: expected "<module> <version> <hash>"`);
      continue;
    }

    const modulePath = parts[0]!.trim();
    const rawVersion = parts[1]!.trim();
    const hash = parts[2]!.trim();

    if (!modulePath || !rawVersion || !hash) continue;
    if (!hash.startsWith('h1:')) {
      warnings.push(`Unexpected hash format in go.sum on line ${i + 1}`);
      continue;
    }

    const version = rawVersion.endsWith('/go.mod')
      ? rawVersion.slice(0, -'/go.mod'.length)
      : rawVersion;
    if (!version) continue;

    const dedupeKey = `${modulePath}@${version}`;
    if (seen.has(dedupeKey)) continue;

    if (entries.length >= maxPackages) {
      truncated = true;
      warnings.push(
        `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
      );
      break;
    }

    seen.add(dedupeKey);
    const isDirect = directNames.has(modulePath.toLowerCase());
    entries.push({
      packageName: modulePath,
      version,
      licenseSource: 'lockfile_inventory_only',
      ecosystem: 'go',
      line: i + 1,
      isDev: false,
      isDirect,
      ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
    });
  }

  return {
    lockfileType: 'go.sum',
    ecosystem: 'go',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

/**
 * 6. Python poetry.lock pure zero-dependency parser (`[[package]]` blocks).
 * Ignores nested sub-tables (`[package.dependencies]`, `[package.source]`, `[package.extras]`)
 * so subtable fields never overwrite the package's own name/version.
 */
export function parsePoetryLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap('poetry.lock', filePath, content, maxBytes);
  if (oversized) return oversized;

  const byteLength = Buffer.byteLength(content, 'utf8');
  const warnings: string[] = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;

  const lockfileBasename = path.posix.basename(filePath.replace(/\\/g, '/'));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries: LockfileEntry[] = [];
  const seen = new Set<string>();

  let inPackageHeader = false;
  let currentName: string | undefined;
  let currentVersion: string | undefined;
  let currentLicense: string | undefined;
  let currentIsDev = false;
  let currentLine = 1;

  const flush = (): void => {
    if (currentName && currentVersion) {
      const dedupeKey = `${currentName.toLowerCase()}@${currentVersion}`;
      if (!seen.has(dedupeKey)) {
        if (entries.length >= maxPackages) {
          truncated = true;
          warnings.push(
            `Lockfile "${filePath}" exceeded the ${maxPackages}-package safety cap; remaining packages were not scanned.`
          );
        } else {
          seen.add(dedupeKey);
          const isDirect = directNames.has(currentName.toLowerCase());
          entries.push({
            packageName: currentName,
            version: currentVersion,
            ...(currentLicense !== undefined ? { licenseExpression: currentLicense } : {}),
            licenseSource: 'lockfile_inventory_only',
            ecosystem: 'python',
            line: currentLine,
            isDev: currentIsDev,
            isDirect,
            ...(!isDirect ? { transitiveVia: lockfileBasename } : {})
          });
        }
      }
    }
    currentName = undefined;
    currentVersion = undefined;
    currentLicense = undefined;
    currentIsDev = false;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const clean = stripTomlComment(lines[i] ?? '').trim();
    if (!clean) continue;

    if (clean === '[[package]]') {
      flush();
      if (truncated && entries.length >= maxPackages) break;
      inPackageHeader = true;
      currentLine = lineNum;
      continue;
    }

    if (clean.startsWith('[')) {
      if (clean.startsWith('[package.')) {
        inPackageHeader = false;
      } else {
        flush();
        inPackageHeader = false;
      }
      continue;
    }

    if (!inPackageHeader) continue;

    const nameMatch = /^name\s*=\s*["']([^"']+)["']/.exec(clean);
    if (nameMatch && nameMatch[1]) {
      currentName = nameMatch[1].trim();
      currentLine = lineNum;
      continue;
    }

    const verMatch = /^version\s*=\s*["']([^"']+)["']/.exec(clean);
    if (verMatch && verMatch[1]) {
      currentVersion = verMatch[1].trim();
      continue;
    }

    const licMatch = /^license\s*=\s*["']([^"']+)["']/.exec(clean);
    if (licMatch && licMatch[1]) {
      currentLicense = licMatch[1].trim();
      continue;
    }

    const catMatch = /^category\s*=\s*["']([^"']+)["']/.exec(clean);
    if (catMatch && catMatch[1]) {
      const cat = catMatch[1].trim().toLowerCase();
      if (cat === 'dev' || cat === 'test') {
        currentIsDev = true;
      }
      continue;
    }

    const groupsMatch = /^groups\s*=\s*\[([^\]]*)\]/.exec(clean);
    if (groupsMatch && groupsMatch[1] !== undefined) {
      const groupItems = groupsMatch[1]
        .split(',')
        .map((s) => unquoteYamlOrYarnScalar(s).toLowerCase())
        .filter(Boolean);
      if (groupItems.length > 0 && !groupItems.includes('main')) {
        currentIsDev = true;
      }
    }
  }

  flush();

  return {
    lockfileType: 'poetry.lock',
    ecosystem: 'python',
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}

/**
 * Unified zero-dependency, size-bounded entry point for parsing any of the 6 supported lockfiles.
 */
export function parseLockfile(
  filePath: string,
  content: string,
  options?: LockfileParseOptions
): LockfileParseResult | null {
  const lockfileType = detectLockfileType(filePath);
  if (!lockfileType) return null;

  switch (lockfileType) {
    case 'package-lock.json':
      return parsePackageLockfile(filePath, content, options);
    case 'pnpm-lock.yaml':
      return parsePnpmLockfile(filePath, content, options);
    case 'yarn.lock':
      return parseYarnLockfile(filePath, content, options);
    case 'Cargo.lock':
      return parseCargoLockfile(filePath, content, options);
    case 'go.sum':
      return parseGoSumLockfile(filePath, content, options);
    case 'poetry.lock':
      return parsePoetryLockfile(filePath, content, options);
  }
}

/**
 * Unified entry point for parsing any supported manifest or lockfile.
 */
export function parseSupportedFile(
  filePath: string,
  content: string,
  lockfileOptions?: LockfileParseOptions
): ManifestParseResult | null {
  const fileType = detectSupportedFileType(filePath);
  if (!fileType) return null;

  if (fileType === 'package.json') {
    return parsePackageJson(filePath, content);
  }

  const res = parseLockfile(filePath, content, lockfileOptions);
  if (!res) return null;

  return {
    ecosystem: res.ecosystem,
    filePath: res.filePath,
    fileType: res.lockfileType,
    isLockfile: true,
    dependencies: res.dependencies,
    rootName: res.rootName,
    rootVersion: res.rootVersion,
    rootLicense: res.rootLicense,
    parseWarnings: res.parseWarnings,
    truncated: res.truncated,
    exceededSizeLimit: res.exceededSizeLimit,
    byteLength: res.byteLength
  };
}
