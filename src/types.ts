export type Ecosystem = 'npm' | 'python' | 'go' | 'rust' | 'ruby' | 'php';

export type LicenseSource =
  | 'lockfile_embedded'
  | 'lockfile_inventory_only'
  | 'manifest'
  | 'override';

export type LockfileType =
  | 'package-lock.json'
  | 'pnpm-lock.yaml'
  | 'yarn.lock'
  | 'Cargo.lock'
  | 'go.sum'
  | 'poetry.lock';

export type SupportedFileType = LockfileType | 'package.json';

export interface ParsedDependency {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  filePath: string;
  line: number;
  license?: string;
  licenseSource?: LicenseSource;
  isDev?: boolean;
  isDirect?: boolean;
  /** Basename of the lockfile when resolved transitively (e.g. 'package-lock.json', 'pnpm-lock.yaml') */
  transitiveVia?: string;
}

export interface ManifestParseResult {
  ecosystem: Ecosystem;
  filePath: string;
  fileType: SupportedFileType;
  isLockfile: boolean;
  dependencies: ParsedDependency[];
  rootName?: string;
  rootVersion?: string;
  rootLicense?: string;
  parseWarnings: string[];
  truncated: boolean;
  exceededSizeLimit: boolean;
  byteLength: number;
}

export interface DeniedPackageRule {
  name: string;
  ecosystem?: Ecosystem;
  version?: string;
  reason?: string;
}

export interface ActionPolicyConfig {
  allow: string[];
  warn: string[];
  deny: string[];
  denyPackages: DeniedPackageRule[];
}

export type LicenseDecision = 'allow' | 'warn' | 'deny' | 'inventory';

export interface LicenseEvaluationDetail {
  rawExpression: string;
  normalizedExpression: string;
  decision: LicenseDecision;
  matchedLicenses: string[];
  deniedLicenses: string[];
  warnedLicenses: string[];
  allowedLicenses: string[];
  reason: string;
}

export interface LicenseFinding {
  dependency: ParsedDependency;
  evaluation: LicenseEvaluationDetail;
}

export type SbomFormat = 'cyclonedx' | 'spdx' | 'both' | 'none';

export interface ActionInputs {
  workingDirectory: string;
  deniedLicensesRaw?: string;
  warnLicensesRaw?: string;
  denyPackagesRaw: string;
  failOnViolation: boolean;
  sbomFormat: SbomFormat;
  sbomOutputDir: string;
  maxLockfileBytes: number;
}

export interface ScanResult {
  workingDirectory: string;
  scannedFiles: string[];
  findings: LicenseFinding[];
  deniedFindings: LicenseFinding[];
  warnedFindings: LicenseFinding[];
  allowedFindings: LicenseFinding[];
  inventoryFindings: LicenseFinding[];
  coverageIncomplete: boolean;
  truncatedLockfiles: string[];
  coverageWarnings: string[];
  parseWarnings: string[];
  rootName?: string;
  rootVersion?: string;
  rootLicense?: string;
  durationMs: number;
}

export interface ActionOutputs {
  status: 'pass' | 'fail';
  totalDependencies: number;
  deniedCount: number;
  warnCount: number;
  sbomCycloneDxPath: string;
  sbomSpdxPath: string;
}
