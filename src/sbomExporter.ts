import crypto from 'node:crypto';
import type { Ecosystem, LicenseDecision, LicenseFinding, LicenseSource } from './types';

export interface SbomComponentInput {
  packageName: string;
  version: string;
  ecosystem: Ecosystem;
  license?: string;
  licenseSource?: LicenseSource;
  repository?: string;
  filePath?: string;
  isDirect?: boolean;
  transitiveVia?: string;
  decision?: LicenseDecision;
}

export interface CycloneDxLicenseChoice {
  expression?: string;
  license?: {
    id?: string;
    name?: string;
  };
}

export interface CycloneDxProperty {
  name: string;
  value: string;
}

export interface CycloneDxComponent {
  type: 'library' | 'application';
  'bom-ref': string;
  name: string;
  version: string;
  purl?: string;
  scope?: 'required' | 'optional' | 'excluded';
  licenses?: CycloneDxLicenseChoice[];
  properties?: CycloneDxProperty[];
}

export interface CycloneDxExternalReference {
  type: 'website' | 'distribution' | 'vcs' | 'documentation';
  url: string;
}

export interface CycloneDxBom {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: 'application';
        author: string;
        name: string;
        version: string;
        externalReferences?: CycloneDxExternalReference[];
      }>;
    };
    component: {
      type: 'application';
      'bom-ref': string;
      name: string;
      version: string;
      licenses?: CycloneDxLicenseChoice[];
    };
  };
  components: CycloneDxComponent[];
  dependencies: Array<{
    ref: string;
    dependsOn: string[];
  }>;
}

export interface SpdxExternalRef {
  referenceCategory: 'PACKAGE-MANAGER';
  referenceType: 'purl';
  referenceLocator: string;
}

export interface SpdxPackage {
  SPDXID: string;
  name: string;
  versionInfo: string;
  downloadLocation: string;
  filesAnalyzed: false;
  licenseConcluded: string;
  licenseDeclared: string;
  copyrightText: string;
  externalRefs?: SpdxExternalRef[];
  comment?: string;
}

export interface SpdxRelationship {
  spdxElementId: string;
  relationshipType: 'DESCRIBES' | 'DEPENDS_ON';
  relatedSpdxElement: string;
}

export interface SpdxDocument {
  spdxVersion: 'SPDX-2.3';
  dataLicense: 'CC0-1.0';
  SPDXID: 'SPDXRef-DOCUMENT';
  name: string;
  documentNamespace: string;
  creationInfo: {
    created: string;
    creators: string[];
    licenseListVersion: string;
  };
  documentDescribes: string[];
  packages: SpdxPackage[];
  relationships: SpdxRelationship[];
}

export interface SbomBuildOptions {
  organization: string;
  repository?: string;
  rootVersion?: string;
  rootLicense?: string;
  components: readonly SbomComponentInput[];
  generatedAt?: string;
  serialUuid?: string;
  toolVersion?: string;
}

const PURL_TYPE_MAP: Readonly<Record<Ecosystem, string>> = {
  npm: 'npm',
  python: 'pypi',
  go: 'golang',
  rust: 'cargo',
  ruby: 'gem',
  php: 'composer'
};

/**
 * Generates a canonical Package URL (PURL) per the purl-spec.
 */
export function buildPackageUrl(
  ecosystem: Ecosystem,
  packageName: string,
  version: string
): string {
  const purlType = PURL_TYPE_MAP[ecosystem];
  const encodedVersion = encodeURIComponent(version.trim() || 'unknown');

  if (ecosystem === 'npm' && packageName.startsWith('@') && packageName.includes('/')) {
    const [scope, name] = packageName.split('/', 2);
    return `pkg:${purlType}/${encodeURIComponent(scope!)}/${encodeURIComponent(name!)}@${encodedVersion}`;
  }

  if ((ecosystem === 'go' || ecosystem === 'php') && packageName.includes('/')) {
    const encodedSegments = packageName
      .split('/')
      .map((seg) => encodeURIComponent(seg))
      .join('/');
    return `pkg:${purlType}/${encodedSegments}@${encodedVersion}`;
  }

  return `pkg:${purlType}/${encodeURIComponent(packageName)}@${encodedVersion}`;
}

function sanitizeSpdxIdSegment(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9.-]+/g, '-').replace(/^-+|-+$/g, '');
  return cleaned.length > 0 ? cleaned : 'pkg';
}

function normalizeSbomTimestamp(iso?: string): string {
  const raw = iso ?? new Date().toISOString();
  // SPDX 2.3 requires UTC ISO-8601 without fractional seconds (`YYYY-MM-DDTHH:mm:ssZ`)
  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return new Date(parsed).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function isUsableSpdxExpression(license: string | undefined): boolean {
  if (!license) return false;
  const trimmed = license.trim();
  if (!trimmed) return false;
  const upper = trimmed.toUpperCase();
  if (upper === 'UNKNOWN' || upper === 'NOASSERTION' || upper === 'UNLICENSED') {
    return false;
  }
  return true;
}

function buildCycloneDxLicenses(license: string | undefined): CycloneDxLicenseChoice[] | undefined {
  if (!license) return undefined;
  const trimmed = license.trim();
  if (!trimmed || trimmed.toUpperCase() === 'UNKNOWN' || trimmed.toUpperCase() === 'NOASSERTION') {
    return undefined;
  }
  if (trimmed.toUpperCase() === 'UNLICENSED') {
    return [{ license: { name: 'UNLICENSED' } }];
  }
  return [{ expression: trimmed }];
}

function toSpdxLicenseField(license: string | undefined): string {
  if (!isUsableSpdxExpression(license)) {
    return 'NOASSERTION';
  }
  return license!.trim();
}

/**
 * Converts evaluated LicenseFindings into a deduplicated, deterministically sorted SBOM component list.
 */
export function buildSbomComponentsFromFindings(
  findings: readonly LicenseFinding[],
  repository?: string
): SbomComponentInput[] {
  const byKey = new Map<string, SbomComponentInput>();

  for (const finding of findings) {
    const dep = finding.dependency;
    const name = dep.name.trim();
    const version = dep.version.trim() || 'unknown';
    if (!name) continue;

    const license =
      finding.evaluation.normalizedExpression !== 'UNKNOWN' &&
      finding.evaluation.normalizedExpression !== 'NOASSERTION'
        ? finding.evaluation.normalizedExpression
        : dep.license;

    const key = `${dep.ecosystem}:${name.toLowerCase()}@${version}`;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        packageName: name,
        version,
        ecosystem: dep.ecosystem,
        license,
        licenseSource: dep.licenseSource,
        repository,
        filePath: dep.filePath,
        isDirect: dep.isDirect,
        transitiveVia: dep.transitiveVia,
        decision: finding.evaluation.decision
      });
      continue;
    }

    const mergedLicense = isUsableSpdxExpression(license)
      ? license
      : existing.license ?? license;

    byKey.set(key, {
      ...existing,
      license: mergedLicense,
      licenseSource: dep.licenseSource ?? existing.licenseSource,
      isDirect: existing.isDirect || dep.isDirect,
      transitiveVia: existing.isDirect ? undefined : (dep.transitiveVia ?? existing.transitiveVia),
      decision: existing.decision === 'deny' ? 'deny' : finding.evaluation.decision
    });
  }

  return [...byKey.values()].sort(
    (a, b) =>
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.packageName.localeCompare(b.packageName) ||
      a.version.localeCompare(b.version)
  );
}

function sortComponents(components: readonly SbomComponentInput[]): SbomComponentInput[] {
  return [...components].sort(
    (a, b) =>
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.packageName.localeCompare(b.packageName) ||
      a.version.localeCompare(b.version)
  );
}

/**
 * Generates a valid CycloneDX 1.5 JSON Software Bill of Materials (SBOM).
 */
export function buildCycloneDxSbom(options: SbomBuildOptions): CycloneDxBom {
  const uuid = options.serialUuid ?? crypto.randomUUID();
  const timestamp = normalizeSbomTimestamp(options.generatedAt);
  const toolVersion = options.toolVersion ?? '1.1.0';
  const subjectName = options.repository ?? options.organization;
  const rootVersion = options.rootVersion ?? '1.0.0';
  const rootBomRef = `urn:licenseguard:${sanitizeSpdxIdSegment(subjectName)}`;
  const rootLicenses = buildCycloneDxLicenses(options.rootLicense);
  const items = sortComponents(options.components);

  const components: CycloneDxComponent[] = [];
  const componentRefs: string[] = [];
  const seenRefs = new Set<string>();

  for (const item of items) {
    const purl = buildPackageUrl(item.ecosystem, item.packageName, item.version);
    let bomRef = purl;
    let suffix = 1;
    while (seenRefs.has(bomRef)) {
      bomRef = `${purl}#${suffix++}`;
    }
    seenRefs.add(bomRef);
    componentRefs.push(bomRef);

    const properties: CycloneDxProperty[] = [
      { name: 'licenseguard:ecosystem', value: item.ecosystem },
      {
        name: 'licenseguard:relationship',
        value: item.isDirect === false || item.transitiveVia ? 'transitive' : 'direct'
      }
    ];
    if (item.repository) {
      properties.push({ name: 'licenseguard:repository', value: item.repository });
    }
    if (item.filePath) {
      properties.push({ name: 'licenseguard:filePath', value: item.filePath });
    }
    if (item.transitiveVia) {
      properties.push({ name: 'licenseguard:transitiveVia', value: item.transitiveVia });
    }
    if (item.licenseSource) {
      properties.push({ name: 'licenseguard:licenseSource', value: item.licenseSource });
    }
    if (item.decision) {
      properties.push({ name: 'licenseguard:policyDecision', value: item.decision });
    }

    const licenses = buildCycloneDxLicenses(item.license);
    components.push({
      type: 'library',
      'bom-ref': bomRef,
      name: item.packageName,
      version: item.version,
      purl,
      scope: 'required',
      ...(licenses ? { licenses } : {}),
      properties
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            author: 'Inoetic Pte. Ltd.',
            name: 'LicenseGuard Action',
            version: toolVersion,
            externalReferences: [
              {
                type: 'distribution',
                url: 'https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check'
              },
              {
                type: 'website',
                url: 'https://licenseguard.inoetic.com'
              }
            ]
          }
        ]
      },
      component: {
        type: 'application',
        'bom-ref': rootBomRef,
        name: subjectName,
        version: rootVersion,
        ...(rootLicenses ? { licenses: rootLicenses } : {})
      }
    },
    components,
    dependencies: [
      {
        ref: rootBomRef,
        dependsOn: componentRefs
      },
      ...componentRefs.map((ref) => ({ ref, dependsOn: [] }))
    ]
  };
}

/**
 * Generates a valid SPDX 2.3 JSON Software Bill of Materials (SBOM) document.
 */
export function buildSpdxSbom(options: SbomBuildOptions): SpdxDocument {
  const uuid = options.serialUuid ?? crypto.randomUUID();
  const created = normalizeSbomTimestamp(options.generatedAt);
  const toolVersion = options.toolVersion ?? '1.1.0';
  const subjectName = options.repository ?? options.organization;
  const rootVersion = options.rootVersion ?? '1.0.0';
  const rootSpdxLicense = toSpdxLicenseField(options.rootLicense);
  const safeOrg = sanitizeSpdxIdSegment(options.organization);
  const rootSpdxId = 'SPDXRef-Package-Root';
  const items = sortComponents(options.components);

  const packages: SpdxPackage[] = [
    {
      SPDXID: rootSpdxId,
      name: subjectName,
      versionInfo: rootVersion,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: rootSpdxLicense,
      licenseDeclared: rootSpdxLicense,
      copyrightText: 'NOASSERTION'
    }
  ];

  const relationships: SpdxRelationship[] = [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: rootSpdxId
    }
  ];

  const seenSpdxIds = new Set<string>([rootSpdxId]);

  for (const item of items) {
    const purl = buildPackageUrl(item.ecosystem, item.packageName, item.version);
    const baseId = `SPDXRef-Package-${sanitizeSpdxIdSegment(item.ecosystem)}-${sanitizeSpdxIdSegment(item.packageName)}-${sanitizeSpdxIdSegment(item.version)}`;
    let spdxId = baseId;
    let counter = 1;
    while (seenSpdxIds.has(spdxId)) {
      spdxId = `${baseId}-${counter++}`;
    }
    seenSpdxIds.add(spdxId);

    const spdxLicense = toSpdxLicenseField(item.license);
    const commentParts: string[] = [
      `ecosystem=${item.ecosystem}`,
      `relationship=${item.isDirect === false || item.transitiveVia ? 'transitive' : 'direct'}`
    ];
    if (item.repository) commentParts.push(`repository=${item.repository}`);
    if (item.filePath) commentParts.push(`filePath=${item.filePath}`);
    if (item.transitiveVia) commentParts.push(`transitiveVia=${item.transitiveVia}`);
    if (item.licenseSource) commentParts.push(`licenseSource=${item.licenseSource}`);
    if (item.decision) commentParts.push(`decision=${item.decision}`);

    packages.push({
      SPDXID: spdxId,
      name: item.packageName,
      versionInfo: item.version,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      licenseConcluded: spdxLicense,
      licenseDeclared: spdxLicense,
      copyrightText: 'NOASSERTION',
      externalRefs: [
        {
          referenceCategory: 'PACKAGE-MANAGER',
          referenceType: 'purl',
          referenceLocator: purl
        }
      ],
      comment: commentParts.join('; ')
    });

    relationships.push({
      spdxElementId: rootSpdxId,
      relationshipType: 'DEPENDS_ON',
      relatedSpdxElement: spdxId
    });
  }

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `licenseguard-${sanitizeSpdxIdSegment(subjectName)}-sbom`,
    documentNamespace: `https://licenseguard.inoetic.com/spdx/${safeOrg}/${uuid}`,
    creationInfo: {
      created,
      creators: [`Tool: LicenseGuard-Action-${toolVersion}`, `Organization: ${options.organization}`],
      licenseListVersion: '3.25'
    },
    documentDescribes: [rootSpdxId],
    packages,
    relationships
  };
}
