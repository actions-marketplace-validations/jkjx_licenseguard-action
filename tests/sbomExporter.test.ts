import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildCycloneDxSbom,
  buildPackageUrl,
  buildSbomComponentsFromFindings,
  buildSpdxSbom
} from '../src/sbomExporter';
import type { LicenseFinding } from '../src/types';

describe('sbomExporter — CycloneDX 1.5 & SPDX 2.3 JSON generation', () => {
  const sampleFindings: LicenseFinding[] = [
    {
      dependency: {
        name: '@scope/ui-kit',
        version: '2.3.1',
        ecosystem: 'npm',
        filePath: 'package-lock.json',
        line: 15,
        license: 'MIT',
        licenseSource: 'lockfile_embedded',
        isDirect: true
      },
      evaluation: {
        rawExpression: 'MIT',
        normalizedExpression: 'MIT',
        decision: 'allow',
        matchedLicenses: ['MIT'],
        deniedLicenses: [],
        warnedLicenses: [],
        allowedLicenses: ['MIT'],
        reason: 'License "MIT" is allowed by policy.'
      }
    },
    {
      dependency: {
        name: 'github.com/gin-gonic/gin',
        version: 'v1.10.0',
        ecosystem: 'go',
        filePath: 'go.sum',
        line: 1,
        licenseSource: 'lockfile_inventory_only',
        isDirect: false,
        transitiveVia: 'go.sum'
      },
      evaluation: {
        rawExpression: 'NOASSERTION',
        normalizedExpression: 'NOASSERTION',
        decision: 'inventory',
        matchedLicenses: [],
        deniedLicenses: [],
        warnedLicenses: [],
        allowedLicenses: [],
        reason: 'Inventoried from go.sum for SBOM.'
      }
    },
    {
      dependency: {
        name: 'serde',
        version: '1.0.214',
        ecosystem: 'rust',
        filePath: 'Cargo.lock',
        line: 4,
        licenseSource: 'lockfile_inventory_only',
        isDirect: false,
        transitiveVia: 'Cargo.lock'
      },
      evaluation: {
        rawExpression: 'NOASSERTION',
        normalizedExpression: 'NOASSERTION',
        decision: 'inventory',
        matchedLicenses: [],
        deniedLicenses: [],
        warnedLicenses: [],
        allowedLicenses: [],
        reason: 'Inventoried from Cargo.lock for SBOM.'
      }
    }
  ];

  it('builds canonical PURLs across all supported ecosystems', () => {
    assert.equal(buildPackageUrl('npm', 'express', '4.21.1'), 'pkg:npm/express@4.21.1');
    assert.equal(buildPackageUrl('npm', '@scope/ui-kit', '2.3.1'), 'pkg:npm/%40scope/ui-kit@2.3.1');
    assert.equal(
      buildPackageUrl('go', 'github.com/gin-gonic/gin', 'v1.10.0'),
      'pkg:golang/github.com/gin-gonic/gin@v1.10.0'
    );
    assert.equal(buildPackageUrl('rust', 'serde', '1.0.214'), 'pkg:cargo/serde@1.0.214');
    assert.equal(buildPackageUrl('python', 'fastapi', '0.115.6'), 'pkg:pypi/fastapi@0.115.6');
  });

  it('generates valid CycloneDX 1.5 JSON with PURLs, licenses, properties, and dependency graph', () => {
    const components = buildSbomComponentsFromFindings(sampleFindings, 'acme/platform');
    const bom = buildCycloneDxSbom({
      organization: 'acme',
      repository: 'acme/platform',
      rootVersion: '3.0.0',
      rootLicense: 'MIT',
      components,
      generatedAt: '2026-12-01T10:20:30.456Z',
      serialUuid: '11111111-2222-4333-8444-555555555555'
    });

    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.5');
    assert.equal(bom.serialNumber, 'urn:uuid:11111111-2222-4333-8444-555555555555');
    assert.equal(bom.version, 1);
    assert.equal(bom.metadata.timestamp, '2026-12-01T10:20:30Z');
    assert.equal(bom.metadata.tools.components[0]?.author, 'Inoetic Pte. Ltd.');
    assert.equal(bom.metadata.tools.components[0]?.version, '1.1.0');
    assert.deepEqual(bom.metadata.tools.components[0]?.externalReferences, [
      {
        type: 'distribution',
        url: 'https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check'
      },
      {
        type: 'website',
        url: 'https://licenseguard.inoetic.com'
      }
    ]);
    assert.equal(bom.metadata.component.name, 'acme/platform');
    assert.equal(bom.metadata.component.version, '3.0.0');
    assert.deepEqual(bom.metadata.component.licenses, [{ expression: 'MIT' }]);

    assert.equal(bom.components.length, 3);
    // Deterministic sorting by ecosystem: go, npm, rust
    assert.equal(bom.components[0]?.name, 'github.com/gin-gonic/gin');
    assert.equal(bom.components[0]?.purl, 'pkg:golang/github.com/gin-gonic/gin@v1.10.0');
    assert.equal(bom.components[0]?.licenses, undefined);

    assert.equal(bom.components[1]?.name, '@scope/ui-kit');
    assert.deepEqual(bom.components[1]?.licenses, [{ expression: 'MIT' }]);

    assert.equal(bom.components[2]?.name, 'serde');
    assert.equal(bom.components[2]?.purl, 'pkg:cargo/serde@1.0.214');

    // Dependency graph root depends on all 3 components
    assert.equal(bom.dependencies.length, 4);
    assert.equal(bom.dependencies[0]?.dependsOn.length, 3);
  });

  it('generates valid SPDX 2.3 JSON with NOASSERTION for inventory-only lockfiles and externalRefs PURLs', () => {
    const components = buildSbomComponentsFromFindings(sampleFindings, 'acme/platform');
    const doc = buildSpdxSbom({
      organization: 'acme',
      repository: 'acme/platform',
      rootVersion: '3.0.0',
      components,
      generatedAt: '2026-12-01T10:20:30.999Z',
      serialUuid: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    });

    assert.equal(doc.spdxVersion, 'SPDX-2.3');
    assert.equal(doc.dataLicense, 'CC0-1.0');
    assert.equal(doc.SPDXID, 'SPDXRef-DOCUMENT');
    assert.equal(
      doc.documentNamespace,
      'https://licenseguard.inoetic.com/spdx/acme/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
    );
    assert.equal(doc.creationInfo.created, '2026-12-01T10:20:30Z');
    assert.deepEqual(doc.documentDescribes, ['SPDXRef-Package-Root']);

    // Root + 3 component packages
    assert.equal(doc.packages.length, 4);
    const npmPkg = doc.packages.find((p) => p.name === '@scope/ui-kit');
    assert.ok(npmPkg);
    assert.equal(npmPkg.licenseDeclared, 'MIT');
    assert.equal(npmPkg.licenseConcluded, 'MIT');
    assert.equal(npmPkg.externalRefs?.[0]?.referenceLocator, 'pkg:npm/%40scope/ui-kit@2.3.1');

    const goPkg = doc.packages.find((p) => p.name === 'github.com/gin-gonic/gin');
    assert.ok(goPkg);
    assert.equal(goPkg.licenseDeclared, 'NOASSERTION');
    assert.equal(goPkg.licenseConcluded, 'NOASSERTION');

    // 1 DESCRIBES + 3 DEPENDS_ON relationships
    assert.equal(doc.relationships.length, 4);
    assert.equal(doc.relationships[0]?.relationshipType, 'DESCRIBES');
    assert.equal(
      doc.relationships.filter((r) => r.relationshipType === 'DEPENDS_ON').length,
      3
    );
  });
});
