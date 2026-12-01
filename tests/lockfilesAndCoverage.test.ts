import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  DEFAULT_MAX_LOCKFILE_BYTES,
  parseCargoLockfile,
  parseGoSumLockfile,
  parseLockfile,
  parsePackageJson,
  parsePackageLockfile,
  parsePnpmLockfile,
  parsePoetryLockfile,
  parseYarnLockfile
} from '../src/lockfileParsers';
import { scanDirectory } from '../src/scanner';
import { buildActionPolicy } from '../src/spdxPolicyEngine';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('lockfileParsers & scanner — transitive scanning, inventory lockfiles & coverage gating', () => {
  it('detects transitive GPL-3.0-only & AGPL-3.0-only while allowing MIT OR GPL-3.0 in package-lock.json v3', () => {
    const tmp = createTempDir('lg-npm-v3-');
    try {
      fs.writeFileSync(
        path.join(tmp, 'package.json'),
        JSON.stringify(
          {
            name: 'commercial-saas',
            version: '2.1.0',
            license: 'UNLICENSED',
            dependencies: {
              express: '^4.21.0',
              'dual-ok': '^1.0.0'
            }
          },
          null,
          2
        )
      );

      fs.writeFileSync(
        path.join(tmp, 'package-lock.json'),
        JSON.stringify(
          {
            name: 'commercial-saas',
            version: '2.1.0',
            lockfileVersion: 3,
            packages: {
              '': {
                name: 'commercial-saas',
                version: '2.1.0',
                license: 'UNLICENSED',
                dependencies: {
                  express: '^4.21.0',
                  'dual-ok': '^1.0.0'
                }
              },
              'node_modules/express': {
                version: '4.21.1',
                license: 'MIT'
              },
              'node_modules/dual-ok': {
                version: '1.0.0',
                license: '(MIT OR GPL-3.0)'
              },
              'node_modules/hoisted-gpl': {
                version: '2.4.0',
                license: 'GPL-3.0-only'
              },
              'node_modules/express/node_modules/@deep/agpl-pdf': {
                version: '0.9.1',
                license: 'AGPL-3.0-only'
              },
              'node_modules/local-workspace': {
                resolved: 'packages/local-workspace',
                link: true
              }
            }
          },
          null,
          2
        )
      );

      const scan = scanDirectory({
        workingDirectory: tmp,
        workspaceRoot: tmp,
        policy: buildActionPolicy({})
      });

      assert.equal(scan.coverageIncomplete, false);
      // Root UNLICENSED package is NOT flagged as a dependency violation
      assert.equal(scan.findings.length, 4);
      assert.equal(scan.allowedFindings.length, 2);
      assert.equal(scan.deniedFindings.length, 2);
      assert.equal(scan.warnedFindings.length, 0);

      const gpl = scan.deniedFindings.find((f) => f.dependency.name === 'hoisted-gpl');
      assert.ok(gpl);
      assert.equal(gpl.dependency.isDirect, false);
      assert.equal(gpl.dependency.transitiveVia, 'package-lock.json');

      const agpl = scan.deniedFindings.find((f) => f.dependency.name === '@deep/agpl-pdf');
      assert.ok(agpl);
      assert.equal(agpl.dependency.isDirect, false);
      assert.equal(agpl.dependency.transitiveVia, 'package-lock.json');

      const dual = scan.allowedFindings.find((f) => f.dependency.name === 'dual-ok');
      assert.ok(dual);
      assert.equal(dual.evaluation.decision, 'allow');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('extracts SBOM inventory from pnpm-lock.yaml, yarn.lock, Cargo.lock, go.sum, and poetry.lock with ZERO bogus UNKNOWN violations', () => {
    const tmp = createTempDir('lg-inventory-');
    try {
      // 1. pnpm-lock.yaml (v9) + sibling package.json
      fs.mkdirSync(path.join(tmp, 'apps/pnpm-app'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'apps/pnpm-app/package.json'),
        JSON.stringify({
          name: 'pnpm-app',
          dependencies: { express: '^4.19.0', 'local-ui': 'workspace:*' }
        })
      );
      fs.writeFileSync(
        path.join(tmp, 'apps/pnpm-app/pnpm-lock.yaml'),
        [
          "lockfileVersion: '9.0'",
          'importers:',
          '  .:',
          '    dependencies:',
          '      express:',
          '        specifier: ^4.19.0',
          '        version: 4.19.2',
          'packages:',
          '  express@4.19.2:',
          '    resolution: {integrity: sha512-aaa}',
          "  '@scope/sub-dep@1.4.0(react@18.2.0)':",
          '    resolution: {integrity: sha512-bbb}'
        ].join('\n')
      );

      // 2. yarn.lock (Classic v1 + Berry test via subdirectory)
      fs.mkdirSync(path.join(tmp, 'apps/yarn-v1'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'apps/yarn-v1/yarn.lock'),
        [
          '# yarn lockfile v1',
          '',
          '"@babel/core@^7.24.0", "@babel/core@^7.24.4":',
          '  version "7.24.5"',
          '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.24.5.tgz"',
          '',
          'lodash@^4.17.21:',
          '  version "4.17.21"',
          '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"'
        ].join('\n')
      );

      fs.mkdirSync(path.join(tmp, 'apps/yarn-berry'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'apps/yarn-berry/yarn.lock'),
        [
          '__metadata:',
          '  version: 8',
          '',
          '"root-ws@workspace:.":',
          '  version: 0.0.0-use.local',
          '  resolution: "root-ws@workspace:."',
          '',
          '"zod@npm:^3.23.0":',
          '  version: 3.23.8',
          '  resolution: "zod@npm:3.23.8"'
        ].join('\n')
      );

      // 3. Cargo.lock
      fs.mkdirSync(path.join(tmp, 'services/rust-api'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'services/rust-api/Cargo.lock'),
        [
          'version = 3',
          '',
          '[[package]]',
          'name = "serde"',
          'version = "1.0.214"',
          '',
          '[[package]]',
          'name = "tokio"',
          'version = "1.41.0"'
        ].join('\n')
      );

      // 4. go.sum
      fs.mkdirSync(path.join(tmp, 'services/go-worker'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'services/go-worker/go.sum'),
        [
          'github.com/gin-gonic/gin v1.10.0 h1:nTuyha1TYqgedzytsKYqSA+2jac4Wq0WWtu0AhqdlzA=',
          'github.com/gin-gonic/gin v1.10.0/go.mod h1:4PMNQiOhvDRa013RKVbsiNwoyezlm2rm0uX/T7kzp5Y=',
          'golang.org/x/net v0.30.0 h1:abc123='
        ].join('\n')
      );

      // 5. poetry.lock
      fs.mkdirSync(path.join(tmp, 'services/py-ml'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'services/py-ml/poetry.lock'),
        [
          '[[package]]',
          'name = "fastapi"',
          'version = "0.115.6"',
          'groups = ["main"]',
          '',
          '[package.dependencies]',
          'name = "must-not-clobber"',
          'version = "9.9.9"',
          '',
          '[[package]]',
          'name = "pytest"',
          'version = "8.3.3"',
          'groups = ["dev"]',
          '',
          '[metadata]',
          'lock-version = "2.0"'
        ].join('\n')
      );

      const scan = scanDirectory({
        workingDirectory: tmp,
        workspaceRoot: tmp,
        policy: buildActionPolicy({})
      });

      // All 11 dependencies inventoried cleanly with 0 denied and 0 bogus UNKNOWN warnings!
      assert.equal(scan.findings.length, 11);
      assert.equal(scan.inventoryFindings.length, 11);
      assert.equal(scan.deniedFindings.length, 0);
      assert.equal(scan.warnedFindings.length, 0);
      assert.equal(scan.coverageIncomplete, false);

      // Verify ecosystems extracted properly
      const ecosystems = new Set(scan.findings.map((f) => f.dependency.ecosystem));
      assert.deepEqual([...ecosystems].sort(), ['go', 'npm', 'python', 'rust']);

      // Verify poetry subtable did not clobber fastapi
      assert.ok(scan.findings.some((f) => f.dependency.name === 'fastapi' && f.dependency.version === '0.115.6'));
      assert.ok(!scan.findings.some((f) => f.dependency.name === 'must-not-clobber'));

      // Verify deny-packages blocks packages inside these inventory-only lockfiles!
      const blockedScan = scanDirectory({
        workingDirectory: tmp,
        workspaceRoot: tmp,
        policy: buildActionPolicy({
          denyPackagesRaw: 'rust:tokio, go:golang.org/x/net@v0.30.0, fastapi, @scope/sub-dep'
        })
      });
      assert.equal(blockedScan.deniedFindings.length, 4);
      assert.equal(blockedScan.warnedFindings.length, 0);
      assert.equal(blockedScan.inventoryFindings.length, 7);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('parses standalone package.json and enforces deny-packages without throwing on malformed input', () => {
    const pkg = parsePackageJson(
      'package.json',
      JSON.stringify({
        name: 'standalone-pkg',
        version: '0.2.0',
        license: 'MIT',
        dependencies: {
          axios: '^1.7.0',
          'internal-lib': 'workspace:*'
        },
        devDependencies: {
          typescript: '^5.7.2'
        }
      })
    );
    assert.equal(pkg.rootName, 'standalone-pkg');
    assert.equal(pkg.rootVersion, '0.2.0');
    assert.equal(pkg.rootLicense, 'MIT');
    assert.equal(pkg.dependencies.length, 2);
    assert.ok(pkg.dependencies.some((d) => d.name === 'axios' && d.isDev === false));
    assert.ok(pkg.dependencies.some((d) => d.name === 'typescript' && d.isDev === true));

    const bad = parsePackageJson('package.json', '{invalid json');
    assert.equal(bad.dependencies.length, 0);
    assert.ok(bad.parseWarnings[0]?.includes('Invalid JSON'));
  });

  it('enforces max-lockfile-bytes safety gate across all lockfiles and sets coverageIncomplete', () => {
    assert.equal(DEFAULT_MAX_LOCKFILE_BYTES, 2 * 1024 * 1024);

    // Direct parser byte cap enforcement across all 6 lockfile types
    const bigPayload = 'x'.repeat(2048);
    for (const file of [
      'package-lock.json',
      'pnpm-lock.yaml',
      'yarn.lock',
      'Cargo.lock',
      'go.sum',
      'poetry.lock'
    ]) {
      const res = parseLockfile(file, bigPayload, { maxBytes: 512 });
      assert.ok(res);
      assert.equal(res.exceededSizeLimit, true);
      assert.equal(res.truncated, true);
      assert.equal(res.entries.length, 0);
      assert.match(res.parseWarnings[0] ?? '', /exceeded/);
    }

    // Filesystem scanner stat-before-read coverageIncomplete gate
    const tmp = createTempDir('lg-oversized-');
    try {
      const lockContent = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'big-app', version: '1.0.0' },
          'node_modules/a': { version: '1.0.0', license: 'MIT' },
          'node_modules/b': { version: '1.0.0', license: 'MIT' },
          'node_modules/c': { version: '1.0.0', license: 'MIT' }
        }
      });
      fs.writeFileSync(path.join(tmp, 'package-lock.json'), lockContent);

      const scan = scanDirectory({
        workingDirectory: tmp,
        workspaceRoot: tmp,
        policy: buildActionPolicy({}),
        maxLockfileBytes: 64
      });

      assert.equal(scan.coverageIncomplete, true);
      assert.deepEqual(scan.truncatedLockfiles, ['package-lock.json']);
      assert.equal(scan.coverageWarnings.length, 1);
      assert.match(scan.coverageWarnings[0] ?? '', /64-byte safety limit/);
      assert.equal(scan.findings.length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('handles individual lockfile parser edge cases (package-lock v1, pnpm v5, go.sum invalid hash, Cargo.lock & poetry.lock)', () => {
    const v1 = parsePackageLockfile(
      'package-lock.json',
      JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          top: {
            version: '1.0.0',
            dependencies: {
              nested: { version: '2.0.0', license: 'GPL-3.0-only' }
            }
          }
        }
      })
    );
    assert.equal(v1.entries.length, 2);
    assert.equal(v1.entries[0]?.licenseSource, 'lockfile_inventory_only');
    assert.equal(v1.entries[1]?.licenseSource, 'lockfile_embedded');
    assert.equal(v1.entries[1]?.transitiveVia, 'package-lock.json');

    const pnpmV5 = parsePnpmLockfile(
      'pnpm-lock.yaml',
      'packages:\n  /@scope/legacy/1.2.3_peer@1.0.0:\n    dev: true\n'
    );
    assert.equal(pnpmV5.entries.length, 1);
    assert.equal(pnpmV5.entries[0]?.packageName, '@scope/legacy');
    assert.equal(pnpmV5.entries[0]?.version, '1.2.3');
    assert.equal(pnpmV5.entries[0]?.isDev, true);

    const yarn = parseYarnLockfile('yarn.lock', 'foo@^1.0.0:\n  version "1.0.2"\n');
    assert.equal(yarn.entries.length, 1);
    assert.equal(yarn.entries[0]?.packageName, 'foo');

    const cargo = parseCargoLockfile('Cargo.lock', '[[package]]\nname = "anyhow"\nversion = "1.0.93"\n');
    assert.equal(cargo.entries.length, 1);

    const gosum = parseGoSumLockfile('go.sum', 'example.com/bad v1.0.0 not-a-hash\n');
    assert.equal(gosum.entries.length, 0);
    assert.equal(gosum.parseWarnings.length, 1);

    const poetry = parsePoetryLockfile(
      'poetry.lock',
      '[[package]]\nname = "black"\nversion = "24.10.0"\ncategory = "dev"\n'
    );
    assert.equal(poetry.entries.length, 1);
    assert.equal(poetry.entries[0]?.isDev, true);

    // package-lock.json v2 (has both packages map and legacy dependencies map)
    const v2 = parsePackageLockfile(
      'package-lock.json',
      JSON.stringify({
        name: 'v2-app',
        version: '1.0.0',
        lockfileVersion: 2,
        packages: {
          '': { name: 'v2-app', version: '1.0.0', dependencies: { chalk: '^5.0.0' } },
          'node_modules/chalk': { version: '5.3.0', license: 'MIT' },
          'node_modules/nested-gpl': { version: '0.4.0', license: 'GPL-2.0-only' }
        },
        dependencies: {
          chalk: { version: '5.3.0' },
          'nested-gpl': { version: '0.4.0' }
        }
      })
    );
    assert.equal(v2.entries.length, 2);
    assert.equal(v2.entries.find((e) => e.packageName === 'chalk')?.isDirect, true);
    assert.equal(v2.entries.find((e) => e.packageName === 'nested-gpl')?.isDirect, false);
    assert.equal(v2.entries.find((e) => e.packageName === 'nested-gpl')?.licenseExpression, 'GPL-2.0-only');
  });
});
