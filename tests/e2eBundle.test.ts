import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const BUNDLE_PATH = path.join(REPO_ROOT, 'dist', 'index.js');

function parseGitHubOutput(raw: string): Record<string, string> {
  const result: Record<string, string> = {};
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (!line) continue;
    const heredocIdx = line.indexOf('<<');
    const eqIdx = line.indexOf('=');
    if (heredocIdx > 0 && (eqIdx === -1 || heredocIdx < eqIdx)) {
      const key = line.slice(0, heredocIdx);
      const delimiter = line.slice(heredocIdx + 2);
      const valueLines: string[] = [];
      i++;
      while (i < lines.length && lines[i] !== delimiter) {
        valueLines.push(lines[i] ?? '');
        i++;
      }
      result[key] = valueLines.join('\n');
    } else if (eqIdx > 0) {
      result[line.slice(0, eqIdx)] = line.slice(eqIdx + 1);
    }
  }
  return result;
}

function runBundledAction(params: {
  cwd: string;
  env?: Record<string, string>;
}): {
  status: number | null;
  stdout: string;
  stderr: string;
  outputs: Record<string, string>;
  summary: string;
} {
  const metaDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-gha-meta-'));
  const outputFile = path.join(metaDir, 'github_output');
  const summaryFile = path.join(metaDir, 'github_summary');
  fs.writeFileSync(outputFile, '', 'utf8');
  fs.writeFileSync(summaryFile, '', 'utf8');

  try {
    const proc = spawnSync(process.execPath, [BUNDLE_PATH], {
      cwd: params.cwd,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH ?? '',
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        GITHUB_REPOSITORY: 'acme-corp/payments-service',
        GITHUB_REPOSITORY_OWNER: 'acme-corp',
        ...params.env
      }
    });

    const outputsRaw = fs.readFileSync(outputFile, 'utf8');
    const summary = fs.readFileSync(summaryFile, 'utf8');

    return {
      status: proc.status,
      stdout: proc.stdout ?? '',
      stderr: proc.stderr ?? '',
      outputs: parseGitHubOutput(outputsRaw),
      summary
    };
  } finally {
    fs.rmSync(metaDir, { recursive: true, force: true });
  }
}

describe('E2E — bundled dist/index.js execution with GITHUB_OUTPUT & GITHUB_STEP_SUMMARY', () => {
  it('verifies dist/index.js exists and passes cleanly on a multi-ecosystem fixture while generating CycloneDX + SPDX SBOMs', () => {
    assert.ok(fs.existsSync(BUNDLE_PATH), `Expected bundle at ${BUNDLE_PATH}`);

    const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-e2e-pass-'));
    try {
      fs.writeFileSync(
        path.join(fixtureDir, 'package-lock.json'),
        JSON.stringify(
          {
            name: 'payments-service',
            version: '1.4.0',
            lockfileVersion: 3,
            packages: {
              '': {
                name: 'payments-service',
                version: '1.4.0',
                license: 'UNLICENSED',
                dependencies: { express: '^4.21.0' }
              },
              'node_modules/express': { version: '4.21.1', license: 'MIT' },
              'node_modules/dual-lib': { version: '2.0.0', license: '(MIT OR GPL-3.0-only)' }
            }
          },
          null,
          2
        )
      );

      fs.writeFileSync(
        path.join(fixtureDir, 'Cargo.lock'),
        'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.214"\n'
      );

      fs.writeFileSync(
        path.join(fixtureDir, 'go.sum'),
        'github.com/gin-gonic/gin v1.10.0 h1:abc=\ngithub.com/gin-gonic/gin v1.10.0/go.mod h1:def=\n'
      );

      const res = runBundledAction({
        cwd: fixtureDir,
        env: {
          'INPUT_SBOM-FORMAT': 'both',
          'INPUT_SBOM-OUTPUT-DIR': 'out-sboms'
        }
      });

      assert.equal(res.status, 0, `Unexpected stderr: ${res.stderr}\nstdout: ${res.stdout}`);
      assert.equal(res.outputs.status, 'pass');
      assert.equal(res.outputs['total-dependencies'], '4');
      assert.equal(res.outputs['denied-count'], '0');
      assert.equal(res.outputs['warn-count'], '0');
      assert.equal(res.outputs['sbom-cyclonedx-path'], 'out-sboms/sbom.cdx.json');
      assert.equal(res.outputs['sbom-spdx-path'], 'out-sboms/sbom.spdx.json');

      // Validate CycloneDX 1.5 file on disk
      const cdxPath = path.join(fixtureDir, res.outputs['sbom-cyclonedx-path']!);
      assert.ok(fs.existsSync(cdxPath));
      const cdx = JSON.parse(fs.readFileSync(cdxPath, 'utf8'));
      assert.equal(cdx.bomFormat, 'CycloneDX');
      assert.equal(cdx.specVersion, '1.5');
      assert.equal(cdx.components.length, 4);
      assert.equal(cdx.metadata.tools.components[0].version, '1.1.0');
      assert.deepEqual(cdx.metadata.tools.components[0].externalReferences, [
        {
          type: 'distribution',
          url: 'https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check'
        },
        {
          type: 'website',
          url: 'https://licenseguard.inoetic.com'
        }
      ]);

      // Validate SPDX 2.3 file on disk
      const spdxPath = path.join(fixtureDir, res.outputs['sbom-spdx-path']!);
      assert.ok(fs.existsSync(spdxPath));
      const spdx = JSON.parse(fs.readFileSync(spdxPath, 'utf8'));
      assert.equal(spdx.spdxVersion, 'SPDX-2.3');
      assert.equal(spdx.dataLicense, 'CC0-1.0');
      assert.equal(spdx.packages.length, 5); // root + 4 deps

      // Validate Job Summary Markdown
      assert.match(res.summary, /PASSED/);
      assert.match(res.summary, /SBOM Inventory Lockfiles/);
      assert.match(
        res.summary,
        /https:\/\/licenseguard\.inoetic\.com\/\?utm_source=github-action&amp;utm_medium=job-summary/
      );
      assert.match(res.summary, /\/licenseguard allow/);
      assert.doesNotMatch(res.summary, /utm_medium=denied-tip/);
    } finally {
      fs.rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it('fails with exit code 1 and emits ::error annotations on transitive copyleft & deny-packages violations', () => {
    const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-e2e-fail-'));
    try {
      fs.mkdirSync(path.join(fixtureDir, 'apps/web'), { recursive: true });
      fs.writeFileSync(
        path.join(fixtureDir, 'apps/web/package-lock.json'),
        JSON.stringify(
          {
            name: 'web',
            lockfileVersion: 3,
            packages: {
              '': { name: 'web', dependencies: { react: '^18.3.1' } },
              'node_modules/react': { version: '18.3.1', license: 'MIT' },
              'node_modules/hidden-agpl': { version: '1.2.0', license: 'AGPL-3.0-only' }
            }
          },
          null,
          2
        )
      );
      fs.writeFileSync(
        path.join(fixtureDir, 'apps/web/poetry.lock'),
        '[[package]]\nname = "pymupdf"\nversion = "1.24.10"\ngroups = ["main"]\n'
      );

      // 1. fail-on-violation: true -> exits 1
      const failRes = runBundledAction({
        cwd: fixtureDir,
        env: {
          'INPUT_WORKING-DIRECTORY': 'apps/web',
          'INPUT_DENY-PACKAGES': 'python:pymupdf',
          'INPUT_FAIL-ON-VIOLATION': 'true',
          'INPUT_SBOM-FORMAT': 'none'
        }
      });

      assert.equal(failRes.status, 1);
      assert.equal(failRes.outputs.status, 'fail');
      assert.equal(failRes.outputs['total-dependencies'], '3');
      assert.equal(failRes.outputs['denied-count'], '2');
      assert.equal(failRes.outputs['sbom-cyclonedx-path'], '');
      assert.equal(failRes.outputs['sbom-spdx-path'], '');
      assert.match(failRes.stdout, /::error file=apps\/web\/package-lock\.json/);
      assert.match(failRes.stdout, /::error file=apps\/web\/poetry\.lock/);
      assert.match(failRes.summary, /FAILED/);
      assert.match(failRes.summary, /hidden-agpl@1\.2\.0/);
      assert.match(failRes.summary, /pymupdf@1\.24\.10/);
      assert.match(
        failRes.summary,
        /https:\/\/licenseguard\.inoetic\.com\/\?utm_source=github-action&utm_medium=denied-tip#waitlist/
      );

      // 2. fail-on-violation: false -> exits 0 in audit/report-only mode
      const auditRes = runBundledAction({
        cwd: fixtureDir,
        env: {
          'INPUT_WORKING-DIRECTORY': 'apps/web',
          'INPUT_DENY-PACKAGES': 'python:pymupdf',
          'INPUT_FAIL-ON-VIOLATION': 'false',
          'INPUT_SBOM-FORMAT': 'none'
        }
      });

      assert.equal(auditRes.status, 0);
      assert.equal(auditRes.outputs.status, 'fail');
      assert.equal(auditRes.outputs['denied-count'], '2');
      assert.match(auditRes.stdout, /::warning file=apps\/web\/package-lock\.json/);
      assert.doesNotMatch(auditRes.stdout, /::error /);
    } finally {
      fs.rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it('fails loudly on coverageIncomplete when a lockfile exceeds max-lockfile-bytes', () => {
    const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-e2e-cap-'));
    try {
      fs.writeFileSync(
        path.join(fixtureDir, 'pnpm-lock.yaml'),
        "lockfileVersion: '9.0'\npackages:\n" + '  pkg@1.0.0:\n    resolution: {}\n'.repeat(30)
      );

      const res = runBundledAction({
        cwd: fixtureDir,
        env: {
          'INPUT_MAX-LOCKFILE-BYTES': '128',
          'INPUT_FAIL-ON-VIOLATION': 'true',
          'INPUT_SBOM-FORMAT': 'none'
        }
      });

      assert.equal(res.status, 1);
      assert.equal(res.outputs.status, 'fail');
      assert.equal(res.outputs['denied-count'], '0');
      assert.match(res.stdout, /::error file=pnpm-lock\.yaml,line=1,title=Incomplete Scan Coverage::/);
      assert.match(res.summary, /FAILED \(INCOMPLETE COVERAGE\)/);
      assert.match(res.summary, /Incomplete Scan Coverage/);
    } finally {
      fs.rmSync(fixtureDir, { recursive: true, force: true });
    }
  });

  it('handles empty directories, invalid inputs, and nonexistent working-directory gracefully', () => {
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lg-e2e-empty-'));
    try {
      const emptyRes = runBundledAction({
        cwd: emptyDir,
        env: { 'INPUT_SBOM-FORMAT': 'none' }
      });
      assert.equal(emptyRes.status, 0);
      assert.equal(emptyRes.outputs.status, 'pass');
      assert.equal(emptyRes.outputs['total-dependencies'], '0');
      assert.match(emptyRes.stdout, /::notice title=LicenseGuard%3A No lockfiles found::/);

      const badFormatRes = runBundledAction({
        cwd: emptyDir,
        env: { 'INPUT_SBOM-FORMAT': 'xml' }
      });
      assert.equal(badFormatRes.status, 1);
      assert.match(badFormatRes.stdout, /::error title=LicenseGuard Action Error::Invalid sbom-format/);

      const missingDirRes = runBundledAction({
        cwd: emptyDir,
        env: { 'INPUT_WORKING-DIRECTORY': 'does-not-exist' }
      });
      assert.equal(missingDirRes.status, 1);
      assert.match(missingDirRes.stdout, /Working directory does not exist/);
    } finally {
      fs.rmSync(emptyDir, { recursive: true, force: true });
    }
  });
});
