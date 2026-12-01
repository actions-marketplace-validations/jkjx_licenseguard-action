import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildActionPolicy,
  evaluateDependencyLicense,
  evaluateSpdxExpression,
  normalizeSpdxId,
  parseDenyPackagesInput,
  parseListInput
} from '../src/spdxPolicyEngine';

describe('spdxPolicyEngine — SPDX 2.3 expressions, aliases, overrides & deny-packages', () => {
  const defaultPolicy = buildActionPolicy({});

  it('allows permissive licenses and denies strong/weak copyleft + UNLICENSED by default', () => {
    assert.equal(evaluateSpdxExpression('MIT', defaultPolicy).decision, 'allow');
    assert.equal(evaluateSpdxExpression('Apache-2.0', defaultPolicy).decision, 'allow');
    assert.equal(evaluateSpdxExpression('BSD-3-Clause', defaultPolicy).decision, 'allow');
    assert.equal(evaluateSpdxExpression('ISC', defaultPolicy).decision, 'allow');
    assert.equal(evaluateSpdxExpression('0BSD', defaultPolicy).decision, 'allow');

    assert.equal(evaluateSpdxExpression('GPL-3.0-only', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('GPL-2.0-or-later', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('GPL-3.0+', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('AGPL-3.0-only', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('SSPL-1.0', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('EUPL-1.2', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('LGPL-3.0-only', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('MPL-2.0', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('UNLICENSED', defaultPolicy).decision, 'deny');
    assert.equal(evaluateSpdxExpression('Proprietary', defaultPolicy).decision, 'deny');

    assert.equal(evaluateSpdxExpression('UNKNOWN', defaultPolicy).decision, 'warn');
    assert.equal(evaluateSpdxExpression('SEE LICENSE IN LICENSE.md', defaultPolicy).decision, 'warn');
    assert.equal(evaluateSpdxExpression('CC-BY-SA-4.0', defaultPolicy).decision, 'warn');
  });

  it('distinguishes disjunctive OR (pass via permissive branch) from conjunctive AND (deny)', () => {
    const dualOr = evaluateSpdxExpression('(MIT OR GPL-3.0-only)', defaultPolicy);
    assert.equal(dualOr.decision, 'allow');
    assert.ok(dualOr.allowedLicenses.includes('MIT'));

    const dualOrLegacy = evaluateSpdxExpression('MIT OR GPL-3.0', defaultPolicy);
    assert.equal(dualOrLegacy.decision, 'allow');

    const conjunctiveAnd = evaluateSpdxExpression('(MIT AND GPL-3.0-only)', defaultPolicy);
    assert.equal(conjunctiveAnd.decision, 'deny');
    assert.ok(conjunctiveAnd.deniedLicenses.includes('GPL-3.0-only'));

    const allDeniedOr = evaluateSpdxExpression('(GPL-2.0-only OR AGPL-3.0-only)', defaultPolicy);
    assert.equal(allDeniedOr.decision, 'deny');

    const nestedPass = evaluateSpdxExpression(
      '((MIT OR BSD-3-Clause) AND (Apache-2.0 OR GPL-3.0-only))',
      defaultPolicy
    );
    assert.equal(nestedPass.decision, 'allow');

    const nestedFail = evaluateSpdxExpression(
      '((MIT OR BSD-3-Clause) AND AGPL-3.0-only)',
      defaultPolicy
    );
    assert.equal(nestedFail.decision, 'deny');
  });

  it('normalizes real-world license aliases and legacy + suffixes', () => {
    assert.equal(normalizeSpdxId('Apache 2.0'), 'Apache-2.0');
    assert.equal(normalizeSpdxId('GPL-3.0+'), 'GPL-3.0-or-later');
    assert.equal(normalizeSpdxId('GPLv2'), 'GPL-2.0-only');
    assert.equal(normalizeSpdxId('AGPLv3'), 'AGPL-3.0-only');
    assert.equal(normalizeSpdxId('SEE LICENSE IN LICENSE'), 'UNKNOWN');
    assert.equal(normalizeSpdxId('Proprietary'), 'UNLICENSED');
  });

  it('honors custom denied-licenses and warn-licenses overrides', () => {
    const moderate = buildActionPolicy({
      deniedLicensesRaw: 'GPL-*, AGPL-*, SSPL-1.0',
      warnLicensesRaw: 'LGPL-*, MPL-2.0, UNKNOWN'
    });
    assert.equal(evaluateSpdxExpression('GPL-3.0-only', moderate).decision, 'deny');
    assert.equal(evaluateSpdxExpression('AGPL-3.0-only', moderate).decision, 'deny');
    assert.equal(evaluateSpdxExpression('LGPL-3.0-only', moderate).decision, 'warn');
    assert.equal(evaluateSpdxExpression('MPL-2.0', moderate).decision, 'warn');
    assert.equal(evaluateSpdxExpression('MIT', moderate).decision, 'allow');

    // Explicitly denying a permissive license overrides the default permissive allow list
    const denyMit = buildActionPolicy({
      deniedLicensesRaw: 'MIT, GPL-*'
    });
    assert.equal(evaluateSpdxExpression('MIT', denyMit).decision, 'deny');
    assert.equal(evaluateSpdxExpression('Apache-2.0', denyMit).decision, 'allow');

    // Empty denied-licenses disables license denials cleanly
    const noDeny = buildActionPolicy({ deniedLicensesRaw: '' });
    assert.equal(evaluateSpdxExpression('GPL-3.0-only', noDeny).decision, 'warn');

    // Exact WITH exception in warn-licenses takes precedence over wildcard GPL-* in denied-licenses
    const withException = buildActionPolicy({
      deniedLicensesRaw: 'GPL-*',
      warnLicensesRaw: 'GPL-2.0-only WITH Classpath-exception-2.0, UNKNOWN'
    });
    assert.equal(
      evaluateSpdxExpression('GPL-2.0-only WITH Classpath-exception-2.0', withException).decision,
      'warn'
    );
    assert.equal(evaluateSpdxExpression('GPL-2.0-only', withException).decision, 'deny');
  });

  it('parses list inputs and deny-packages rules across ecosystems, scopes, and versions', () => {
    const parsedList = parseListInput('GPL-*, AGPL-*\n# comment\nSSPL-1.0,  EUPL-*  # trailing');
    assert.deepEqual(parsedList, ['GPL-*', 'AGPL-*', 'SSPL-1.0', 'EUPL-*']);

    const denyRules = parseDenyPackagesInput(`
      # Blocked dependencies
      evil-pkg, @acme/internal-gpl@1.2.3
      rust:copyleft-crate
      go:github.com/evil/driver@v0.4.1
      @scope/any-version
    `);
    assert.deepEqual(denyRules, [
      { name: 'evil-pkg' },
      { name: '@acme/internal-gpl', version: '1.2.3' },
      { name: 'copyleft-crate', ecosystem: 'rust' },
      { name: 'github.com/evil/driver', ecosystem: 'go', version: 'v0.4.1' },
      { name: '@scope/any-version' }
    ]);

    const policy = buildActionPolicy({
      denyPackagesRaw: 'evil-pkg, @acme/internal-gpl@1.2.3, rust:copyleft-crate'
    });

    // Blocks MIT-licensed package if listed in deny-packages
    const blockedNpm = evaluateDependencyLicense(
      {
        name: 'evil-pkg',
        version: '3.0.0',
        ecosystem: 'npm',
        filePath: 'package-lock.json',
        line: 12,
        license: 'MIT',
        licenseSource: 'lockfile_embedded'
      },
      policy
    );
    assert.equal(blockedNpm.evaluation.decision, 'deny');
    assert.match(blockedNpm.evaluation.reason, /deny-packages/);

    // Version-scoped deny-packages matches exact version only
    const wrongVer = evaluateDependencyLicense(
      {
        name: '@acme/internal-gpl',
        version: '2.0.0',
        ecosystem: 'npm',
        filePath: 'package-lock.json',
        line: 20,
        license: 'MIT',
        licenseSource: 'lockfile_embedded'
      },
      policy
    );
    assert.equal(wrongVer.evaluation.decision, 'allow');

    const exactVer = evaluateDependencyLicense(
      {
        name: '@acme/internal-gpl',
        version: '1.2.3',
        ecosystem: 'npm',
        filePath: 'package-lock.json',
        line: 20,
        license: 'MIT',
        licenseSource: 'lockfile_embedded'
      },
      policy
    );
    assert.equal(exactVer.evaluation.decision, 'deny');

    // Blocks inventory-only Cargo.lock crate cleanly even without license metadata
    const blockedRust = evaluateDependencyLicense(
      {
        name: 'copyleft-crate',
        version: '0.5.0',
        ecosystem: 'rust',
        filePath: 'Cargo.lock',
        line: 8,
        licenseSource: 'lockfile_inventory_only',
        isDirect: false,
        transitiveVia: 'Cargo.lock'
      },
      policy
    );
    assert.equal(blockedRust.evaluation.decision, 'deny');
    assert.match(blockedRust.evaluation.reason, /transitive via Cargo\.lock/);
  });
});
