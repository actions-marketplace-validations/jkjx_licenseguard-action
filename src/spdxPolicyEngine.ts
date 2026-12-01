import type {
  ActionPolicyConfig,
  DeniedPackageRule,
  Ecosystem,
  LicenseEvaluationDetail,
  LicenseFinding,
  ParsedDependency
} from './types';

export const PERMISSIVE_LICENSES: readonly string[] = [
  'MIT',
  'MIT-0',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'BSD-3-Clause-Clear',
  '0BSD',
  'ISC',
  'Unlicense',
  'CC0-1.0',
  'BlueOak-1.0.0',
  'Zlib',
  'Python-2.0',
  'PSF-2.0',
  'WTFPL',
  'Artistic-2.0',
  'PostgreSQL',
  'CC-BY-4.0',
  'CC-BY-3.0',
  'BSL-1.0',
  'JSON',
  'OpenSSL',
  'HPND'
];

export const DEFAULT_DENIED_LICENSES: readonly string[] = [
  'GPL-*',
  'AGPL-*',
  'SSPL-1.0',
  'EUPL-*',
  'BUSL-1.1',
  'CPAL-1.0',
  'OSL-3.0',
  'Elastic-2.0',
  'LGPL-*',
  'MPL-2.0',
  'EPL-1.0',
  'EPL-2.0',
  'CDDL-1.0',
  'CDDL-1.1',
  'UNLICENSED'
];

export const DEFAULT_WARN_LICENSES: readonly string[] = ['UNKNOWN', 'CC-BY-SA-4.0'];

const VALID_ECOSYSTEMS = new Set<Ecosystem>(['npm', 'python', 'go', 'rust', 'ruby', 'php']);

/**
 * Common alias normalization for non-canonical real-world manifest license values.
 */
const LICENSE_ALIASES: Record<string, string> = {
  'apache 2': 'Apache-2.0',
  'apache 2.0': 'Apache-2.0',
  'apache-2': 'Apache-2.0',
  'apache2': 'Apache-2.0',
  'apache license 2.0': 'Apache-2.0',
  'mit/x11': 'MIT',
  'the mit license': 'MIT',
  'bsd-2': 'BSD-2-Clause',
  'bsd 2-clause': 'BSD-2-Clause',
  'bsd-3': 'BSD-3-Clause',
  'bsd 3-clause': 'BSD-3-Clause',
  'gpl': 'GPL-3.0-only',
  'gplv2': 'GPL-2.0-only',
  'gpl-2.0': 'GPL-2.0-only',
  'gpl-2.0+': 'GPL-2.0-or-later',
  'gplv2+': 'GPL-2.0-or-later',
  'gplv3': 'GPL-3.0-only',
  'gpl-3.0': 'GPL-3.0-only',
  'gpl-3.0+': 'GPL-3.0-or-later',
  'gplv3+': 'GPL-3.0-or-later',
  'agpl': 'AGPL-3.0-only',
  'agplv3': 'AGPL-3.0-only',
  'agpl-3.0': 'AGPL-3.0-only',
  'agpl-3.0+': 'AGPL-3.0-or-later',
  'lgpl': 'LGPL-3.0-only',
  'lgplv2.1': 'LGPL-2.1-only',
  'lgpl-2.1': 'LGPL-2.1-only',
  'lgpl-2.1+': 'LGPL-2.1-or-later',
  'lgplv3': 'LGPL-3.0-only',
  'lgpl-3.0': 'LGPL-3.0-only',
  'lgpl-3.0+': 'LGPL-3.0-or-later',
  'mpl 2.0': 'MPL-2.0',
  'sspl': 'SSPL-1.0',
  'eupl': 'EUPL-1.2',
  'public domain': 'Unlicense',
  'unlicensed': 'UNLICENSED',
  'proprietary': 'UNLICENSED',
  'unknown': 'UNKNOWN',
  'none': 'UNKNOWN'
};

export function normalizeSpdxId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!trimmed) return 'UNKNOWN';
  if (/^SEE LICENSE IN /i.test(trimmed) || /^CUSTOM$/i.test(trimmed)) {
    return 'UNKNOWN';
  }

  const lower = trimmed.toLowerCase();
  const alias = LICENSE_ALIASES[lower];
  if (alias) return alias;

  // Handle legacy SPDX '+' suffix (e.g. GPL-3.0+ -> GPL-3.0-or-later)
  if (trimmed.endsWith('+')) {
    const base = trimmed.slice(0, -1);
    const baseLower = base.toLowerCase();
    const plusAlias = LICENSE_ALIASES[`${baseLower}+`];
    if (plusAlias) return plusAlias;
    if (/^(A?L?GPL-\d+\.\d+)$/i.test(base)) {
      return `${base.toUpperCase()}-or-later`;
    }
    return `${base}-or-later`;
  }

  return trimmed;
}

/**
 * Parses comma- or newline-separated GitHub Action list inputs, ignoring blank lines and `#` comments.
 */
export function parseListInput(raw: string): string[] {
  const result: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const withoutComment = line.replace(/(^|\s)#.*$/, '').trim();
    if (!withoutComment) continue;
    for (const part of withoutComment.split(',')) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        result.push(trimmed);
      }
    }
  }
  return result;
}

/**
 * Parses `deny-packages` input entries into structured DeniedPackageRule records.
 * Supported formats:
 *   - `pkg-name`
 *   - `@scope/pkg-name`
 *   - `pkg-name@1.2.3`
 *   - `@scope/pkg-name@1.2.3`
 *   - `npm:pkg-name@1.2.3`
 *   - `rust:crate-name`
 *   - `go:github.com/org/mod@v1.0.0`
 */
export function parseDenyPackagesInput(raw: string): DeniedPackageRule[] {
  const items = parseListInput(raw);
  const rules: DeniedPackageRule[] = [];

  for (const item of items) {
    let ecosystem: Ecosystem | undefined;
    let remainder = item;

    const colonIdx = remainder.indexOf(':');
    if (colonIdx > 0) {
      const maybeEco = remainder.slice(0, colonIdx).trim().toLowerCase() as Ecosystem;
      if (VALID_ECOSYSTEMS.has(maybeEco)) {
        ecosystem = maybeEco;
        remainder = remainder.slice(colonIdx + 1).trim();
      }
    }

    if (!remainder) continue;

    let name = remainder;
    let version: string | undefined;

    if (remainder.startsWith('@')) {
      const slashIdx = remainder.indexOf('/');
      if (slashIdx > 1) {
        const versionAt = remainder.indexOf('@', slashIdx + 1);
        if (versionAt > slashIdx + 1) {
          name = remainder.slice(0, versionAt).trim();
          version = remainder.slice(versionAt + 1).trim() || undefined;
        }
      }
    } else {
      const versionAt = remainder.lastIndexOf('@');
      if (versionAt > 0) {
        name = remainder.slice(0, versionAt).trim();
        version = remainder.slice(versionAt + 1).trim() || undefined;
      }
    }

    if (name) {
      rules.push({
        name,
        ...(ecosystem ? { ecosystem } : {}),
        ...(version ? { version } : {})
      });
    }
  }

  return rules;
}

function removeMatches(source: readonly string[], toRemove: readonly string[]): string[] {
  const lowerRemove = new Set(toRemove.map((s) => normalizeSpdxId(s).toLowerCase()));
  return source.filter((item) => !lowerRemove.has(normalizeSpdxId(item).toLowerCase()));
}

/**
 * Builds an ActionPolicyConfig from raw GitHub Action inputs.
 * Explicit `deniedLicensesRaw` / `warnLicensesRaw` override defaults cleanly and remove
 * conflicting entries from the permissive allow list.
 */
export function buildActionPolicy(params: {
  deniedLicensesRaw?: string;
  warnLicensesRaw?: string;
  denyPackagesRaw?: string;
}): ActionPolicyConfig {
  const deny =
    params.deniedLicensesRaw !== undefined
      ? [...new Set(parseListInput(params.deniedLicensesRaw))]
      : [...DEFAULT_DENIED_LICENSES];

  const warnBase =
    params.warnLicensesRaw !== undefined
      ? [...new Set(parseListInput(params.warnLicensesRaw))]
      : [...DEFAULT_WARN_LICENSES];

  const warn = removeMatches(warnBase, deny);
  const allow = removeMatches(removeMatches(PERMISSIVE_LICENSES, warn), deny);
  const denyPackages = parseDenyPackagesInput(params.denyPackagesRaw ?? '');

  return {
    allow,
    warn,
    deny,
    denyPackages
  };
}

// ============================================================================
// SPDX Expression Lexer & Recursive-Descent Parser
// Grammar:
//   expr     := orExpr
//   orExpr   := andExpr ( 'OR' andExpr )*
//   andExpr  := atom ( 'AND' atom )*
//   atom     := '(' expr ')' | licenseId ( 'WITH' exceptionId )?
// ============================================================================

type Token =
  | { type: 'LPAREN' }
  | { type: 'RPAREN' }
  | { type: 'AND' }
  | { type: 'OR' }
  | { type: 'WITH' }
  | { type: 'ID'; value: string };

export type SpdxAst =
  | { kind: 'license'; id: string; exception?: string }
  | { kind: 'and'; left: SpdxAst; right: SpdxAst }
  | { kind: 'or'; left: SpdxAst; right: SpdxAst };

function tokenizeSpdx(expression: string): Token[] {
  const trimmed = expression.trim();
  if (!trimmed) {
    return [{ type: 'ID', value: 'UNKNOWN' }];
  }

  if (!/[()]/.test(trimmed) && !/\b(AND|OR|WITH)\b/i.test(trimmed)) {
    if (LICENSE_ALIASES[trimmed.toLowerCase()] || /^SEE LICENSE IN /i.test(trimmed)) {
      return [{ type: 'ID', value: normalizeSpdxId(trimmed) }];
    }
  }

  const tokens: Token[] = [];
  let i = 0;

  while (i < trimmed.length) {
    const ch = trimmed[i]!;

    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN' });
      i++;
      continue;
    }

    const start = i;
    while (i < trimmed.length && !/[\s()]/.test(trimmed[i]!)) {
      i++;
    }
    const word = trimmed.slice(start, i);
    const upper = word.toUpperCase();

    if (upper === 'AND') {
      tokens.push({ type: 'AND' });
    } else if (upper === 'OR') {
      tokens.push({ type: 'OR' });
    } else if (upper === 'WITH') {
      tokens.push({ type: 'WITH' });
    } else {
      tokens.push({ type: 'ID', value: normalizeSpdxId(word) });
    }
  }

  return tokens.length > 0 ? tokens : [{ type: 'ID', value: 'UNKNOWN' }];
}

export function parseSpdxExpression(expression: string): SpdxAst {
  const tokens = tokenizeSpdx(expression);
  let pos = 0;

  const peek = (): Token | undefined => tokens[pos];
  const consume = (): Token | undefined => tokens[pos++];

  function parseOr(): SpdxAst {
    let left = parseAnd();
    while (peek()?.type === 'OR') {
      consume();
      const right = parseAnd();
      left = { kind: 'or', left, right };
    }
    return left;
  }

  function parseAnd(): SpdxAst {
    let left = parseAtom();
    while (peek()?.type === 'AND') {
      consume();
      const right = parseAtom();
      left = { kind: 'and', left, right };
    }
    return left;
  }

  function parseAtom(): SpdxAst {
    const tok = peek();
    if (!tok) {
      return { kind: 'license', id: 'UNKNOWN' };
    }

    if (tok.type === 'LPAREN') {
      consume();
      const inner = parseOr();
      if (peek()?.type === 'RPAREN') {
        consume();
      }
      return inner;
    }

    if (tok.type === 'ID') {
      consume();
      const id = tok.value;
      if (peek()?.type === 'WITH') {
        consume();
        const exc = peek();
        if (exc && exc.type === 'ID') {
          consume();
          return { kind: 'license', id, exception: exc.value };
        }
      }
      return { kind: 'license', id };
    }

    consume();
    return { kind: 'license', id: 'UNKNOWN' };
  }

  return parseOr();
}

export function formatSpdxAst(ast: SpdxAst): string {
  switch (ast.kind) {
    case 'license':
      return ast.exception ? `${ast.id} WITH ${ast.exception}` : ast.id;
    case 'and':
      return `(${formatSpdxAst(ast.left)} AND ${formatSpdxAst(ast.right)})`;
    case 'or':
      return `(${formatSpdxAst(ast.left)} OR ${formatSpdxAst(ast.right)})`;
  }
}

function matchesRulePattern(licenseId: string, pattern: string): boolean {
  const normId = licenseId.toLowerCase();
  const normPat = normalizeSpdxId(pattern).toLowerCase();

  if (normPat === normId) return true;
  if (normPat.endsWith('*')) {
    const prefix = normPat.slice(0, -1);
    return normId.startsWith(prefix);
  }
  return false;
}

function listMatchesLicense(list: readonly string[], fullId: string, baseId: string): boolean {
  return list.some(
    (rule) =>
      matchesRulePattern(fullId, rule) || (fullId !== baseId && matchesRulePattern(baseId, rule))
  );
}

function evaluateAtomicLicense(
  id: string,
  exception: string | undefined,
  policy: ActionPolicyConfig
): 'allow' | 'warn' | 'deny' {
  const full = exception ? `${id} WITH ${exception}` : id;

  const exactIn = (list: readonly string[]): boolean =>
    list.some((r) => normalizeSpdxId(r).toLowerCase() === full.toLowerCase());

  if (exactIn(policy.allow)) return 'allow';
  if (exactIn(policy.deny)) return 'deny';
  if (exactIn(policy.warn)) return 'warn';

  if (listMatchesLicense(policy.allow, full, id)) return 'allow';
  if (listMatchesLicense(policy.deny, full, id)) return 'deny';
  if (listMatchesLicense(policy.warn, full, id)) return 'warn';

  return 'warn';
}

interface AstEvalResult {
  decision: 'allow' | 'warn' | 'deny';
  matchedLicenses: string[];
  allowedLicenses: string[];
  warnedLicenses: string[];
  deniedLicenses: string[];
  reason: string;
}

function evaluateAst(ast: SpdxAst, policy: ActionPolicyConfig): AstEvalResult {
  if (ast.kind === 'license') {
    const label = ast.exception ? `${ast.id} WITH ${ast.exception}` : ast.id;
    const decision = evaluateAtomicLicense(ast.id, ast.exception, policy);
    const reason =
      decision === 'allow'
        ? `License "${label}" is allowed by policy.`
        : decision === 'deny'
          ? `License "${label}" is prohibited by policy.`
          : `License "${label}" requires review under policy.`;

    return {
      decision,
      matchedLicenses: [label],
      allowedLicenses: decision === 'allow' ? [label] : [],
      warnedLicenses: decision === 'warn' ? [label] : [],
      deniedLicenses: decision === 'deny' ? [label] : [],
      reason
    };
  }

  const left = evaluateAst(ast.left, policy);
  const right = evaluateAst(ast.right, policy);

  const unique = (arr: string[]): string[] => [...new Set(arr)];
  const matchedLicenses = unique([...left.matchedLicenses, ...right.matchedLicenses]);
  const allowedLicenses = unique([...left.allowedLicenses, ...right.allowedLicenses]);
  const warnedLicenses = unique([...left.warnedLicenses, ...right.warnedLicenses]);
  const deniedLicenses = unique([...left.deniedLicenses, ...right.deniedLicenses]);

  if (ast.kind === 'or') {
    if (left.decision === 'allow' || right.decision === 'allow') {
      const chosen = left.decision === 'allow' ? left : right;
      return {
        decision: 'allow',
        matchedLicenses,
        allowedLicenses,
        warnedLicenses,
        deniedLicenses,
        reason: `Dual-licensed OR expression passes via permissive branch (${chosen.allowedLicenses.join(', ')}).`
      };
    }
    if (left.decision === 'warn' || right.decision === 'warn') {
      return {
        decision: 'warn',
        matchedLicenses,
        allowedLicenses,
        warnedLicenses,
        deniedLicenses,
        reason: `No allowed branch in OR expression; best available branch warns (${warnedLicenses.join(', ')}).`
      };
    }
    return {
      decision: 'deny',
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `All branches in OR expression are denied (${deniedLicenses.join(', ')}).`
    };
  }

  if (left.decision === 'deny' || right.decision === 'deny') {
    return {
      decision: 'deny',
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `Conjunctive AND expression fails because denied license(s) apply: ${deniedLicenses.join(', ')}.`
    };
  }
  if (left.decision === 'warn' || right.decision === 'warn') {
    return {
      decision: 'warn',
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `Conjunctive AND expression requires review due to: ${warnedLicenses.join(', ')}.`
    };
  }
  return {
    decision: 'allow',
    matchedLicenses,
    allowedLicenses,
    warnedLicenses,
    deniedLicenses,
    reason: `All branches in conjunctive AND expression are allowed (${allowedLicenses.join(', ')}).`
  };
}

/**
 * Evaluates a raw SPDX expression string against an ActionPolicyConfig.
 */
export function evaluateSpdxExpression(
  rawExpression: string | undefined,
  policy: ActionPolicyConfig
): LicenseEvaluationDetail {
  const effectiveRaw =
    rawExpression && rawExpression.trim().length > 0 ? rawExpression.trim() : 'UNKNOWN';
  const ast = parseSpdxExpression(effectiveRaw);
  const normalizedExpression = formatSpdxAst(ast);
  const res = evaluateAst(ast, policy);

  return {
    rawExpression: effectiveRaw,
    normalizedExpression,
    decision: res.decision,
    matchedLicenses: res.matchedLicenses,
    deniedLicenses: res.deniedLicenses,
    warnedLicenses: res.warnedLicenses,
    allowedLicenses: res.allowedLicenses,
    reason: res.reason
  };
}

function findMatchingDeniedPackage(
  dep: ParsedDependency,
  deniedRules: readonly DeniedPackageRule[]
): DeniedPackageRule | undefined {
  if (deniedRules.length === 0) return undefined;
  return deniedRules.find((rule) => {
    if (rule.name.toLowerCase() !== dep.name.toLowerCase()) return false;
    if (rule.ecosystem && rule.ecosystem !== dep.ecosystem) return false;
    if (rule.version && rule.version !== '*' && rule.version !== dep.version) return false;
    return true;
  });
}

/**
 * Evaluates a single parsed dependency against the policy, including `deny-packages` blocking
 * and clean inventory-only handling for lockfiles lacking embedded SPDX metadata.
 */
export function evaluateDependencyLicense(
  dep: ParsedDependency,
  policy: ActionPolicyConfig
): LicenseFinding {
  const transitiveSuffix = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : '';
  const hasConcreteLicense = Boolean(dep.license && dep.license.trim().length > 0);
  const matchedDenyPkg = findMatchingDeniedPackage(dep, policy.denyPackages);

  // 1. Explicitly denied package names ALWAYS block (even in non-license-bearing lockfiles)
  if (matchedDenyPkg) {
    const baseEval = hasConcreteLicense
      ? evaluateSpdxExpression(dep.license, policy)
      : {
          rawExpression: 'NOASSERTION',
          normalizedExpression: 'NOASSERTION',
          decision: 'deny' as const,
          matchedLicenses: [],
          deniedLicenses: [],
          warnedLicenses: [],
          allowedLicenses: [],
          reason: ''
        };
    return {
      dependency: dep,
      evaluation: {
        ...baseEval,
        decision: 'deny',
        reason: `Package "${dep.name}" is explicitly denied by deny-packages (${matchedDenyPkg.reason ?? 'restricted package'})${transitiveSuffix}.`
      }
    };
  }

  // 2. Non-license-bearing lockfiles (pnpm-lock.yaml, yarn.lock, Cargo.lock, go.sum, poetry.lock)
  //    do NOT embed SPDX strings. Never emit bogus UNKNOWN warnings or violations!
  if (!hasConcreteLicense && dep.licenseSource === 'lockfile_inventory_only') {
    return {
      dependency: dep,
      evaluation: {
        rawExpression: 'NOASSERTION',
        normalizedExpression: 'NOASSERTION',
        decision: 'inventory',
        matchedLicenses: [],
        deniedLicenses: [],
        warnedLicenses: [],
        allowedLicenses: [],
        reason: `Inventoried from ${dep.filePath} for SBOM; license metadata is not embedded in this lockfile format.`
      }
    };
  }

  const baseEval = evaluateSpdxExpression(dep.license, policy);
  const evaluation =
    transitiveSuffix && (baseEval.decision === 'deny' || baseEval.decision === 'warn')
      ? { ...baseEval, reason: `${baseEval.reason}${transitiveSuffix}` }
      : baseEval;

  return {
    dependency: dep,
    evaluation
  };
}

export function evaluateDependencies(
  dependencies: readonly ParsedDependency[],
  policy: ActionPolicyConfig
): LicenseFinding[] {
  return dependencies.map((dep) => evaluateDependencyLicense(dep, policy));
}
