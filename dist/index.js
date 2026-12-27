"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.ts
var index_exports = {};
__export(index_exports, {
  runAction: () => runAction
});
module.exports = __toCommonJS(index_exports);
var import_node_fs3 = __toESM(require("node:fs"));
var import_node_path4 = __toESM(require("node:path"));

// src/githubActions.ts
var import_node_crypto = __toESM(require("node:crypto"));
var import_node_fs = __toESM(require("node:fs"));
var import_node_os = __toESM(require("node:os"));
var import_node_path2 = __toESM(require("node:path"));

// src/lockfileParsers.ts
var import_node_path = __toESM(require("node:path"));
var DEFAULT_MAX_LOCKFILE_BYTES = 2 * 1024 * 1024;
var DEFAULT_MAX_LOCKFILE_LINES = 1e5;
var DEFAULT_MAX_LOCKFILE_PACKAGES = 1e4;
var LOCKFILE_ECOSYSTEM_MAP = {
  "package-lock.json": "npm",
  "pnpm-lock.yaml": "npm",
  "yarn.lock": "npm",
  "Cargo.lock": "rust",
  "go.sum": "go",
  "poetry.lock": "python"
};
function detectLockfileType(filePath) {
  const normalized = filePath.replace(/\\/g, "/");
  const lower = import_node_path.default.posix.basename(normalized).toLowerCase();
  if (lower === "package-lock.json") return "package-lock.json";
  if (lower === "pnpm-lock.yaml") return "pnpm-lock.yaml";
  if (lower === "yarn.lock") return "yarn.lock";
  if (lower === "cargo.lock") return "Cargo.lock";
  if (lower === "go.sum") return "go.sum";
  if (lower === "poetry.lock") return "poetry.lock";
  return null;
}
function isSupportedLockfile(filePath) {
  return detectLockfileType(filePath) !== null;
}
function detectSupportedFileType(filePath) {
  const lockType = detectLockfileType(filePath);
  if (lockType) return lockType;
  const normalized = filePath.replace(/\\/g, "/");
  const lower = import_node_path.default.posix.basename(normalized).toLowerCase();
  if (lower === "package.json") return "package.json";
  return null;
}
function getEcosystemForFileType(fileType) {
  if (fileType === "package.json") return "npm";
  return LOCKFILE_ECOSYSTEM_MAP[fileType];
}
function resolveBounds(options) {
  const maxBytes = options?.maxBytes !== void 0 && Number.isFinite(options.maxBytes) && options.maxBytes > 0 ? Math.floor(options.maxBytes) : DEFAULT_MAX_LOCKFILE_BYTES;
  const maxLines = options?.maxLines !== void 0 && Number.isFinite(options.maxLines) && options.maxLines > 0 ? Math.floor(options.maxLines) : DEFAULT_MAX_LOCKFILE_LINES;
  const maxPackages = options?.maxPackages !== void 0 && Number.isFinite(options.maxPackages) && options.maxPackages > 0 ? Math.floor(options.maxPackages) : DEFAULT_MAX_LOCKFILE_PACKAGES;
  return { maxBytes, maxLines, maxPackages };
}
function buildOversizedLockfileWarning(filePath, byteLength, maxBytes) {
  return `Lockfile "${filePath}" (${byteLength} bytes) exceeded the ${maxBytes}-byte safety limit; transitive dependency scan skipped.`;
}
function checkByteSizeCap(lockfileType, filePath, content, maxBytes) {
  const byteLength = Buffer.byteLength(content, "utf8");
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
function toParsedDependency(filePath, entry) {
  return {
    name: entry.packageName,
    version: entry.version,
    ecosystem: entry.ecosystem,
    filePath,
    line: entry.line,
    ...entry.licenseExpression !== void 0 ? { license: entry.licenseExpression } : {},
    licenseSource: entry.licenseSource,
    ...entry.isDev !== void 0 ? { isDev: entry.isDev } : {},
    ...entry.isDirect !== void 0 ? { isDirect: entry.isDirect } : {},
    ...entry.transitiveVia !== void 0 ? { transitiveVia: entry.transitiveVia } : {}
  };
}
function normalizeDirectSet(names) {
  const result = /* @__PURE__ */ new Set();
  if (!names) return result;
  for (const name of names) {
    const trimmed = name.trim().toLowerCase();
    if (trimmed) result.add(trimmed);
  }
  return result;
}
function extractJsonLicense(rawLicense, rawLicenses) {
  if (typeof rawLicense === "string") {
    const trimmed = rawLicense.trim();
    return trimmed.length > 0 ? trimmed : void 0;
  }
  if (Array.isArray(rawLicense)) {
    const parts = rawLicense.map((item) => {
      if (typeof item === "string") return item.trim();
      if (item && typeof item === "object" && "type" in item && typeof item.type === "string") {
        return item.type.trim();
      }
      return "";
    }).filter((s) => s.length > 0);
    if (parts.length === 1) return parts[0];
    if (parts.length > 1) return `(${parts.join(" OR ")})`;
    return void 0;
  }
  if (rawLicense && typeof rawLicense === "object" && "type" in rawLicense) {
    const typeVal = rawLicense.type;
    if (typeof typeVal === "string" && typeVal.trim().length > 0) {
      return typeVal.trim();
    }
  }
  if (Array.isArray(rawLicenses)) {
    return extractJsonLicense(rawLicenses);
  }
  return void 0;
}
function extractNpmPackageNameFromPath(pkgPath, explicitName) {
  if (explicitName && explicitName.trim().length > 0) {
    return explicitName.trim();
  }
  const marker = "node_modules/";
  const idx = pkgPath.lastIndexOf(marker);
  if (idx >= 0) {
    return pkgPath.slice(idx + marker.length);
  }
  return pkgPath;
}
function buildJsonKeyLineIndex(lines, maxLines) {
  const index = /* @__PURE__ */ new Map();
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
      const key = JSON.parse(rawKey);
      if (typeof key === "string" && !index.has(key)) {
        index.set(key, i + 1);
      }
    } catch {
    }
  }
  return index;
}
function findLineNumber(lines, needle, startIndex = 0) {
  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i];
    if (line !== void 0 && line.includes(needle)) {
      return i + 1;
    }
  }
  return 1;
}
function findJsonKeyLine(lines, key, startIndex = 0) {
  const escaped = JSON.stringify(key);
  for (let i = startIndex; i < lines.length; i++) {
    const line = lines[i];
    if (line !== void 0 && line.includes(`${escaped}:`)) {
      return i + 1;
    }
  }
  return findLineNumber(lines, escaped, startIndex);
}
function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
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
    if (ch === "#" && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}
function unquoteYamlOrYarnScalar(raw) {
  const trimmed = raw.trim();
  if (trimmed.length >= 2) {
    if (trimmed.startsWith('"') && trimmed.endsWith('"') || trimmed.startsWith("'") && trimmed.endsWith("'")) {
      return trimmed.slice(1, -1).trim();
    }
  }
  return trimmed;
}
function splitLinesBounded(content, maxLines, filePath, warnings) {
  const allLines = content.split(/\r?\n/);
  if (allLines.length > maxLines) {
    warnings.push(
      `Lockfile "${filePath}" exceeded the ${maxLines}-line safety cap (${allLines.length} lines); scan truncated.`
    );
    return { lines: allLines.slice(0, maxLines), truncated: true };
  }
  return { lines: allLines, truncated: false };
}
function parsePackageJson(filePath, content) {
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const dependencies = [];
  const lines = content.split(/\r?\n/);
  let parsed;
  try {
    const raw = JSON.parse(content);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {
        ecosystem: "npm",
        filePath,
        fileType: "package.json",
        isLockfile: false,
        dependencies: [],
        parseWarnings: ["package.json root must be a JSON object"],
        truncated: false,
        exceededSizeLimit: false,
        byteLength
      };
    }
    parsed = raw;
  } catch (err) {
    return {
      ecosystem: "npm",
      filePath,
      fileType: "package.json",
      isLockfile: false,
      dependencies: [],
      parseWarnings: [`Invalid JSON in ${filePath}: ${err.message}`],
      truncated: false,
      exceededSizeLimit: false,
      byteLength
    };
  }
  const rootName = typeof parsed.name === "string" && parsed.name.trim().length > 0 ? parsed.name.trim() : void 0;
  const rootVersion = typeof parsed.version === "string" && parsed.version.trim().length > 0 ? parsed.version.trim() : void 0;
  const rootLicense = extractJsonLicense(parsed.license, parsed.licenses);
  const sections = [
    { key: "dependencies", isDev: false },
    { key: "optionalDependencies", isDev: false },
    { key: "peerDependencies", isDev: false },
    { key: "devDependencies", isDev: true }
  ];
  const seen = /* @__PURE__ */ new Set();
  for (const section of sections) {
    const sectionObj = parsed[section.key];
    if (!sectionObj || typeof sectionObj !== "object" || Array.isArray(sectionObj)) {
      continue;
    }
    const sectionStartLine = Math.max(0, findJsonKeyLine(lines, section.key) - 1);
    for (const [name, versionRaw] of Object.entries(sectionObj)) {
      if (typeof versionRaw !== "string") continue;
      const version = versionRaw.trim();
      if (version.startsWith("workspace:") || version.startsWith("file:") || version.startsWith("link:")) {
        continue;
      }
      const dedupeKey = `${name.toLowerCase()}@${version}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      dependencies.push({
        name,
        version: version || "*",
        ecosystem: "npm",
        filePath,
        line: findJsonKeyLine(lines, name, sectionStartLine),
        licenseSource: "manifest",
        isDev: section.isDev,
        isDirect: true
      });
    }
  }
  return {
    ecosystem: "npm",
    filePath,
    fileType: "package.json",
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
function parsePackageLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("package-lock.json", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const entries = [];
  let truncated = false;
  let parsed;
  try {
    const raw = JSON.parse(content);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {
        lockfileType: "package-lock.json",
        ecosystem: "npm",
        filePath,
        entries: [],
        dependencies: [],
        truncated: false,
        exceededSizeLimit: false,
        byteLength,
        parseWarnings: ["package-lock.json root must be a JSON object"]
      };
    }
    parsed = raw;
  } catch (err) {
    return {
      lockfileType: "package-lock.json",
      ecosystem: "npm",
      filePath,
      entries: [],
      dependencies: [],
      truncated: false,
      exceededSizeLimit: false,
      byteLength,
      parseWarnings: [`Invalid JSON in ${filePath}: ${err.message}`]
    };
  }
  const lines = content.split(/\r?\n/);
  const keyLineIndex = buildJsonKeyLineIndex(lines, maxLines);
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  let rootName = typeof parsed.name === "string" && parsed.name.trim().length > 0 ? parsed.name.trim() : void 0;
  let rootVersion = typeof parsed.version === "string" && parsed.version.trim().length > 0 ? parsed.version.trim() : void 0;
  let rootLicense;
  const seen = /* @__PURE__ */ new Set();
  const packagesObj = parsed.packages;
  if (packagesObj && typeof packagesObj === "object" && !Array.isArray(packagesObj)) {
    const packagesMap = packagesObj;
    const rootMetaRaw = packagesMap[""];
    if (rootMetaRaw && typeof rootMetaRaw === "object" && !Array.isArray(rootMetaRaw)) {
      const rootMeta = rootMetaRaw;
      if (!rootName && typeof rootMeta.name === "string" && rootMeta.name.trim().length > 0) {
        rootName = rootMeta.name.trim();
      }
      if (!rootVersion && typeof rootMeta.version === "string" && rootMeta.version.trim().length > 0) {
        rootVersion = rootMeta.version.trim();
      }
      rootLicense = extractJsonLicense(rootMeta.license, rootMeta.licenses);
      for (const sectionKey of [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies"
      ]) {
        const sec = rootMeta[sectionKey];
        if (sec && typeof sec === "object" && !Array.isArray(sec)) {
          for (const depName of Object.keys(sec)) {
            directNames.add(depName.trim().toLowerCase());
          }
        }
      }
    }
    const hasExplicitDirectList = directNames.size > 0;
    for (const [pkgPath, metaRaw] of Object.entries(packagesMap)) {
      if (pkgPath === "") continue;
      if (!metaRaw || typeof metaRaw !== "object" || Array.isArray(metaRaw)) {
        continue;
      }
      const meta = metaRaw;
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
      const explicitName = typeof meta.name === "string" ? meta.name : void 0;
      const packageName = extractNpmPackageNameFromPath(pkgPath, explicitName);
      const version = typeof meta.version === "string" ? meta.version.trim() : "unknown";
      const licenseExpression = extractJsonLicense(meta.license, meta.licenses);
      const isDev = Boolean(meta.dev === true || meta.devOptional === true);
      const lastNodeModules = pkgPath.lastIndexOf("node_modules/");
      const isNestedNodeModules = lastNodeModules > 0 && pkgPath.slice(0, lastNodeModules).includes("node_modules/");
      const isDirect = isNestedNodeModules ? false : hasExplicitDirectList ? directNames.has(packageName.toLowerCase()) : true;
      const dedupeKey = `${packageName}@${version}::${licenseExpression ?? ""}::${isDev}`;
      if (seen.has(dedupeKey)) {
        continue;
      }
      seen.add(dedupeKey);
      const line = keyLineIndex.get(pkgPath) ?? 1;
      entries.push({
        packageName,
        version,
        licenseExpression,
        licenseSource: "lockfile_embedded",
        ecosystem: "npm",
        line,
        isDev,
        isDirect,
        ...!isDirect ? { transitiveVia: lockfileBasename } : {}
      });
    }
  } else if (parsed.dependencies && typeof parsed.dependencies === "object" && !Array.isArray(parsed.dependencies)) {
    const MAX_V1_DEPTH = 32;
    const walkV1 = (depsMap, depth) => {
      if (depth > MAX_V1_DEPTH || truncated) return;
      for (const [packageName, metaRaw] of Object.entries(depsMap)) {
        if (truncated) return;
        if (!metaRaw || typeof metaRaw !== "object" || Array.isArray(metaRaw)) {
          continue;
        }
        const meta = metaRaw;
        const version = typeof meta.version === "string" ? meta.version.trim() : "unknown";
        const licenseExpression = extractJsonLicense(meta.license, meta.licenses);
        const isDev = Boolean(meta.dev === true);
        const isDirect = depth === 0 && (directNames.size === 0 || directNames.has(packageName.toLowerCase()));
        const dedupeKey = `${packageName}@${version}::${licenseExpression ?? ""}::${isDev}`;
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
            licenseSource: licenseExpression !== void 0 ? "lockfile_embedded" : "lockfile_inventory_only",
            ecosystem: "npm",
            line: keyLineIndex.get(packageName) ?? 1,
            isDev,
            isDirect,
            ...!isDirect ? { transitiveVia: lockfileBasename } : {}
          });
        }
        if (meta.dependencies && typeof meta.dependencies === "object" && !Array.isArray(meta.dependencies)) {
          walkV1(meta.dependencies, depth + 1);
        }
      }
    };
    walkV1(parsed.dependencies, 0);
  } else {
    warnings.push(`No packages or dependencies section found in ${filePath}`);
  }
  return {
    lockfileType: "package-lock.json",
    ecosystem: "npm",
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
function parsePnpmPackageKey(rawKey) {
  let key = unquoteYamlOrYarnScalar(rawKey);
  if (key.startsWith("/")) {
    key = key.slice(1);
  }
  if (!key) return null;
  if (key.startsWith("link:") || key.startsWith("file:") || key.startsWith("workspace:")) {
    return null;
  }
  const parenIdx = key.indexOf("(");
  if (parenIdx > 0) {
    key = key.slice(0, parenIdx);
  }
  if (key.startsWith("@")) {
    const firstSlash2 = key.indexOf("/");
    if (firstSlash2 <= 1 || firstSlash2 >= key.length - 1) return null;
    const afterScope = key.slice(firstSlash2 + 1);
    const nextAt = afterScope.indexOf("@");
    const nextSlash = afterScope.indexOf("/");
    if (nextAt > 0 && (nextSlash === -1 || nextAt < nextSlash)) {
      const packageName = key.slice(0, firstSlash2 + 1 + nextAt);
      const rawVersion = afterScope.slice(nextAt + 1);
      const version = (rawVersion.split("_")[0] ?? "").trim();
      if (!packageName || !version) return null;
      return { packageName, version };
    }
    if (nextSlash > 0) {
      const packageName = key.slice(0, firstSlash2 + 1 + nextSlash);
      const rawVersion = afterScope.slice(nextSlash + 1);
      const version = (rawVersion.split("_")[0] ?? "").trim();
      if (!packageName || !version) return null;
      return { packageName, version };
    }
    return null;
  }
  const firstAt = key.indexOf("@");
  const firstSlash = key.indexOf("/");
  if (firstAt > 0 && (firstSlash === -1 || firstAt < firstSlash)) {
    const packageName = key.slice(0, firstAt);
    const rawVersion = key.slice(firstAt + 1);
    const version = (rawVersion.split("_")[0] ?? "").trim();
    if (!packageName || !version) return null;
    return { packageName, version };
  }
  if (firstSlash > 0) {
    const packageName = key.slice(0, firstSlash);
    const rawVersion = key.slice(firstSlash + 1);
    const version = (rawVersion.split("_")[0] ?? "").trim();
    if (!packageName || !version) return null;
    return { packageName, version };
  }
  return null;
}
function parsePnpmLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("pnpm-lock.yaml", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
  let topSection = "";
  let inImporterDepSection = false;
  let importerDepIndent = -1;
  let packageEntryIndent = -1;
  let currentPkg = null;
  const flushCurrent = () => {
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
          ...currentPkg.licenseExpression !== void 0 ? { licenseExpression: currentPkg.licenseExpression } : {},
          licenseSource: "lockfile_inventory_only",
          ecosystem: "npm",
          line: currentPkg.line,
          isDev: currentPkg.isDev,
          isDirect,
          ...!isDirect ? { transitiveVia: lockfileBasename } : {}
        });
      }
    }
    currentPkg = null;
  };
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    if (indent === 0) {
      flushCurrent();
      inImporterDepSection = false;
      importerDepIndent = -1;
      packageEntryIndent = -1;
      const colonIdx = trimmed.indexOf(":");
      topSection = colonIdx > 0 ? unquoteYamlOrYarnScalar(trimmed.slice(0, colonIdx)) : "";
      continue;
    }
    if (topSection === "dependencies" || topSection === "devDependencies" || topSection === "optionalDependencies") {
      if (indent === 2 && trimmed.includes(":")) {
        const keyPart = trimmed.slice(0, trimmed.indexOf(":"));
        const depName = unquoteYamlOrYarnScalar(keyPart);
        if (depName) directNames.add(depName.toLowerCase());
      }
      continue;
    }
    if (topSection === "importers") {
      if (trimmed === "dependencies:" || trimmed === "devDependencies:" || trimmed === "optionalDependencies:") {
        inImporterDepSection = true;
        importerDepIndent = indent;
        continue;
      }
      if (inImporterDepSection) {
        if (indent <= importerDepIndent) {
          inImporterDepSection = false;
        } else if (indent === importerDepIndent + 2 && trimmed.includes(":")) {
          const keyPart = trimmed.slice(0, trimmed.indexOf(":"));
          const depName = unquoteYamlOrYarnScalar(keyPart);
          if (depName) directNames.add(depName.toLowerCase());
        }
      }
      continue;
    }
    if (topSection !== "packages") continue;
    if (packageEntryIndent === -1) {
      packageEntryIndent = indent;
    }
    if (indent === packageEntryIndent && trimmed.endsWith(":")) {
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
      if (trimmed.startsWith("dev:")) {
        const val = unquoteYamlOrYarnScalar(trimmed.slice("dev:".length)).toLowerCase();
        if (val === "true") currentPkg.isDev = true;
      } else if (trimmed.startsWith("license:")) {
        const lic = unquoteYamlOrYarnScalar(trimmed.slice("license:".length));
        if (lic) currentPkg.licenseExpression = lic;
      } else if (trimmed.startsWith("name:") && indent === packageEntryIndent + 2) {
        const explicitName = unquoteYamlOrYarnScalar(trimmed.slice("name:".length));
        if (explicitName) currentPkg.packageName = explicitName;
      } else if (trimmed.startsWith("version:") && indent === packageEntryIndent + 2) {
        const explicitVer = unquoteYamlOrYarnScalar(trimmed.slice("version:".length));
        if (explicitVer) currentPkg.version = explicitVer;
      }
    }
  }
  flushCurrent();
  return {
    lockfileType: "pnpm-lock.yaml",
    ecosystem: "npm",
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}
function extractYarnPackageNameFromHeader(headerWithoutColon) {
  let candidate = headerWithoutColon.trim();
  if (!candidate) return null;
  candidate = unquoteYamlOrYarnScalar(candidate);
  const commaIdx = candidate.indexOf(",");
  if (commaIdx > 0) {
    candidate = candidate.slice(0, commaIdx).trim();
  }
  candidate = unquoteYamlOrYarnScalar(candidate);
  if (!candidate) return null;
  if (candidate.startsWith("@")) {
    const slashIdx = candidate.indexOf("/");
    if (slashIdx <= 1) return null;
    const atIdx2 = candidate.indexOf("@", slashIdx + 1);
    if (atIdx2 <= slashIdx + 1) return null;
    return candidate.slice(0, atIdx2).trim();
  }
  const atIdx = candidate.indexOf("@");
  if (atIdx <= 0) return null;
  return candidate.slice(0, atIdx).trim();
}
function parseYarnLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("yarn.lock", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
  let currentPkg = null;
  let inSubSection = false;
  let blockIndent = -1;
  const flushCurrent = () => {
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
            ...currentPkg.licenseExpression !== void 0 ? { licenseExpression: currentPkg.licenseExpression } : {},
            licenseSource: "lockfile_inventory_only",
            ecosystem: "npm",
            line: currentPkg.line,
            isDev: false,
            isDirect,
            ...!isDirect ? { transitiveVia: lockfileBasename } : {}
          });
        }
      }
    }
    currentPkg = null;
    inSubSection = false;
    blockIndent = -1;
  };
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i] ?? "";
    const trimmed = rawLine.trim();
    if (!trimmed) {
      flushCurrent();
      continue;
    }
    if (trimmed.startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;
    if (indent === 0) {
      flushCurrent();
      if (truncated && entries.length >= maxPackages) break;
      if (trimmed === "__metadata:" || !trimmed.endsWith(":")) {
        continue;
      }
      const headerBody = trimmed.slice(0, -1).trim();
      const packageName = extractYarnPackageNameFromHeader(headerBody);
      if (packageName) {
        currentPkg = {
          packageName,
          isWorkspaceRoot: headerBody.includes("@workspace:."),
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
    if (trimmed.endsWith(":")) {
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
      if (resVal.includes("@workspace:")) {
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
    lockfileType: "yarn.lock",
    ecosystem: "npm",
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}
function parseCargoLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("Cargo.lock", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
  let inPackage = false;
  let currentName;
  let currentVersion;
  let currentLicense;
  let currentLine = 1;
  const flush = () => {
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
            ...currentLicense !== void 0 ? { licenseExpression: currentLicense } : {},
            licenseSource: "lockfile_inventory_only",
            ecosystem: "rust",
            line: currentLine,
            isDev: false,
            isDirect,
            ...!isDirect ? { transitiveVia: lockfileBasename } : {}
          });
        }
      }
    }
    currentName = void 0;
    currentVersion = void 0;
    currentLicense = void 0;
  };
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const clean = stripTomlComment(lines[i] ?? "").trim();
    if (!clean) continue;
    if (clean === "[[package]]") {
      flush();
      if (truncated && entries.length >= maxPackages) break;
      inPackage = true;
      currentLine = lineNum;
      continue;
    }
    if (clean.startsWith("[")) {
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
    lockfileType: "Cargo.lock",
    ecosystem: "rust",
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}
function parseGoSumLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("go.sum", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) {
      warnings.push(`Malformed go.sum line ${i + 1}: expected "<module> <version> <hash>"`);
      continue;
    }
    const modulePath = parts[0].trim();
    const rawVersion = parts[1].trim();
    const hash = parts[2].trim();
    if (!modulePath || !rawVersion || !hash) continue;
    if (!hash.startsWith("h1:")) {
      warnings.push(`Unexpected hash format in go.sum on line ${i + 1}`);
      continue;
    }
    const version = rawVersion.endsWith("/go.mod") ? rawVersion.slice(0, -"/go.mod".length) : rawVersion;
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
      licenseSource: "lockfile_inventory_only",
      ecosystem: "go",
      line: i + 1,
      isDev: false,
      isDirect,
      ...!isDirect ? { transitiveVia: lockfileBasename } : {}
    });
  }
  return {
    lockfileType: "go.sum",
    ecosystem: "go",
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}
function parsePoetryLockfile(filePath, content, options) {
  const { maxBytes, maxLines, maxPackages } = resolveBounds(options);
  const oversized = checkByteSizeCap("poetry.lock", filePath, content, maxBytes);
  if (oversized) return oversized;
  const byteLength = Buffer.byteLength(content, "utf8");
  const warnings = [];
  const { lines, truncated: linesTruncated } = splitLinesBounded(
    content,
    maxLines,
    filePath,
    warnings
  );
  let truncated = linesTruncated;
  const lockfileBasename = import_node_path.default.posix.basename(filePath.replace(/\\/g, "/"));
  const directNames = normalizeDirectSet(options?.directDependencies);
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
  let inPackageHeader = false;
  let currentName;
  let currentVersion;
  let currentLicense;
  let currentIsDev = false;
  let currentLine = 1;
  const flush = () => {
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
            ...currentLicense !== void 0 ? { licenseExpression: currentLicense } : {},
            licenseSource: "lockfile_inventory_only",
            ecosystem: "python",
            line: currentLine,
            isDev: currentIsDev,
            isDirect,
            ...!isDirect ? { transitiveVia: lockfileBasename } : {}
          });
        }
      }
    }
    currentName = void 0;
    currentVersion = void 0;
    currentLicense = void 0;
    currentIsDev = false;
  };
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const clean = stripTomlComment(lines[i] ?? "").trim();
    if (!clean) continue;
    if (clean === "[[package]]") {
      flush();
      if (truncated && entries.length >= maxPackages) break;
      inPackageHeader = true;
      currentLine = lineNum;
      continue;
    }
    if (clean.startsWith("[")) {
      if (clean.startsWith("[package.")) {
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
      if (cat === "dev" || cat === "test") {
        currentIsDev = true;
      }
      continue;
    }
    const groupsMatch = /^groups\s*=\s*\[([^\]]*)\]/.exec(clean);
    if (groupsMatch && groupsMatch[1] !== void 0) {
      const groupItems = groupsMatch[1].split(",").map((s) => unquoteYamlOrYarnScalar(s).toLowerCase()).filter(Boolean);
      if (groupItems.length > 0 && !groupItems.includes("main")) {
        currentIsDev = true;
      }
    }
  }
  flush();
  return {
    lockfileType: "poetry.lock",
    ecosystem: "python",
    filePath,
    entries,
    dependencies: entries.map((e) => toParsedDependency(filePath, e)),
    truncated,
    exceededSizeLimit: false,
    byteLength,
    parseWarnings: warnings
  };
}
function parseLockfile(filePath, content, options) {
  const lockfileType = detectLockfileType(filePath);
  if (!lockfileType) return null;
  switch (lockfileType) {
    case "package-lock.json":
      return parsePackageLockfile(filePath, content, options);
    case "pnpm-lock.yaml":
      return parsePnpmLockfile(filePath, content, options);
    case "yarn.lock":
      return parseYarnLockfile(filePath, content, options);
    case "Cargo.lock":
      return parseCargoLockfile(filePath, content, options);
    case "go.sum":
      return parseGoSumLockfile(filePath, content, options);
    case "poetry.lock":
      return parsePoetryLockfile(filePath, content, options);
  }
}
function parseSupportedFile(filePath, content, lockfileOptions) {
  const fileType = detectSupportedFileType(filePath);
  if (!fileType) return null;
  if (fileType === "package.json") {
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

// src/githubActions.ts
var MAX_ERROR_ANNOTATIONS = 50;
var MAX_WARNING_ANNOTATIONS = 25;
var MAX_SUMMARY_DENIED_ROWS = 50;
var MAX_SUMMARY_WARN_ROWS = 25;
var UPGRADE_FOOTER = '<sub>Need org-wide policy enforcement, PR comment waivers (<code>/licenseguard allow</code>), hardcoded secret blocking, and automated SOC2 / SBOM compliance APIs? Upgrade to the <a href="https://licenseguard.inoetic.com/?utm_source=github-action&amp;utm_medium=job-summary">LicenseGuard GitHub App</a> by <a href="https://inoetic.com/trust/">Inoetic</a>.</sub>';
var DENIED_TIP_LINE = "> **Tip:** Need temporary audited PR exceptions (`/licenseguard allow <pkg> --expires YYYY-MM-DD`) or a starter `.licenseguard.yml`? [Get the free policy template & GitHub App updates](https://licenseguard.inoetic.com/?utm_source=github-action&utm_medium=denied-tip#waitlist).";
function getRawInput(name, env = process.env) {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const value = env[key];
  if (value === void 0) return void 0;
  return value.trim();
}
function parseBooleanInput(raw, defaultValue, name) {
  if (raw === void 0 || raw === "") return defaultValue;
  const lower = raw.toLowerCase();
  if (lower === "true" || lower === "1" || lower === "yes") return true;
  if (lower === "false" || lower === "0" || lower === "no") return false;
  throw new Error(`Invalid boolean value for input "${name}": "${raw}". Expected true or false.`);
}
function parsePositiveIntInput(raw, defaultValue, name) {
  if (raw === void 0 || raw === "") return defaultValue;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive integer for input "${name}": "${raw}".`);
  }
  return parsed;
}
function parseSbomFormatInput(raw) {
  if (raw === void 0 || raw === "") return "cyclonedx";
  const lower = raw.toLowerCase();
  if (lower === "cyclonedx" || lower === "spdx" || lower === "both" || lower === "none") {
    return lower;
  }
  throw new Error(
    `Invalid sbom-format "${raw}". Supported values: cyclonedx, spdx, both, none.`
  );
}
function readActionInputs(env = process.env) {
  const workingDirectory = getRawInput("working-directory", env) || ".";
  const deniedLicensesRaw = getRawInput("denied-licenses", env);
  const warnLicensesRaw = getRawInput("warn-licenses", env);
  const denyPackagesRaw = getRawInput("deny-packages", env) ?? "";
  const failOnViolation = parseBooleanInput(
    getRawInput("fail-on-violation", env),
    true,
    "fail-on-violation"
  );
  const sbomFormat = parseSbomFormatInput(getRawInput("sbom-format", env));
  const sbomOutputDir = getRawInput("sbom-output-dir", env) || "licenseguard-sbom";
  const maxLockfileBytes = parsePositiveIntInput(
    getRawInput("max-lockfile-bytes", env),
    DEFAULT_MAX_LOCKFILE_BYTES,
    "max-lockfile-bytes"
  );
  return {
    workingDirectory,
    deniedLicensesRaw,
    warnLicensesRaw,
    denyPackagesRaw,
    failOnViolation,
    sbomFormat,
    sbomOutputDir,
    maxLockfileBytes
  };
}
function escapeCommandData(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeCommandProperty(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A").replace(/:/g, "%3A").replace(/,/g, "%2C");
}
function formatWorkflowCommand(level, message, props) {
  const propParts = [];
  if (props?.file) {
    propParts.push(`file=${escapeCommandProperty(props.file)}`);
  }
  if (props?.line !== void 0 && props.line >= 1) {
    propParts.push(`line=${Math.floor(props.line)}`);
  }
  if (props?.title) {
    propParts.push(`title=${escapeCommandProperty(props.title)}`);
  }
  const propSegment = propParts.length > 0 ? ` ${propParts.join(",")}` : "";
  return `::${level}${propSegment}::${escapeCommandData(message)}`;
}
function writeGitHubOutputs(outputs, env = process.env) {
  const outputFile = env.GITHUB_OUTPUT;
  if (!outputFile) return;
  const entries = [
    ["status", outputs.status],
    ["total-dependencies", String(outputs.totalDependencies)],
    ["denied-count", String(outputs.deniedCount)],
    ["warn-count", String(outputs.warnCount)],
    ["sbom-cyclonedx-path", outputs.sbomCycloneDxPath],
    ["sbom-spdx-path", outputs.sbomSpdxPath]
  ];
  const lines = [];
  for (const [key, value] of entries) {
    if (!value.includes("\n") && !value.includes("\r")) {
      lines.push(`${key}=${value}`);
    } else {
      const delimiter = `ghadelimiter_${import_node_crypto.default.randomBytes(16).toString("hex")}`;
      lines.push(`${key}<<${delimiter}${import_node_os.default.EOL}${value}${import_node_os.default.EOL}${delimiter}`);
    }
  }
  import_node_fs.default.appendFileSync(outputFile, `${lines.join(import_node_os.default.EOL)}${import_node_os.default.EOL}`, "utf8");
}
function writeGitHubStepSummary(markdown, env = process.env) {
  const summaryFile = env.GITHUB_STEP_SUMMARY;
  if (!summaryFile) return;
  import_node_fs.default.appendFileSync(summaryFile, `${markdown}${import_node_os.default.EOL}`, "utf8");
}
function escapeMarkdownCell(value) {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim();
}
function formatDependencyLabel(finding) {
  const dep = finding.dependency;
  const base = `\`${dep.name}@${dep.version}\``;
  return dep.transitiveVia ? `${base} (transitive via \`${dep.transitiveVia}\`)` : base;
}
function buildJobSummaryMarkdown(params) {
  const { scan, outputs, failOnViolation } = params;
  let badge;
  if (outputs.status === "fail") {
    badge = scan.coverageIncomplete && scan.deniedFindings.length === 0 ? "FAILED (INCOMPLETE COVERAGE)" : failOnViolation ? "FAILED" : "VIOLATIONS DETECTED (NON-BLOCKING)";
  } else if (scan.warnedFindings.length > 0) {
    badge = "PASSED (WITH WARNINGS)";
  } else {
    badge = "PASSED";
  }
  const sbomPaths = [];
  if (outputs.sbomCycloneDxPath) sbomPaths.push(`CycloneDX 1.5 (\`${outputs.sbomCycloneDxPath}\`)`);
  if (outputs.sbomSpdxPath) sbomPaths.push(`SPDX 2.3 (\`${outputs.sbomSpdxPath}\`)`);
  const sbomSummary = sbomPaths.length > 0 ? sbomPaths.join(", ") : "Disabled (`none`)";
  const depsBreakdown = scan.inventoryFindings.length > 0 ? `${outputs.totalDependencies} (${outputs.totalDependencies - scan.inventoryFindings.length} license-evaluated, ${scan.inventoryFindings.length} SBOM inventory-only)` : String(outputs.totalDependencies);
  const lines = [
    `## LicenseGuard OSS License & SBOM Check \u2014 **${badge}**`,
    "",
    "| Metric | Value |",
    "| --- | --- |",
    `| **Files Scanned** | ${scan.scannedFiles.length} |`,
    `| **Dependencies Scanned** | ${depsBreakdown} |`,
    `| **Denied Violations** | ${outputs.deniedCount} |`,
    `| **Warnings** | ${outputs.warnCount} |`,
    `| **Scan Coverage** | ${scan.coverageIncomplete ? "Incomplete (lockfile size/entry cap exceeded)" : "Complete"} |`,
    `| **SBOMs Generated** | ${sbomSummary} |`,
    `| **Scan Duration** | ${scan.durationMs}ms (deterministic, zero LLM tokens) |`,
    ""
  ];
  if (scan.coverageIncomplete && scan.coverageWarnings.length > 0) {
    lines.push("> [!WARNING]");
    lines.push("> **Incomplete Scan Coverage:** One or more lockfiles exceeded safety bounds and could not be fully scanned:");
    for (const warning of scan.coverageWarnings) {
      lines.push(`> - ${escapeMarkdownCell(warning)}`);
    }
    lines.push("");
  }
  if (scan.inventoryFindings.length > 0) {
    const countsByFile = /* @__PURE__ */ new Map();
    for (const f of scan.inventoryFindings) {
      const fp = f.dependency.filePath;
      countsByFile.set(fp, (countsByFile.get(fp) ?? 0) + 1);
    }
    const fileSummaries = [...countsByFile.entries()].map(
      ([fp, count]) => `\`${fp}\` (${count} ${count === 1 ? "package" : "packages"})`
    );
    lines.push("> [!NOTE]");
    lines.push(
      `> **SBOM Inventory Lockfiles:** Extracted ${scan.inventoryFindings.length} dependencies from ${fileSummaries.join(", ")}. These lockfile formats do not embed SPDX license metadata, so no false \`UNKNOWN\` violations were emitted; use \`deny-packages\` to block restricted packages across all lockfiles.`
    );
    lines.push("");
  }
  if (scan.deniedFindings.length > 0) {
    lines.push("### Denied Violations");
    lines.push("| Package | Ecosystem | License | Location | Reason |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const f of scan.deniedFindings.slice(0, MAX_SUMMARY_DENIED_ROWS)) {
      const d = f.dependency;
      lines.push(
        `| ${formatDependencyLabel(f)} | \`${d.ecosystem}\` | \`${f.evaluation.normalizedExpression}\` | \`${d.filePath}:${d.line}\` | ${escapeMarkdownCell(f.evaluation.reason)} |`
      );
    }
    if (scan.deniedFindings.length > MAX_SUMMARY_DENIED_ROWS) {
      lines.push(
        `| _...and ${scan.deniedFindings.length - MAX_SUMMARY_DENIED_ROWS} more denied violations_ | | | | |`
      );
    }
    lines.push("");
    lines.push(DENIED_TIP_LINE);
    lines.push("");
  }
  if (scan.warnedFindings.length > 0) {
    lines.push("### Warnings (Review Recommended)");
    lines.push("| Package | Ecosystem | License | Location |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of scan.warnedFindings.slice(0, MAX_SUMMARY_WARN_ROWS)) {
      const d = f.dependency;
      lines.push(
        `| ${formatDependencyLabel(f)} | \`${d.ecosystem}\` | \`${f.evaluation.normalizedExpression}\` | \`${d.filePath}:${d.line}\` |`
      );
    }
    if (scan.warnedFindings.length > MAX_SUMMARY_WARN_ROWS) {
      lines.push(
        `| _...and ${scan.warnedFindings.length - MAX_SUMMARY_WARN_ROWS} more warnings_ | | | |`
      );
    }
    lines.push("");
  }
  if (scan.deniedFindings.length === 0 && !scan.coverageIncomplete) {
    if (scan.scannedFiles.length === 0) {
      lines.push(
        "No supported manifests or lockfiles (`package-lock.json`, `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `Cargo.lock`, `go.sum`, `poetry.lock`) were found in the target directory."
      );
    } else {
      lines.push("No prohibited copyleft licenses or denied packages were detected.");
    }
    lines.push("");
  }
  lines.push("---");
  lines.push(UPGRADE_FOOTER);
  return lines.join("\n");
}
function formatOutputRelativePath(absFilePath, workspaceRoot) {
  const rel = import_node_path2.default.relative(workspaceRoot, absFilePath);
  if (rel && !rel.startsWith("..") && !import_node_path2.default.isAbsolute(rel)) {
    return rel.replace(/\\/g, "/");
  }
  return absFilePath.replace(/\\/g, "/");
}

// src/sbomExporter.ts
var import_node_crypto2 = __toESM(require("node:crypto"));
var PURL_TYPE_MAP = {
  npm: "npm",
  python: "pypi",
  go: "golang",
  rust: "cargo",
  ruby: "gem",
  php: "composer"
};
function buildPackageUrl(ecosystem, packageName, version) {
  const purlType = PURL_TYPE_MAP[ecosystem];
  const encodedVersion = encodeURIComponent(version.trim() || "unknown");
  if (ecosystem === "npm" && packageName.startsWith("@") && packageName.includes("/")) {
    const [scope, name] = packageName.split("/", 2);
    return `pkg:${purlType}/${encodeURIComponent(scope)}/${encodeURIComponent(name)}@${encodedVersion}`;
  }
  if ((ecosystem === "go" || ecosystem === "php") && packageName.includes("/")) {
    const encodedSegments = packageName.split("/").map((seg) => encodeURIComponent(seg)).join("/");
    return `pkg:${purlType}/${encodedSegments}@${encodedVersion}`;
  }
  return `pkg:${purlType}/${encodeURIComponent(packageName)}@${encodedVersion}`;
}
function sanitizeSpdxIdSegment(value) {
  const cleaned = value.replace(/[^A-Za-z0-9.-]+/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.length > 0 ? cleaned : "pkg";
}
function normalizeSbomTimestamp(iso) {
  const raw = iso ?? (/* @__PURE__ */ new Date()).toISOString();
  const parsed = Date.parse(raw);
  if (Number.isNaN(parsed)) {
    return (/* @__PURE__ */ new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  return new Date(parsed).toISOString().replace(/\.\d{3}Z$/, "Z");
}
function isUsableSpdxExpression(license) {
  if (!license) return false;
  const trimmed = license.trim();
  if (!trimmed) return false;
  const upper = trimmed.toUpperCase();
  if (upper === "UNKNOWN" || upper === "NOASSERTION" || upper === "UNLICENSED") {
    return false;
  }
  return true;
}
function buildCycloneDxLicenses(license) {
  if (!license) return void 0;
  const trimmed = license.trim();
  if (!trimmed || trimmed.toUpperCase() === "UNKNOWN" || trimmed.toUpperCase() === "NOASSERTION") {
    return void 0;
  }
  if (trimmed.toUpperCase() === "UNLICENSED") {
    return [{ license: { name: "UNLICENSED" } }];
  }
  return [{ expression: trimmed }];
}
function toSpdxLicenseField(license) {
  if (!isUsableSpdxExpression(license)) {
    return "NOASSERTION";
  }
  return license.trim();
}
function buildSbomComponentsFromFindings(findings, repository) {
  const byKey = /* @__PURE__ */ new Map();
  for (const finding of findings) {
    const dep = finding.dependency;
    const name = dep.name.trim();
    const version = dep.version.trim() || "unknown";
    if (!name) continue;
    const license = finding.evaluation.normalizedExpression !== "UNKNOWN" && finding.evaluation.normalizedExpression !== "NOASSERTION" ? finding.evaluation.normalizedExpression : dep.license;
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
    const mergedLicense = isUsableSpdxExpression(license) ? license : existing.license ?? license;
    byKey.set(key, {
      ...existing,
      license: mergedLicense,
      licenseSource: dep.licenseSource ?? existing.licenseSource,
      isDirect: existing.isDirect || dep.isDirect,
      transitiveVia: existing.isDirect ? void 0 : dep.transitiveVia ?? existing.transitiveVia,
      decision: existing.decision === "deny" ? "deny" : finding.evaluation.decision
    });
  }
  return [...byKey.values()].sort(
    (a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.packageName.localeCompare(b.packageName) || a.version.localeCompare(b.version)
  );
}
function sortComponents(components) {
  return [...components].sort(
    (a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.packageName.localeCompare(b.packageName) || a.version.localeCompare(b.version)
  );
}
function buildCycloneDxSbom(options) {
  const uuid = options.serialUuid ?? import_node_crypto2.default.randomUUID();
  const timestamp = normalizeSbomTimestamp(options.generatedAt);
  const toolVersion = options.toolVersion ?? "1.1.0";
  const subjectName = options.repository ?? options.organization;
  const rootVersion = options.rootVersion ?? "1.0.0";
  const rootBomRef = `urn:licenseguard:${sanitizeSpdxIdSegment(subjectName)}`;
  const rootLicenses = buildCycloneDxLicenses(options.rootLicense);
  const items = sortComponents(options.components);
  const components = [];
  const componentRefs = [];
  const seenRefs = /* @__PURE__ */ new Set();
  for (const item of items) {
    const purl = buildPackageUrl(item.ecosystem, item.packageName, item.version);
    let bomRef = purl;
    let suffix = 1;
    while (seenRefs.has(bomRef)) {
      bomRef = `${purl}#${suffix++}`;
    }
    seenRefs.add(bomRef);
    componentRefs.push(bomRef);
    const properties = [
      { name: "licenseguard:ecosystem", value: item.ecosystem },
      {
        name: "licenseguard:relationship",
        value: item.isDirect === false || item.transitiveVia ? "transitive" : "direct"
      }
    ];
    if (item.repository) {
      properties.push({ name: "licenseguard:repository", value: item.repository });
    }
    if (item.filePath) {
      properties.push({ name: "licenseguard:filePath", value: item.filePath });
    }
    if (item.transitiveVia) {
      properties.push({ name: "licenseguard:transitiveVia", value: item.transitiveVia });
    }
    if (item.licenseSource) {
      properties.push({ name: "licenseguard:licenseSource", value: item.licenseSource });
    }
    if (item.decision) {
      properties.push({ name: "licenseguard:policyDecision", value: item.decision });
    }
    const licenses = buildCycloneDxLicenses(item.license);
    components.push({
      type: "library",
      "bom-ref": bomRef,
      name: item.packageName,
      version: item.version,
      purl,
      scope: "required",
      ...licenses ? { licenses } : {},
      properties
    });
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${uuid}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: "application",
            author: "Inoetic Pte. Ltd.",
            name: "LicenseGuard Action",
            version: toolVersion,
            externalReferences: [
              {
                type: "distribution",
                url: "https://github.com/marketplace/actions/licenseguard-oss-license-sbom-check"
              },
              {
                type: "website",
                url: "https://licenseguard.inoetic.com"
              }
            ]
          }
        ]
      },
      component: {
        type: "application",
        "bom-ref": rootBomRef,
        name: subjectName,
        version: rootVersion,
        ...rootLicenses ? { licenses: rootLicenses } : {}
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
function buildSpdxSbom(options) {
  const uuid = options.serialUuid ?? import_node_crypto2.default.randomUUID();
  const created = normalizeSbomTimestamp(options.generatedAt);
  const toolVersion = options.toolVersion ?? "1.1.0";
  const subjectName = options.repository ?? options.organization;
  const rootVersion = options.rootVersion ?? "1.0.0";
  const rootSpdxLicense = toSpdxLicenseField(options.rootLicense);
  const safeOrg = sanitizeSpdxIdSegment(options.organization);
  const rootSpdxId = "SPDXRef-Package-Root";
  const items = sortComponents(options.components);
  const packages = [
    {
      SPDXID: rootSpdxId,
      name: subjectName,
      versionInfo: rootVersion,
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: rootSpdxLicense,
      licenseDeclared: rootSpdxLicense,
      copyrightText: "NOASSERTION"
    }
  ];
  const relationships = [
    {
      spdxElementId: "SPDXRef-DOCUMENT",
      relationshipType: "DESCRIBES",
      relatedSpdxElement: rootSpdxId
    }
  ];
  const seenSpdxIds = /* @__PURE__ */ new Set([rootSpdxId]);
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
    const commentParts = [
      `ecosystem=${item.ecosystem}`,
      `relationship=${item.isDirect === false || item.transitiveVia ? "transitive" : "direct"}`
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
      downloadLocation: "NOASSERTION",
      filesAnalyzed: false,
      licenseConcluded: spdxLicense,
      licenseDeclared: spdxLicense,
      copyrightText: "NOASSERTION",
      externalRefs: [
        {
          referenceCategory: "PACKAGE-MANAGER",
          referenceType: "purl",
          referenceLocator: purl
        }
      ],
      comment: commentParts.join("; ")
    });
    relationships.push({
      spdxElementId: rootSpdxId,
      relationshipType: "DEPENDS_ON",
      relatedSpdxElement: spdxId
    });
  }
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: `licenseguard-${sanitizeSpdxIdSegment(subjectName)}-sbom`,
    documentNamespace: `https://licenseguard.inoetic.com/spdx/${safeOrg}/${uuid}`,
    creationInfo: {
      created,
      creators: [`Tool: LicenseGuard-Action-${toolVersion}`, `Organization: ${options.organization}`],
      licenseListVersion: "3.25"
    },
    documentDescribes: [rootSpdxId],
    packages,
    relationships
  };
}

// src/scanner.ts
var import_node_fs2 = __toESM(require("node:fs"));
var import_node_path3 = __toESM(require("node:path"));

// src/spdxPolicyEngine.ts
var PERMISSIVE_LICENSES = [
  "MIT",
  "MIT-0",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "BSD-3-Clause-Clear",
  "0BSD",
  "ISC",
  "Unlicense",
  "CC0-1.0",
  "BlueOak-1.0.0",
  "Zlib",
  "Python-2.0",
  "PSF-2.0",
  "WTFPL",
  "Artistic-2.0",
  "PostgreSQL",
  "CC-BY-4.0",
  "CC-BY-3.0",
  "BSL-1.0",
  "JSON",
  "OpenSSL",
  "HPND"
];
var DEFAULT_DENIED_LICENSES = [
  "GPL-*",
  "AGPL-*",
  "SSPL-1.0",
  "EUPL-*",
  "BUSL-1.1",
  "CPAL-1.0",
  "OSL-3.0",
  "Elastic-2.0",
  "LGPL-*",
  "MPL-2.0",
  "EPL-1.0",
  "EPL-2.0",
  "CDDL-1.0",
  "CDDL-1.1",
  "UNLICENSED"
];
var DEFAULT_WARN_LICENSES = ["UNKNOWN", "CC-BY-SA-4.0"];
var VALID_ECOSYSTEMS = /* @__PURE__ */ new Set(["npm", "python", "go", "rust", "ruby", "php"]);
var LICENSE_ALIASES = {
  "apache 2": "Apache-2.0",
  "apache 2.0": "Apache-2.0",
  "apache-2": "Apache-2.0",
  "apache2": "Apache-2.0",
  "apache license 2.0": "Apache-2.0",
  "mit/x11": "MIT",
  "the mit license": "MIT",
  "bsd-2": "BSD-2-Clause",
  "bsd 2-clause": "BSD-2-Clause",
  "bsd-3": "BSD-3-Clause",
  "bsd 3-clause": "BSD-3-Clause",
  "gpl": "GPL-3.0-only",
  "gplv2": "GPL-2.0-only",
  "gpl-2.0": "GPL-2.0-only",
  "gpl-2.0+": "GPL-2.0-or-later",
  "gplv2+": "GPL-2.0-or-later",
  "gplv3": "GPL-3.0-only",
  "gpl-3.0": "GPL-3.0-only",
  "gpl-3.0+": "GPL-3.0-or-later",
  "gplv3+": "GPL-3.0-or-later",
  "agpl": "AGPL-3.0-only",
  "agplv3": "AGPL-3.0-only",
  "agpl-3.0": "AGPL-3.0-only",
  "agpl-3.0+": "AGPL-3.0-or-later",
  "lgpl": "LGPL-3.0-only",
  "lgplv2.1": "LGPL-2.1-only",
  "lgpl-2.1": "LGPL-2.1-only",
  "lgpl-2.1+": "LGPL-2.1-or-later",
  "lgplv3": "LGPL-3.0-only",
  "lgpl-3.0": "LGPL-3.0-only",
  "lgpl-3.0+": "LGPL-3.0-or-later",
  "mpl 2.0": "MPL-2.0",
  "sspl": "SSPL-1.0",
  "eupl": "EUPL-1.2",
  "public domain": "Unlicense",
  "unlicensed": "UNLICENSED",
  "proprietary": "UNLICENSED",
  "unknown": "UNKNOWN",
  "none": "UNKNOWN"
};
function normalizeSpdxId(rawId) {
  const trimmed = rawId.trim();
  if (!trimmed) return "UNKNOWN";
  if (/^SEE LICENSE IN /i.test(trimmed) || /^CUSTOM$/i.test(trimmed)) {
    return "UNKNOWN";
  }
  const lower = trimmed.toLowerCase();
  const alias = LICENSE_ALIASES[lower];
  if (alias) return alias;
  if (trimmed.endsWith("+")) {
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
function parseListInput(raw) {
  const result = [];
  for (const line of raw.split(/\r?\n/)) {
    const withoutComment = line.replace(/(^|\s)#.*$/, "").trim();
    if (!withoutComment) continue;
    for (const part of withoutComment.split(",")) {
      const trimmed = part.trim();
      if (trimmed.length > 0) {
        result.push(trimmed);
      }
    }
  }
  return result;
}
function parseDenyPackagesInput(raw) {
  const items = parseListInput(raw);
  const rules = [];
  for (const item of items) {
    let ecosystem;
    let remainder = item;
    const colonIdx = remainder.indexOf(":");
    if (colonIdx > 0) {
      const maybeEco = remainder.slice(0, colonIdx).trim().toLowerCase();
      if (VALID_ECOSYSTEMS.has(maybeEco)) {
        ecosystem = maybeEco;
        remainder = remainder.slice(colonIdx + 1).trim();
      }
    }
    if (!remainder) continue;
    let name = remainder;
    let version;
    if (remainder.startsWith("@")) {
      const slashIdx = remainder.indexOf("/");
      if (slashIdx > 1) {
        const versionAt = remainder.indexOf("@", slashIdx + 1);
        if (versionAt > slashIdx + 1) {
          name = remainder.slice(0, versionAt).trim();
          version = remainder.slice(versionAt + 1).trim() || void 0;
        }
      }
    } else {
      const versionAt = remainder.lastIndexOf("@");
      if (versionAt > 0) {
        name = remainder.slice(0, versionAt).trim();
        version = remainder.slice(versionAt + 1).trim() || void 0;
      }
    }
    if (name) {
      rules.push({
        name,
        ...ecosystem ? { ecosystem } : {},
        ...version ? { version } : {}
      });
    }
  }
  return rules;
}
function removeMatches(source, toRemove) {
  const lowerRemove = new Set(toRemove.map((s) => normalizeSpdxId(s).toLowerCase()));
  return source.filter((item) => !lowerRemove.has(normalizeSpdxId(item).toLowerCase()));
}
function buildActionPolicy(params) {
  const deny = params.deniedLicensesRaw !== void 0 ? [...new Set(parseListInput(params.deniedLicensesRaw))] : [...DEFAULT_DENIED_LICENSES];
  const warnBase = params.warnLicensesRaw !== void 0 ? [...new Set(parseListInput(params.warnLicensesRaw))] : [...DEFAULT_WARN_LICENSES];
  const warn = removeMatches(warnBase, deny);
  const allow = removeMatches(removeMatches(PERMISSIVE_LICENSES, warn), deny);
  const denyPackages = parseDenyPackagesInput(params.denyPackagesRaw ?? "");
  return {
    allow,
    warn,
    deny,
    denyPackages
  };
}
function tokenizeSpdx(expression) {
  const trimmed = expression.trim();
  if (!trimmed) {
    return [{ type: "ID", value: "UNKNOWN" }];
  }
  if (!/[()]/.test(trimmed) && !/\b(AND|OR|WITH)\b/i.test(trimmed)) {
    if (LICENSE_ALIASES[trimmed.toLowerCase()] || /^SEE LICENSE IN /i.test(trimmed)) {
      return [{ type: "ID", value: normalizeSpdxId(trimmed) }];
    }
  }
  const tokens = [];
  let i = 0;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "(") {
      tokens.push({ type: "LPAREN" });
      i++;
      continue;
    }
    if (ch === ")") {
      tokens.push({ type: "RPAREN" });
      i++;
      continue;
    }
    const start = i;
    while (i < trimmed.length && !/[\s()]/.test(trimmed[i])) {
      i++;
    }
    const word = trimmed.slice(start, i);
    const upper = word.toUpperCase();
    if (upper === "AND") {
      tokens.push({ type: "AND" });
    } else if (upper === "OR") {
      tokens.push({ type: "OR" });
    } else if (upper === "WITH") {
      tokens.push({ type: "WITH" });
    } else {
      tokens.push({ type: "ID", value: normalizeSpdxId(word) });
    }
  }
  return tokens.length > 0 ? tokens : [{ type: "ID", value: "UNKNOWN" }];
}
function parseSpdxExpression(expression) {
  const tokens = tokenizeSpdx(expression);
  let pos = 0;
  const peek = () => tokens[pos];
  const consume = () => tokens[pos++];
  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      left = { kind: "or", left, right };
    }
    return left;
  }
  function parseAnd() {
    let left = parseAtom();
    while (peek()?.type === "AND") {
      consume();
      const right = parseAtom();
      left = { kind: "and", left, right };
    }
    return left;
  }
  function parseAtom() {
    const tok = peek();
    if (!tok) {
      return { kind: "license", id: "UNKNOWN" };
    }
    if (tok.type === "LPAREN") {
      consume();
      const inner = parseOr();
      if (peek()?.type === "RPAREN") {
        consume();
      }
      return inner;
    }
    if (tok.type === "ID") {
      consume();
      const id = tok.value;
      if (peek()?.type === "WITH") {
        consume();
        const exc = peek();
        if (exc && exc.type === "ID") {
          consume();
          return { kind: "license", id, exception: exc.value };
        }
      }
      return { kind: "license", id };
    }
    consume();
    return { kind: "license", id: "UNKNOWN" };
  }
  return parseOr();
}
function formatSpdxAst(ast) {
  switch (ast.kind) {
    case "license":
      return ast.exception ? `${ast.id} WITH ${ast.exception}` : ast.id;
    case "and":
      return `(${formatSpdxAst(ast.left)} AND ${formatSpdxAst(ast.right)})`;
    case "or":
      return `(${formatSpdxAst(ast.left)} OR ${formatSpdxAst(ast.right)})`;
  }
}
function matchesRulePattern(licenseId, pattern) {
  const normId = licenseId.toLowerCase();
  const normPat = normalizeSpdxId(pattern).toLowerCase();
  if (normPat === normId) return true;
  if (normPat.endsWith("*")) {
    const prefix = normPat.slice(0, -1);
    return normId.startsWith(prefix);
  }
  return false;
}
function listMatchesLicense(list, fullId, baseId) {
  return list.some(
    (rule) => matchesRulePattern(fullId, rule) || fullId !== baseId && matchesRulePattern(baseId, rule)
  );
}
function evaluateAtomicLicense(id, exception, policy) {
  const full = exception ? `${id} WITH ${exception}` : id;
  const exactIn = (list) => list.some((r) => normalizeSpdxId(r).toLowerCase() === full.toLowerCase());
  if (exactIn(policy.allow)) return "allow";
  if (exactIn(policy.deny)) return "deny";
  if (exactIn(policy.warn)) return "warn";
  if (listMatchesLicense(policy.allow, full, id)) return "allow";
  if (listMatchesLicense(policy.deny, full, id)) return "deny";
  if (listMatchesLicense(policy.warn, full, id)) return "warn";
  return "warn";
}
function evaluateAst(ast, policy) {
  if (ast.kind === "license") {
    const label = ast.exception ? `${ast.id} WITH ${ast.exception}` : ast.id;
    const decision = evaluateAtomicLicense(ast.id, ast.exception, policy);
    const reason = decision === "allow" ? `License "${label}" is allowed by policy.` : decision === "deny" ? `License "${label}" is prohibited by policy.` : `License "${label}" requires review under policy.`;
    return {
      decision,
      matchedLicenses: [label],
      allowedLicenses: decision === "allow" ? [label] : [],
      warnedLicenses: decision === "warn" ? [label] : [],
      deniedLicenses: decision === "deny" ? [label] : [],
      reason
    };
  }
  const left = evaluateAst(ast.left, policy);
  const right = evaluateAst(ast.right, policy);
  const unique = (arr) => [...new Set(arr)];
  const matchedLicenses = unique([...left.matchedLicenses, ...right.matchedLicenses]);
  const allowedLicenses = unique([...left.allowedLicenses, ...right.allowedLicenses]);
  const warnedLicenses = unique([...left.warnedLicenses, ...right.warnedLicenses]);
  const deniedLicenses = unique([...left.deniedLicenses, ...right.deniedLicenses]);
  if (ast.kind === "or") {
    if (left.decision === "allow" || right.decision === "allow") {
      const chosen = left.decision === "allow" ? left : right;
      return {
        decision: "allow",
        matchedLicenses,
        allowedLicenses,
        warnedLicenses,
        deniedLicenses,
        reason: `Dual-licensed OR expression passes via permissive branch (${chosen.allowedLicenses.join(", ")}).`
      };
    }
    if (left.decision === "warn" || right.decision === "warn") {
      return {
        decision: "warn",
        matchedLicenses,
        allowedLicenses,
        warnedLicenses,
        deniedLicenses,
        reason: `No allowed branch in OR expression; best available branch warns (${warnedLicenses.join(", ")}).`
      };
    }
    return {
      decision: "deny",
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `All branches in OR expression are denied (${deniedLicenses.join(", ")}).`
    };
  }
  if (left.decision === "deny" || right.decision === "deny") {
    return {
      decision: "deny",
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `Conjunctive AND expression fails because denied license(s) apply: ${deniedLicenses.join(", ")}.`
    };
  }
  if (left.decision === "warn" || right.decision === "warn") {
    return {
      decision: "warn",
      matchedLicenses,
      allowedLicenses,
      warnedLicenses,
      deniedLicenses,
      reason: `Conjunctive AND expression requires review due to: ${warnedLicenses.join(", ")}.`
    };
  }
  return {
    decision: "allow",
    matchedLicenses,
    allowedLicenses,
    warnedLicenses,
    deniedLicenses,
    reason: `All branches in conjunctive AND expression are allowed (${allowedLicenses.join(", ")}).`
  };
}
function evaluateSpdxExpression(rawExpression, policy) {
  const effectiveRaw = rawExpression && rawExpression.trim().length > 0 ? rawExpression.trim() : "UNKNOWN";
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
function findMatchingDeniedPackage(dep, deniedRules) {
  if (deniedRules.length === 0) return void 0;
  return deniedRules.find((rule) => {
    if (rule.name.toLowerCase() !== dep.name.toLowerCase()) return false;
    if (rule.ecosystem && rule.ecosystem !== dep.ecosystem) return false;
    if (rule.version && rule.version !== "*" && rule.version !== dep.version) return false;
    return true;
  });
}
function evaluateDependencyLicense(dep, policy) {
  const transitiveSuffix = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : "";
  const hasConcreteLicense = Boolean(dep.license && dep.license.trim().length > 0);
  const matchedDenyPkg = findMatchingDeniedPackage(dep, policy.denyPackages);
  if (matchedDenyPkg) {
    const baseEval2 = hasConcreteLicense ? evaluateSpdxExpression(dep.license, policy) : {
      rawExpression: "NOASSERTION",
      normalizedExpression: "NOASSERTION",
      decision: "deny",
      matchedLicenses: [],
      deniedLicenses: [],
      warnedLicenses: [],
      allowedLicenses: [],
      reason: ""
    };
    return {
      dependency: dep,
      evaluation: {
        ...baseEval2,
        decision: "deny",
        reason: `Package "${dep.name}" is explicitly denied by deny-packages (${matchedDenyPkg.reason ?? "restricted package"})${transitiveSuffix}.`
      }
    };
  }
  if (!hasConcreteLicense && dep.licenseSource === "lockfile_inventory_only") {
    return {
      dependency: dep,
      evaluation: {
        rawExpression: "NOASSERTION",
        normalizedExpression: "NOASSERTION",
        decision: "inventory",
        matchedLicenses: [],
        deniedLicenses: [],
        warnedLicenses: [],
        allowedLicenses: [],
        reason: `Inventoried from ${dep.filePath} for SBOM; license metadata is not embedded in this lockfile format.`
      }
    };
  }
  const baseEval = evaluateSpdxExpression(dep.license, policy);
  const evaluation = transitiveSuffix && (baseEval.decision === "deny" || baseEval.decision === "warn") ? { ...baseEval, reason: `${baseEval.reason}${transitiveSuffix}` } : baseEval;
  return {
    dependency: dep,
    evaluation
  };
}
function evaluateDependencies(dependencies, policy) {
  return dependencies.map((dep) => evaluateDependencyLicense(dep, policy));
}

// src/scanner.ts
var IGNORED_DIRECTORIES = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "dist",
  "build",
  "out",
  "target",
  ".next",
  ".nuxt",
  ".output",
  ".venv",
  "venv",
  "__pycache__",
  ".tox",
  ".pytest_cache",
  "vendor",
  ".yarn",
  ".pnpm-store",
  ".cargo",
  ".cache",
  "coverage"
]);
var MAX_WALK_DEPTH = 12;
var MAX_SCANNED_FILES = 500;
function toPosixPath(filePath) {
  return filePath.replace(/\\/g, "/");
}
function formatDisplayPath(fullPath, scanRoot, workspaceRoot) {
  const relToWorkspace = import_node_path3.default.relative(workspaceRoot, fullPath);
  if (relToWorkspace && !relToWorkspace.startsWith("..") && !import_node_path3.default.isAbsolute(relToWorkspace)) {
    return toPosixPath(relToWorkspace);
  }
  const relToScan = import_node_path3.default.relative(scanRoot, fullPath);
  return toPosixPath(relToScan || import_node_path3.default.basename(fullPath));
}
function discoverSupportedFiles(scanRoot, ignoreAbsDirs = /* @__PURE__ */ new Set()) {
  const resolvedRoot = import_node_path3.default.resolve(scanRoot);
  if (!import_node_fs2.default.existsSync(resolvedRoot)) {
    throw new Error(`Working directory does not exist: ${scanRoot}`);
  }
  const rootStat = import_node_fs2.default.statSync(resolvedRoot);
  if (!rootStat.isDirectory()) {
    throw new Error(`Working directory is not a directory: ${scanRoot}`);
  }
  const found = [];
  const walk = (currentDir, depth) => {
    if (depth > MAX_WALK_DEPTH || found.length >= MAX_SCANNED_FILES) return;
    let entries;
    try {
      entries = import_node_fs2.default.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (found.length >= MAX_SCANNED_FILES) break;
      if (entry.isSymbolicLink()) continue;
      const fullPath = import_node_path3.default.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRECTORIES.has(entry.name)) continue;
        if (ignoreAbsDirs.has(import_node_path3.default.resolve(fullPath))) continue;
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
function deduplicateSiblingManifests(results) {
  const packageLockDirs = /* @__PURE__ */ new Set();
  const lockfilePackagesByDirEco = /* @__PURE__ */ new Map();
  for (const res of results) {
    if (!res.isLockfile || res.exceededSizeLimit || res.dependencies.length === 0) continue;
    const dir = import_node_path3.default.posix.dirname(toPosixPath(res.filePath));
    if (res.fileType === "package-lock.json") {
      packageLockDirs.add(dir);
    }
    const key = `${dir}::${res.ecosystem}`;
    let pkgNames = lockfilePackagesByDirEco.get(key);
    if (!pkgNames) {
      pkgNames = /* @__PURE__ */ new Set();
      lockfilePackagesByDirEco.set(key, pkgNames);
    }
    for (const dep of res.dependencies) {
      pkgNames.add(dep.name.toLowerCase());
    }
  }
  const allDeps = [];
  for (const res of results) {
    if (res.fileType === "package.json") {
      const dir = import_node_path3.default.posix.dirname(toPosixPath(res.filePath));
      if (packageLockDirs.has(dir)) {
        continue;
      }
    }
    if (!res.isLockfile) {
      const dir = import_node_path3.default.posix.dirname(toPosixPath(res.filePath));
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
function scanDirectory(options) {
  const start = performance.now();
  const scanRoot = import_node_path3.default.resolve(options.workingDirectory);
  const workspaceRoot = import_node_path3.default.resolve(options.workspaceRoot ?? process.cwd());
  const maxLockfileBytes = options.maxLockfileBytes !== void 0 && Number.isFinite(options.maxLockfileBytes) && options.maxLockfileBytes > 0 ? Math.floor(options.maxLockfileBytes) : DEFAULT_MAX_LOCKFILE_BYTES;
  const ignoreAbsDirs = new Set(
    (options.ignoreDirectories ?? []).map((dir) => import_node_path3.default.resolve(dir))
  );
  const discoveredFullPaths = discoverSupportedFiles(scanRoot, ignoreAbsDirs);
  const scannedFiles = [];
  const parsedResults = [];
  const directDepsByDirEco = /* @__PURE__ */ new Map();
  const lockfileQueue = [];
  const truncatedLockfiles = [];
  const coverageWarnings = [];
  const parseWarnings = [];
  let rootName;
  let rootVersion;
  let rootLicense;
  for (const fullPath of discoveredFullPaths) {
    const displayPath = formatDisplayPath(fullPath, scanRoot, workspaceRoot);
    scannedFiles.push(displayPath);
    if (isSupportedLockfile(fullPath)) {
      lockfileQueue.push({ fullPath, displayPath });
      continue;
    }
    const stat = import_node_fs2.default.statSync(fullPath);
    if (stat.size > maxLockfileBytes) {
      const warnMsg = buildOversizedLockfileWarning(displayPath, stat.size, maxLockfileBytes);
      truncatedLockfiles.push(displayPath);
      coverageWarnings.push(warnMsg);
      parsedResults.push({
        ecosystem: "npm",
        filePath: displayPath,
        fileType: "package.json",
        isLockfile: false,
        dependencies: [],
        parseWarnings: [warnMsg],
        truncated: true,
        exceededSizeLimit: true,
        byteLength: stat.size
      });
      continue;
    }
    const content = import_node_fs2.default.readFileSync(fullPath, "utf8");
    const result = parseSupportedFile(displayPath, content, { maxBytes: maxLockfileBytes });
    if (!result) continue;
    parsedResults.push(result);
    parseWarnings.push(...result.parseWarnings);
    const isAtScanRoot = import_node_path3.default.dirname(fullPath) === scanRoot;
    if (isAtScanRoot) {
      if (result.rootName && !rootName) rootName = result.rootName;
      if (result.rootVersion && !rootVersion) rootVersion = result.rootVersion;
      if (result.rootLicense && !rootLicense) rootLicense = result.rootLicense;
    }
    const dir = import_node_path3.default.posix.dirname(toPosixPath(displayPath));
    const key = `${dir}::${result.ecosystem}`;
    let directSet = directDepsByDirEco.get(key);
    if (!directSet) {
      directSet = /* @__PURE__ */ new Set();
      directDepsByDirEco.set(key, directSet);
    }
    for (const dep of result.dependencies) {
      if (dep.isDirect !== false) {
        directSet.add(dep.name.toLowerCase());
      }
    }
  }
  for (const { fullPath, displayPath } of lockfileQueue) {
    const fileType = detectSupportedFileType(fullPath);
    if (!fileType) continue;
    const ecosystem = getEcosystemForFileType(fileType);
    const stat = import_node_fs2.default.statSync(fullPath);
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
    const dir = import_node_path3.default.posix.dirname(toPosixPath(displayPath));
    const siblingDirectDeps = directDepsByDirEco.get(`${dir}::${ecosystem}`);
    const content = import_node_fs2.default.readFileSync(fullPath, "utf8");
    const result = parseSupportedFile(displayPath, content, {
      maxBytes: maxLockfileBytes,
      ...siblingDirectDeps ? { directDependencies: siblingDirectDeps } : {}
    });
    if (!result) continue;
    parsedResults.push(result);
    const isAtScanRoot = import_node_path3.default.dirname(fullPath) === scanRoot;
    if (isAtScanRoot) {
      if (result.rootName && !rootName) rootName = result.rootName;
      if (result.rootVersion && !rootVersion) rootVersion = result.rootVersion;
      if (result.rootLicense && !rootLicense) rootLicense = result.rootLicense;
    }
    if (result.truncated || result.exceededSizeLimit) {
      truncatedLockfiles.push(displayPath);
      const detail = result.parseWarnings[0] ?? `Lockfile "${displayPath}" exceeded safety limits; transitive scan incomplete.`;
      coverageWarnings.push(detail);
    } else {
      parseWarnings.push(...result.parseWarnings);
    }
  }
  const depsToEvaluate = deduplicateSiblingManifests(parsedResults);
  const findings = evaluateDependencies(depsToEvaluate, options.policy);
  const deniedFindings = findings.filter((f) => f.evaluation.decision === "deny");
  const warnedFindings = findings.filter((f) => f.evaluation.decision === "warn");
  const allowedFindings = findings.filter((f) => f.evaluation.decision === "allow");
  const inventoryFindings = findings.filter((f) => f.evaluation.decision === "inventory");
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

// src/index.ts
function resolveRepoIdentity(env, workingDirectory, rootName) {
  const ghRepo = env.GITHUB_REPOSITORY?.trim();
  const ghOwner = env.GITHUB_REPOSITORY_OWNER?.trim();
  if (ghRepo && ghRepo.includes("/")) {
    const [ownerFromRepo] = ghRepo.split("/", 2);
    return {
      organization: ghOwner || ownerFromRepo || "local",
      repository: ghRepo
    };
  }
  const fallbackName = rootName || import_node_path4.default.basename(import_node_path4.default.resolve(workingDirectory)) || "workspace";
  return {
    organization: ghOwner || "local",
    repository: fallbackName
  };
}
function runAction(options) {
  const env = options?.env ?? process.env;
  const cwd = import_node_path4.default.resolve(options?.cwd ?? process.cwd());
  const log = options?.writeStdout ?? ((line) => process.stdout.write(`${line}
`));
  const inputs = readActionInputs(env);
  const resolvedWorkingDir = import_node_path4.default.resolve(cwd, inputs.workingDirectory);
  const resolvedSbomDir = import_node_path4.default.resolve(cwd, inputs.sbomOutputDir);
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
  let sbomCycloneDxPath = "";
  let sbomSpdxPath = "";
  if (inputs.sbomFormat !== "none") {
    const { organization, repository } = resolveRepoIdentity(env, resolvedWorkingDir, scan.rootName);
    const components = buildSbomComponentsFromFindings(scan.findings, repository);
    const generatedAt = (/* @__PURE__ */ new Date()).toISOString();
    import_node_fs3.default.mkdirSync(resolvedSbomDir, { recursive: true });
    if (inputs.sbomFormat === "cyclonedx" || inputs.sbomFormat === "both") {
      const cdxBom = buildCycloneDxSbom({
        organization,
        repository,
        rootVersion: scan.rootVersion,
        rootLicense: scan.rootLicense,
        components,
        generatedAt,
        toolVersion: "1.1.0"
      });
      const absCdxPath = import_node_path4.default.join(resolvedSbomDir, "sbom.cdx.json");
      import_node_fs3.default.writeFileSync(absCdxPath, `${JSON.stringify(cdxBom, null, 2)}
`, "utf8");
      sbomCycloneDxPath = formatOutputRelativePath(absCdxPath, cwd);
    }
    if (inputs.sbomFormat === "spdx" || inputs.sbomFormat === "both") {
      const spdxDoc = buildSpdxSbom({
        organization,
        repository,
        rootVersion: scan.rootVersion,
        rootLicense: scan.rootLicense,
        components,
        generatedAt,
        toolVersion: "1.1.0"
      });
      const absSpdxPath = import_node_path4.default.join(resolvedSbomDir, "sbom.spdx.json");
      import_node_fs3.default.writeFileSync(absSpdxPath, `${JSON.stringify(spdxDoc, null, 2)}
`, "utf8");
      sbomSpdxPath = formatOutputRelativePath(absSpdxPath, cwd);
    }
  }
  if (scan.scannedFiles.length === 0) {
    log(
      formatWorkflowCommand(
        "notice",
        `No supported manifests or lockfiles found in "${inputs.workingDirectory}".`,
        { title: "LicenseGuard: No lockfiles found" }
      )
    );
  }
  const errorLevel = inputs.failOnViolation ? "error" : "warning";
  for (const warning of scan.coverageWarnings) {
    const matchingFile = scan.truncatedLockfiles.find((f) => warning.includes(f));
    log(
      formatWorkflowCommand(errorLevel, warning, {
        file: matchingFile,
        line: matchingFile ? 1 : void 0,
        title: "Incomplete Scan Coverage"
      })
    );
  }
  for (const finding of scan.deniedFindings.slice(0, MAX_ERROR_ANNOTATIONS)) {
    const dep = finding.dependency;
    const transitiveTag = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : "";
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
        "notice",
        `${scan.deniedFindings.length - MAX_ERROR_ANNOTATIONS} additional denied violations omitted from annotations; see Job Summary for details.`,
        { title: "LicenseGuard Annotations Truncated" }
      )
    );
  }
  for (const finding of scan.warnedFindings.slice(0, MAX_WARNING_ANNOTATIONS)) {
    const dep = finding.dependency;
    const transitiveTag = dep.transitiveVia ? ` (transitive via ${dep.transitiveVia})` : "";
    log(
      formatWorkflowCommand(
        "warning",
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
        "notice",
        `${scan.warnedFindings.length - MAX_WARNING_ANNOTATIONS} additional license warnings omitted from annotations; see Job Summary for details.`,
        { title: "LicenseGuard Warnings Truncated" }
      )
    );
  }
  const hasViolation = scan.deniedFindings.length > 0 || scan.coverageIncomplete;
  const outputs = {
    status: hasViolation ? "fail" : "pass",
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
    `LicenseGuard scanned ${scan.scannedFiles.length} file(s) and ${outputs.totalDependencies} dependencies in ${scan.durationMs}ms \u2014 status=${outputs.status}, denied=${outputs.deniedCount}, warnings=${outputs.warnCount}, coverage=${scan.coverageIncomplete ? "incomplete" : "complete"}.`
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
if (typeof require !== "undefined" && require.main === module) {
  try {
    const result = runAction();
    if (result.exitCode !== 0) {
      process.exitCode = result.exitCode;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stdout.write(
      `${formatWorkflowCommand("error", message, { title: "LicenseGuard Action Error" })}
`
    );
    process.exitCode = 1;
  }
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  runAction
});
