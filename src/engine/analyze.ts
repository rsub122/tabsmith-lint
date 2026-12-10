import type {
  ExtensionModel,
  LintReport,
  Finding,
  HostAccessSignal,
  Severity,
  DnrRuleset,
  ManifestJson,
  PackageInfo,
  LocaleMessages,
  ListingText,
} from "./model.js";
import { loadManifest, ManifestError } from "./manifest.js";
import { extractArchive, isArchivePath } from "./archive.js";
import { discoverFiles, isScript, isHtml, isWithinRoot, refToRelPath } from "./file-discovery.js";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { stripBom } from "./source-lines.js";
import { collectManifestRefs } from "./manifest-refs.js";
import { parseScript } from "../parse/parse-script.js";
import { extractFromScripts } from "../parse/extract-api-calls.js";
import { runRules } from "../rules/index.js";
import { computeVerdict, filterByMinSeverity } from "./verdict.js";

export interface AnalyzeOptions {
  version: string;
  minSeverity?: Severity;
  /** rule IDs whose findings are dropped (--ignore); they affect neither output nor verdict */
  ignore?: string[];
  /** internal: set by analyzeInput when rootDir is an extracted archive */
  package?: PackageInfo;
  /** internal: path to report as inputPath (the archive, not the temp dir) */
  inputPath?: string;
  /** store-listing text (--listing): checked by META004 and used by DNR001's disclosure check */
  listing?: ListingText;
}

/** CLI entry point: a directory, or a .zip/.crx exactly as uploaded to the
 *  Chrome Web Store. Archives are extracted to a temp dir (code/JSON content
 *  only; other files become empty placeholders) and removed afterwards. */
export function analyzeInput(inputPath: string, options: AnalyzeOptions): LintReport {
  if (!isArchivePath(inputPath) || (existsSync(inputPath) && statSync(inputPath).isDirectory())) {
    return analyze(inputPath, options);
  }
  if (!existsSync(inputPath) || !statSync(inputPath).isFile()) {
    throw new ManifestError(`Archive not found: ${inputPath}`);
  }
  const extracted = extractArchive(inputPath);
  try {
    const { listing } = extracted;
    const paths = listing.entries.map((e) => e.relPath);
    if (!paths.includes("manifest.json")) {
      const nested = paths.filter((p) => /^[^/]+\/manifest\.json$/.test(p));
      const hint = nested.length
        ? ` Found ${nested[0]}: the Chrome Web Store requires manifest.json at the ROOT of the zip, not inside a folder. Zip the folder's contents, not the folder.`
        : "";
      throw new ManifestError(`No manifest.json at the root of ${inputPath}.${hint}`);
    }
    return analyze(extracted.dir, {
      ...options,
      inputPath,
      package: {
        kind: listing.kind,
        archiveBytes: listing.fileSize,
        files: listing.entries.map((e) => ({ relPath: e.relPath, size: e.size, compressedSize: e.compressedSize })),
        unsafePaths: listing.unsafePaths,
      },
    });
  } finally {
    extracted.cleanup();
  }
}

/** Pure-ish engine entry point: directory in → LintReport out. Only manifest
 *  loading and file discovery touch the filesystem. Throws ManifestError (→ CLI
 *  exit 3) when the manifest is missing or invalid. */
export function analyze(rootDir: string, options: AnalyzeOptions): LintReport {
  const { manifest, raw } = loadManifest(rootDir);

  const manifestRefs = collectManifestRefs(manifest);
  const files = discoverFiles(rootDir, manifestRefs, { archive: !!options.package });
  const htmlFiles = files.filter((f) => isHtml(f.relPath));
  const scriptFiles = files.filter((f) => isScript(f.relPath)).map(parseScript);

  const extraction = extractFromScripts(scriptFiles);
  const hostAccessSignals: HostAccessSignal[] = [
    ...extraction.hostAccessSignals,
    ...deriveHostSignals(extraction.apiCalls),
    ...((manifest as any).content_scripts?.length ? [{ kind: "contentScript", file: "manifest.json" } as HostAccessSignal] : []),
  ];

  const model: ExtensionModel = {
    rootDir,
    manifest,
    manifestRaw: raw,
    files,
    scriptFiles,
    htmlFiles,
    apiCalls: extraction.apiCalls,
    sensitiveTabReads: extraction.sensitiveTabReads,
    dynamicApiAccess: extraction.dynamicApiAccess,
    hostAccessSignals,
    manifestRefs: manifestRefs.all,
    runtimeRequestedPermissions: extraction.runtimeRequestedPermissions,
    dnrRulesets: loadDnrRulesets(rootDir, manifest),
    locales: loadLocales(rootDir),
    ...(options.listing ? { listing: options.listing } : {}),
    ...(options.package ? { package: options.package } : {}),
  };

  const ruleFindings = runRules(model);
  const parseFindings: Finding[] = scriptFiles
    .filter((s) => s.parseError)
    .map((s) => ({
      ruleId: "PARSE",
      severity: "info" as Severity,
      confidence: "low" as const,
      title: "File could not be parsed",
      message: `${s.relPath} failed to parse; its API usage was not analyzed. Findings for code in this file may be incomplete.`,
      file: s.relPath,
    }));

  const ignored = new Set(options.ignore ?? []);
  const allFindings = [...ruleFindings, ...parseFindings].filter((f) => !ignored.has(f.ruleId));
  // --min-severity is a threshold, not just a display filter: it gates both the
  // reported findings AND the verdict/exit code. This mirrors eslint --quiet
  // (suppressing warnings makes a warning-only run exit 0). So `--min-severity
  // reject` on a fix-only extension yields `pass`/exit 0 by design — the caller
  // opted out of caring about fix-level findings.
  const findings = filterByMinSeverity(allFindings, options.minSeverity ?? "info");
  const verdict = computeVerdict(findings);

  const scriptsParsed = scriptFiles.filter((s) => !s.parseError).length;

  return {
    tool: "tabsmith-lint",
    version: options.version,
    inputPath: options.inputPath ?? rootDir,
    manifestVersion: manifest.manifest_version,
    browsers: {
      chrome: {
        verdict,
        findings,
        stats: {
          ...(options.package ? { packageFiles: options.package.files.length } : {}),
          filesScanned: files.length,
          scriptsParsed,
          parseErrors: scriptFiles.length - scriptsParsed,
        },
      },
    },
  };
}

function deriveHostSignals(apiCalls: ExtensionModel["apiCalls"]): HostAccessSignal[] {
  const out: HostAccessSignal[] = [];
  for (const c of apiCalls) {
    if (c.namespace === "cookies") out.push({ kind: "cookies", file: c.file, line: c.line });
    else if (c.namespace === "webRequest") out.push({ kind: "webRequest", file: c.file, line: c.line });
    else if (c.namespace === "declarativeNetRequest") out.push({ kind: "declarativeNetRequest", file: c.file, line: c.line });
    else if (c.namespace === "scripting" && c.path.includes("executeScript")) out.push({ kind: "scripting.executeScript", file: c.file, line: c.line });
  }
  return out;
}

/** Read static DNR rulesets named in the manifest. Paths outside the package,
 *  missing files and invalid JSON are skipped here (FUNC001 reports missing files). */
function loadDnrRulesets(rootDir: string, manifest: ManifestJson): DnrRuleset[] {
  const resources = (manifest as any).declarative_net_request?.rule_resources;
  if (!Array.isArray(resources)) return [];
  const out: DnrRuleset[] = [];
  for (const rs of resources) {
    if (typeof rs?.path !== "string") continue;
    const rel = refToRelPath(rs.path);
    if (!isWithinRoot(rootDir, rel)) continue;
    const abs = join(rootDir, rel);
    try {
      if (!existsSync(abs) || !statSync(abs).isFile()) continue;
      const content = stripBom(readFileSync(abs, "utf8"));
      let rules: unknown = null;
      try { rules = JSON.parse(content); } catch { rules = null; }
      out.push({ relPath: rel, id: typeof rs.id === "string" ? rs.id : undefined, enabled: rs.enabled !== false, content, rules });
    } catch {
      continue;
    }
  }
  return out;
}

/** Strip line (//) and block comments outside JSON strings (Chrome tolerates them in messages.json). */
export function stripJsonComments(src: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      out += c;
      if (c === "\\") { out += src[++i] ?? ""; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && src[i + 1] === "*") { const end = src.indexOf("*/", i + 2); i = end < 0 ? src.length : end + 1; continue; }
    out += c;
  }
  return out;
}

/** Read every _locales/<locale>/messages.json in the package. Missing or invalid
 *  files never throw; invalid JSON yields messages: null. */
function loadLocales(rootDir: string): LocaleMessages[] {
  const dir = join(rootDir, "_locales");
  const out: LocaleMessages[] = [];
  try {
    if (!existsSync(dir) || !statSync(dir).isDirectory()) return out;
    for (const locale of readdirSync(dir).sort()) {
      const rel = `_locales/${locale}/messages.json`;
      const abs = join(rootDir, rel);
      try {
        if (!existsSync(abs) || !statSync(abs).isFile()) continue;
        const content = stripBom(readFileSync(abs, "utf8"));
        let messages: Record<string, string> | null = null;
        try {
          const parsed = JSON.parse(stripJsonComments(content));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            messages = Object.create(null) as Record<string, string>;
            for (const [k, v] of Object.entries(parsed)) {
              const msg = (v as any)?.message;
              if (typeof msg === "string") messages[k.toLowerCase()] = msg;
            }
          }
        } catch {
          messages = null;
        }
        out.push({ locale, relPath: rel, content, messages });
      } catch {
        continue;
      }
    }
  } catch {
    return out;
  }
  return out;
}
