import { isAbsolute, relative, resolve, sep } from "node:path";
import type { Finding, LintReport, Severity } from "../engine/model.js";
import { KNOWN_RULE_IDS, RULE_INFO } from "../rules/ids.js";

export const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
const REPO_URL = "https://github.com/rsub122/tabsmith-lint";

/** tabsmith severity → SARIF result level. */
export const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = { reject: "error", fix: "warning", info: "note" };

/** uriBaseId used when the extension root cannot be expressed relative to the
 *  working directory (input outside it, or a .zip/.crx whose files live inside
 *  the archive). Never an absolute local path. */
export const EXTENSION_ROOT = "EXTENSION_ROOT";
export const SRCROOT = "%SRCROOT%";

export interface SarifOptions {
  /** directory URIs are made relative to (default: process.cwd()); for GitHub
   *  code scanning this is the checkout root */
  cwd?: string;
}

const toPosix = (p: string) => p.split(sep).join("/").replace(/\\/g, "/");

export function ruleHelpUri(id: string): string {
  return `${REPO_URL}#rule-${id.toLowerCase()}`;
}

interface Base {
  /** POSIX prefix (possibly "") to put in front of a finding's extension-relative path */
  prefix: string;
  uriBaseId: string;
}

function locationBase(report: LintReport, cwd: string): Base {
  const isArchive = report.browsers.chrome.stats.packageFiles !== undefined;
  if (!isArchive) {
    const rel = relative(resolve(cwd), resolve(cwd, report.inputPath));
    if (!isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + sep) && !rel.startsWith("../")) {
      const p = toPosix(rel);
      return { prefix: p ? `${p}/` : "", uriBaseId: SRCROOT };
    }
  }
  return { prefix: "", uriBaseId: EXTENSION_ROOT };
}

function messageText(f: Finding): string {
  const parts = [f.title.endsWith(".") ? f.title : `${f.title}.`, f.message];
  if (f.fixHint) parts.push(`Fix: ${f.fixHint}`);
  return parts.filter(Boolean).join(" ");
}

/** Render a LintReport as a SARIF 2.1.0 log with a single run. Findings without a
 *  file are attributed to manifest.json (they are package- or manifest-level). */
export function renderSarif(report: LintReport, options: SarifOptions = {}): string {
  const base = locationBase(report, options.cwd ?? process.cwd());
  const ruleIds = [...KNOWN_RULE_IDS];
  const rules = ruleIds.map((id) => {
    const info = RULE_INFO[id];
    return {
      id,
      ...(info ? { name: info.name } : {}),
      shortDescription: { text: info?.shortDescription ?? id },
      helpUri: ruleHelpUri(id),
      properties: { tags: ["chrome-extension", "manifest-v3", ...(info?.chromeViolation ? [info.chromeViolation] : [])] },
    };
  });

  const results = report.browsers.chrome.findings.map((f) => {
    const file = toPosix(f.file ?? "manifest.json").replace(/^\.\//, "").replace(/^\/+/, "");
    const region = f.line !== undefined && f.line >= 1 ? { region: { startLine: f.line } } : {};
    const ruleIndex = ruleIds.indexOf(f.ruleId);
    return {
      ruleId: f.ruleId,
      ...(ruleIndex >= 0 ? { ruleIndex } : {}),
      level: SARIF_LEVEL[f.severity],
      message: { text: messageText(f) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: base.prefix + file, uriBaseId: base.uriBaseId },
            ...region,
          },
        },
      ],
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        ...(f.chromeViolationId ? { chromeViolationId: f.chromeViolationId } : {}),
      },
    };
  });

  const log = {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: "tabsmith-lint",
            version: report.version,
            semanticVersion: report.version,
            informationUri: REPO_URL,
            rules,
          },
        },
        ...(base.uriBaseId === EXTENSION_ROOT
          ? { originalUriBaseIds: { [EXTENSION_ROOT]: { description: { text: "Root of the linted extension (inside the .zip/.crx for archive input)." } } } }
          : {}),
        columnKind: "utf16CodeUnits",
        results,
        properties: { verdict: report.browsers.chrome.verdict, manifestVersion: report.manifestVersion },
      },
    ],
  };
  return JSON.stringify(log, null, 2);
}
