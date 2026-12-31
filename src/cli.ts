#!/usr/bin/env node
import { readFileSync, realpathSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { basename, dirname, join } from "node:path";
import type { Severity } from "./engine/model.js";
import { analyzeInput } from "./engine/analyze.js";
import { ManifestError } from "./engine/manifest.js";
import { KNOWN_RULE_IDS } from "./rules/ids.js";
import { parseChromeVersion } from "./rules/assets.js";
import { verdictExitCode } from "./engine/verdict.js";
import { renderHuman } from "./reporters/human.js";
import { renderJson } from "./reporters/json.js";
import { renderSarif } from "./reporters/sarif.js";
import { afterRun, isCI, resolveEndpoint, saveChoice, tabsmithHome, type Env, type TelemetryChoice, type TelemetryContext } from "./telemetry/index.js";

export interface CliResult {
  exitCode: 0 | 1 | 2 | 3;
  stdout?: string;
  stderr?: string;
  /** set when a lint actually ran (exit 0-2): the rule IDs that fired, for opt-in telemetry */
  ruleIds?: string[];
}

/** Generous cap for a --listing file (a store description is a few KB at most). */
const LISTING_MAX_BYTES = 256 * 1024;

export const REPO_URL = "https://github.com/rsub122/tabsmith-lint";
export const STAR_LINE = `Using tabsmith-lint? Star the repo or tell us at ${REPO_URL}/issues`;

export interface RunContext {
  env: Env;
  /** stdin and stdout are both terminals */
  interactive: boolean;
}

function defaultContext(): RunContext {
  return { env: process.env, interactive: !!process.stdin.isTTY && !!process.stdout.isTTY };
}

const USAGE =
  "Usage: tabsmith-lint <extension-dir | extension.zip | extension.crx> [--format human|json|sarif] [--browser chrome] [--min-severity reject|fix|info] [--ignore RULE[,RULE...]] [--fail-on reject|fix|none] [--listing FILE] [--assets DIR] [--previous-version V[,V...]] [--telemetry on|off]";

function version(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    return JSON.parse(readFileSync(join(here, "../package.json"), "utf8")).version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function helpText(): string {
  return `tabsmith-lint v${version()} - pre-submission compliance linter for Manifest V3 Chrome extensions

Point it at an unpacked extension directory, or at the .zip/.crx you upload, and it
flags likely Chrome Web Store rejection risks before you submit:
  - unused / excessive permissions (the "Purple Potassium" rejection)
  - Manifest V3 violations: remotely hosted code (script tags, injected <script> src,
    import, importScripts, chrome.scripting remote files), latent remote-code loaders
    in bundled code, string execution, forbidden extension-page CSP, Manifest V2
  - declarativeNetRequest rules that strip security headers (CSP, X-Frame-Options, ...)
    or redirect top-level page loads to a different site
  - listing metadata: name > 75 / description > 132 characters (any locale), and
    keyword spam ("Yellow Argon": Tags:/Keywords: blocks, lists of 3+ product names)
    in the name, description, and the store listing text given with --listing
  - obfuscated code ("Red Titanium": javascript-obfuscator output, packers, eval of
    decoded strings), naming the bundled package it comes from; minified code is fine
  - broken packaging: missing or wrong-case file references
  - broken localization: invalid _locales messages.json, _locales without default_locale,
    a missing default locale, or __MSG_ placeholders the default locale does not define
  - listing assets (info or fix, never reject): a missing, non-PNG or wrongly sized
    128x128 store icon, other icon sizes that do not match their declared size, an
    invalid manifest version (or one not higher than --previous-version), and with
    --assets the store screenshots and promo tiles
  - privacy disclosure hints (info only): analytics/telemetry, page URLs or content read
    alongside network requests, bundled analytics libraries, plain http:// or data in
    request URLs, Web Push, and a --listing text without a privacy policy
  - package hygiene (.zip/.crx input): .env files, private keys, .git, node_modules,
    source maps, tests and OS junk inside the upload; the 2 GB size limit; a leftover
    manifest "key"; manifest.json not at the zip root

${USAGE}

Options:
  --format human|json|sarif        output format (default: human). sarif = SARIF 2.1.0
                                   for GitHub code scanning; file paths are relative
                                   to the current directory
  --browser chrome                 target browser (only chrome is supported for now)
  --min-severity reject|fix|info   minimum severity to report (default: info)
  --ignore RULE[,RULE...]          drop findings from these rule IDs (e.g. PERM001,PKG001);
                                   repeatable; an unknown ID is an error. Ignored findings
                                   affect neither the output nor the verdict
  --fail-on reject|fix|none        lowest verdict that makes the exit code non-zero
                                   (default: fix). "reject" exits 0 when only fix/info
                                   findings remain; "none" always exits 0 unless the tool
                                   itself errors (exit 3). Output still shows every finding
  --listing FILE                   also check your store listing's detailed description
                                   (a plain-text or Markdown file) for keyword spam
  --assets DIR                     also check store listing images in DIR: screenshots
                                   must be 1280x800 or 640x400, 1 to 5 per folder
                                   (one folder per locale), promo tiles 440x280 / 1400x560
  --previous-version V[,V...]      the version(s) already published; flags a manifest
                                   version that is not strictly greater (repeatable)
  --telemetry on|off               save your choice for opt-in anonymous usage stats
                                   (off by default; TABSMITH_TELEMETRY=0 always disables;
                                   see the README for exactly what is sent)
  -v, --version                    print version
  -h, --help                       show this help

Exit codes: 0 pass | 1 needs fixes | 2 high rejection risk | 3 tool error
Docs: https://github.com/rsub122/tabsmith-lint`;
}

export function run(argv: string[], ctx: RunContext = defaultContext()): CliResult {
  let dir: string | undefined;
  let telemetry: string | undefined;
  let format = "human";
  let browser = "chrome";
  let minSeverity: Severity = "info";
  const ignore: string[] = [];
  let failOn = "fix";
  let listingPath: string | undefined;
  let assetsDir: string | undefined;
  const previousVersions: string[] = [];
  let emptyPreviousVersion = false;
  const addPreviousVersions = (value: string | undefined) => {
    const parsed = (value ?? "").split(",").map((x) => x.trim()).filter(Boolean);
    if (!parsed.length) emptyPreviousVersion = true;
    previousVersions.push(...parsed);
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--format") format = argv[++i];
    else if (arg === "--browser") browser = argv[++i];
    else if (arg === "--min-severity") minSeverity = argv[++i] as Severity;
    else if (arg === "--ignore") ignore.push(...(argv[++i] ?? "").split(",").map((x) => x.trim().toUpperCase()).filter(Boolean));
    else if (arg === "--fail-on") failOn = argv[++i] ?? "";
    else if (arg === "--listing") listingPath = argv[++i] ?? "";
    else if (arg === "--assets") assetsDir = argv[++i] ?? "";
    else if (arg === "--previous-version") addPreviousVersions(argv[++i]);
    else if (arg.startsWith("--assets=")) assetsDir = arg.slice("--assets=".length);
    else if (arg.startsWith("--previous-version=")) addPreviousVersions(arg.slice("--previous-version=".length));
    else if (arg === "--telemetry") telemetry = argv[++i] ?? "";
    else if (arg === "-h" || arg === "--help") return { exitCode: 0, stdout: helpText() };
    else if (arg === "-v" || arg === "--version") return { exitCode: 0, stdout: version() };
    else if (arg.startsWith("--")) return { exitCode: 3, stderr: `Unknown option: ${arg}\n${USAGE}` };
    else if (dir === undefined) dir = arg;
    else return { exitCode: 3, stderr: `Unexpected argument: ${arg}\n${USAGE}` };
  }

  let telemetryNote = "";
  if (telemetry !== undefined) {
    if (telemetry !== "on" && telemetry !== "off") return { exitCode: 3, stderr: `Invalid --telemetry "${telemetry}" (expected on|off).` };
    const saved = saveChoice(telemetry as TelemetryChoice, ctx.env);
    telemetryNote = saved
      ? `Telemetry ${telemetry === "on" ? "enabled" : "disabled"} (saved in ${tabsmithHome(ctx.env)}).`
      : `Telemetry ${telemetry === "on" ? "enabled" : "disabled"} for this run only (could not save to ${tabsmithHome(ctx.env)}).`;
    if (telemetry === "on" && !resolveEndpoint(ctx.env)) telemetryNote += " No telemetry endpoint is configured in this version, so nothing is sent.";
    if (!dir) return { exitCode: 0, stdout: telemetryNote };
  }

  if (!dir) return { exitCode: 3, stderr: `No extension directory or .zip/.crx provided.\n${USAGE}` };
  if (browser !== "chrome") return { exitCode: 3, stderr: `Only --browser chrome is currently supported (got "${browser}").` };
  if (!["human", "json", "sarif"].includes(format)) return { exitCode: 3, stderr: `Invalid --format "${format}" (expected human|json|sarif).` };
  if (!["reject", "fix", "info"].includes(minSeverity)) return { exitCode: 3, stderr: `Invalid --min-severity "${minSeverity}" (expected reject|fix|info).` };

  if (!["reject", "fix", "none"].includes(failOn)) return { exitCode: 3, stderr: `Invalid --fail-on "${failOn}" (expected reject|fix|none).` };
  const unknown = ignore.filter((id) => !KNOWN_RULE_IDS.includes(id));
  if (unknown.length) return { exitCode: 3, stderr: `Unknown rule ID in --ignore: ${unknown.join(", ")}. Known IDs: ${KNOWN_RULE_IDS.join(", ")}.` };

  let listing: { name: string; text: string } | undefined;
  if (listingPath !== undefined) {
    try {
      if (!listingPath || !statSync(listingPath).isFile()) throw new Error("not a file");
      if (statSync(listingPath).size > LISTING_MAX_BYTES) return { exitCode: 3, stderr: `--listing file is larger than ${LISTING_MAX_BYTES / 1024} KB: ${listingPath}` };
      listing = { name: basename(listingPath), text: readFileSync(listingPath, "utf8").replace(/^\uFEFF/, "") };
    } catch {
      return { exitCode: 3, stderr: `Cannot read --listing file: ${listingPath || "(missing value)"}` };
    }
  }

  let assets: { dir: string } | undefined;
  if (assetsDir !== undefined) {
    try {
      if (!assetsDir || !statSync(assetsDir).isDirectory()) throw new Error("not a directory");
      assets = { dir: assetsDir };
    } catch {
      return { exitCode: 3, stderr: "Cannot read --assets directory: " + (assetsDir || "(missing value)") };
    }
  }
  if (emptyPreviousVersion) return { exitCode: 3, stderr: "Invalid --previous-version: no version given (expected 1 to 4 dot-separated integers, e.g. 1.2.0). Pass a version or omit --previous-version." };
  const badPrev = previousVersions.filter((v) => !parseChromeVersion(v));
  if (badPrev.length) return { exitCode: 3, stderr: "Invalid --previous-version " + badPrev.map((v) => JSON.stringify(v)).join(", ") + " (expected 1 to 4 dot-separated integers, e.g. 1.2.0)." };

  let report;
  try {
    report = analyzeInput(dir, { version: version(), minSeverity, ignore, ...(listing ? { listing } : {}), ...(assets ? { assets } : {}), ...(previousVersions.length ? { previousVersions } : {}) });
  } catch (e) {
    const msg = e instanceof ManifestError ? e.message : (e as Error).message;
    return { exitCode: 3, stderr: `error: ${msg}` };
  }

  let stdout = format === "json" ? renderJson(report) : format === "sarif" ? renderSarif(report) : renderHuman(report, minSeverity);
  // One unobtrusive line for humans at a terminal; never in JSON/SARIF, CI or piped output.
  if (format === "human" && ctx.interactive && !isCI(ctx.env)) stdout += `\n\n${STAR_LINE}`;
  let exitCode = verdictExitCode(report.browsers.chrome.verdict);
  if (failOn === "none") exitCode = 0;
  else if (failOn === "reject" && exitCode === 1) exitCode = 0;
  return {
    exitCode,
    stdout,
    stderr: telemetryNote || undefined,
    ruleIds: report.browsers.chrome.findings.map((f) => f.ruleId),
  };
}

// Run as a CLI only when invoked directly (not when imported by tests). npm/npx
// install the bin as a SYMLINK (node_modules/.bin/tabsmith-lint -> dist/cli.js),
// so process.argv[1] is the symlink path while import.meta.url is the real file —
// compare realpaths, or the published binary silently does nothing.
let invokedDirectly = false;
try {
  invokedDirectly = !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
} catch {
  invokedDirectly = false;
}
if (invokedDirectly) {
  const ctx: TelemetryContext = defaultContext();
  const result = run(process.argv.slice(2), ctx);
  if (result.stdout) console.log(result.stdout);
  if (result.stderr) console.error(result.stderr);
  // Opt-in usage stats, after all output is written. Inert without an endpoint;
  // never throws, never changes the exit code, bounded by a short timeout.
  const finish = () => process.exit(result.exitCode);
  if (result.ruleIds) afterRun({ version: version(), ruleIds: result.ruleIds, ctx }).then(finish, finish);
  else finish();
}
