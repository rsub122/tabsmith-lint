import { readFileSync } from "node:fs";
import { posix } from "node:path";
import type { ExtensionModel, Finding } from "../engine/model.js";
import { walk } from "../parse/parse-script.js";
import { findLine, findLineByIndex } from "../engine/source-lines.js";
import { collectDnrRuleSources, findIdLine, strArr } from "./security.js";

// Chrome compatibility checks (silent breaks and silent behavior changes), added in v0.14.0.
// None of these is a Chrome Web Store policy violation, so every finding is `fix` or `info`.
//
// COMPAT001 (fix) — Chrome 158 (stable Nov 17, 2026) rejects blob: and filesystem: popup
//   URLs: popup URLs must use the chrome-extension scheme, both in action.default_popup
//   (the extension fails to load) and in action.setPopup() (the call fails).
//   Chromium commit 7811f3b45845.
// COMPAT003 (fix) — Chrome 158 no longer lets a blanket "*" web_accessible_resources entry
//   expose generated paths such as _favicon, so web pages and content scripts can only load
//   the extension's /_favicon/ URL if "_favicon/*" is declared explicitly.
//   Chromium commits 5095ebef6615 and fad4d6c9a552.
// COMPAT004 (fix) — since Chrome 156, declarativeNetRequest modifyHeaders drops response
//   header modifications that target a header Chrome hides from extensions, silently, while
//   the rule's other modifications still apply (CL 8405278, bug 502040109). The hidden set
//   comes from ChromeExtensionsAPIClient::ShouldHideResponseHeader(): on the Gaia host
//   (accounts.google.com) only, X-Chrome-ID-Consistency-Response (Chrome 156+) and
//   X-Chrome-Manage-Accounts (Chrome 157+, CL 8501321). Header names match
//   case-insensitively; trailing dots on the host are ignored.
// COMPAT005 (info) — from Chrome 160 (stable Jan 5, 2027; pulled forward from Chrome 161 by a
//   cherry-pick) the extension's own origin no longer upgrades withheld target hosts, so DNR
//   modifyHeaders/redirect rules and webRequest listeners stop matching requests the
//   extension itself initiates wherever the user withheld the target host. Flagged when the
//   manifest uses optional_host_permissions (so users can withhold hosts) together with such
//   a rule or listener. info only: static analysis cannot tell which requests the extension
//   initiates itself.
// PERM006 (info) — the manifest sets mime_types_handler (or the older mime_types): Chrome
//   shows a "Read and display PDF files" permission warning and disabled existing installs
//   until users accepted it; Google confirmed on Dec 22, 2026 that this is intentional.

const strs = strArr;

function manifestKeyLine(model: ExtensionModel, key: string): number | undefined {
  return findLine(model.manifestRaw, `"${key}"`);
}

// ---------------------------------------------------------------- COMPAT001

const BAD_POPUP_SCHEME_RE = /^\s*(blob|filesystem):/i;

export function compat001(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  const m = model.manifest as any;
  const push = (where: string, value: string, file: string, line: number | undefined) => {
    const scheme = BAD_POPUP_SCHEME_RE.exec(value)![1].toLowerCase();
    out.push({
      ruleId: "COMPAT001",
      severity: "fix",
      confidence: "high",
      title: "blob: or filesystem: URL used as the extension popup",
      message: `${where} is a ${scheme}: URL. Since Chrome 158 (stable Nov 17, 2026) popup URLs must use the chrome-extension scheme, so blob: and filesystem: popups are rejected${file === "manifest.json" ? " and the extension fails to load" : ""}. Use a normal extension page for the popup.`,
      file,
      line,
      fixHint: "Point the popup at an HTML file inside the extension package.",
    });
  };
  for (const key of ["action", "browser_action", "page_action"]) {
    const popup = m[key]?.default_popup;
    if (typeof popup === "string" && BAD_POPUP_SCHEME_RE.test(popup)) {
      push(`${key}.default_popup`, popup, "manifest.json", manifestKeyLine(model, "default_popup"));
    }
  }
  for (const script of model.scriptFiles) {
    if (!script.ast) continue;
    walk(script.ast, (node) => {
      if (node.type !== "CallExpression" && node.type !== "OptionalCallExpression") return;
      const c = node.callee;
      if ((c?.type !== "MemberExpression" && c?.type !== "OptionalMemberExpression") || c.computed) return;
      if (c.property?.type !== "Identifier" || c.property.name !== "setPopup") return;
      const arg = node.arguments?.[0];
      if (arg?.type !== "ObjectExpression") return;
      for (const p of arg.properties ?? []) {
        if (p.type !== "ObjectProperty" || p.computed) continue;
        const name = p.key?.type === "Identifier" ? p.key.name : p.key?.value;
        if (name !== "popup") continue;
        const v = p.value;
        const lit =
          v?.type === "StringLiteral" ? v.value
          : v?.type === "TemplateLiteral" && v.expressions.length === 0 ? v.quasis[0]?.value?.cooked
          : undefined;
        if (typeof lit === "string" && BAD_POPUP_SCHEME_RE.test(lit)) {
          push("The popup passed to setPopup()", lit, script.relPath, node.loc?.start.line);
        }
      }
    });
  }
  return out;
}

// ---------------------------------------------------------------- COMPAT002

// COMPAT002 (fix) - since Chrome 158 (stable Nov 17, 2026), DNR rules that match on
//   response header VALUES (values / excludedValues in condition.responseHeaders or
//   excludedResponseHeaders) are skipped for requests the extension has no host access
//   to, unless every such header is a CORS-safelisted response header or
//   Content-Encoding. Matching on header presence only is unaffected.
//   Chromium commit 22a2af917b63.

/** CORS-safelisted response headers plus Content-Encoding (CanMatchResponseHeaderValuesWithoutHostPermissions). */
export const HEADER_VALUE_MATCH_ALLOWLIST = new Set([
  "cache-control", "content-language", "content-length", "content-type", "expires", "last-modified", "pragma",
  "content-encoding",
]);

function headerValueConditionsNeedingHost(cond: any): string[] {
  if (!cond || typeof cond !== "object") return [];
  const out: string[] = [];
  for (const key of ["responseHeaders", "excludedResponseHeaders"]) {
    if (!Array.isArray(cond[key])) continue;
    for (const h of cond[key]) {
      if (!h || typeof h !== "object" || typeof h.header !== "string") continue;
      const onValues = (Array.isArray(h.values) && h.values.length > 0) || (Array.isArray(h.excludedValues) && h.excludedValues.length > 0);
      if (onValues && !HEADER_VALUE_MATCH_ALLOWLIST.has(h.header.trim().toLowerCase())) out.push(h.header);
    }
  }
  return out;
}

type HostPattern = { scheme: string; host: string; subdomains: boolean };

function parseHostPattern(p: string): HostPattern | "all" | undefined {
  const t = p.trim().toLowerCase();
  if (t === "<all_urls>") return "all";
  const m = /^(\*|https?|wss?|ftp|file|urn):\/\/([^/]*)(\/.*)?$/.exec(t);
  if (!m) return undefined;
  let host = m[2].replace(/:\d+$/, "");
  let subdomains = false;
  if (host === "*") return { scheme: m[1], host: "", subdomains: true };
  if (host.startsWith("*.")) { subdomains = true; host = host.slice(2); }
  return { scheme: m[1], host: host.replace(/\.+$/, ""), subdomains };
}

function patternCoversHost(p: HostPattern | "all", host: string): boolean {
  if (p === "all") return true;
  if (p.host === "" && p.subdomains) return true;
  return host === p.host || (p.subdomains && host.endsWith("." + p.host));
}

/** Hosts a DNR condition limits the rule to, or undefined when it cannot be told. */
function conditionHosts(cond: any): string[] | undefined {
  if (!cond || typeof cond !== "object") return undefined;
  const inc = strs(cond.requestDomains);
  if (inc.length) return inc.map((d) => d.toLowerCase().replace(/^\*\./, "").replace(/^\.+|\.+$/g, ""));
  if (typeof cond.urlFilter === "string") {
    const f = cond.urlFilter;
    const m = /^(?:\|\||\|)?(?:(?:[a-z][a-z0-9+.-]*|\*):\/\/)?(\*\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+\.?)(?=[:/*^|]|$)/i.exec(f);
    const anchored = /^\|/.test(f) || /^[a-z*]+:\/\//i.test(f) || /^\|\|/.test(f);
    if (m && (anchored || /^\|\|/.test(f))) return [m[2].toLowerCase().replace(/\.+$/, "")];
  }
  return undefined;
}

export function compat002(model: ExtensionModel): Finding[] {
  const m = model.manifest as any;
  // Chrome treats host match patterns in "permissions" as host permissions in MV3 as
  // well as MV2, and MV2 optional hosts live in "optional_permissions".
  const granted = [...strs(m.host_permissions), ...strs(m.permissions)]
    .map(parseHostPattern).filter((x): x is HostPattern | "all" => x !== undefined);
  const optionalHostKey = strs(m.optional_host_permissions);
  // MV2 optional hosts live in "optional_permissions"; name that key in the message.
  const mv2OptionalKey = m.manifest_version === 2 ? strs(m.optional_permissions) : [];
  const hostPatterns = (list: string[]) => list.map(parseHostPattern).filter((x): x is HostPattern | "all" => x !== undefined);
  const optional = hostPatterns([...optionalHostKey, ...mv2OptionalKey]);
  const optionalMv2Only = hostPatterns(optionalHostKey).length === 0 && hostPatterns(mv2OptionalKey).length > 0;
  const optionalKeyName = optionalMv2Only ? "optional_permissions" : "optional_host_permissions";
  if (granted.some((p) => p === "all" || (p.host === "" && p.subdomains))) return [];
  const out: Finding[] = [];
  for (const src of collectDnrRuleSources(model)) {
    if (!Array.isArray(src.rules)) continue;
    for (const rule of src.rules as any[]) {
      if (!rule || typeof rule !== "object") continue;
      const headers = headerValueConditionsNeedingHost(rule.condition);
      if (headers.length === 0) continue;
      const hosts = conditionHosts(rule.condition);
      // Provably covered: every host the rule can match is granted at install.
      if (hosts && hosts.length && hosts.every((h) => granted.some((p) => patternCoversHost(p, h)))) continue;
      const withheld = hosts && hosts.length ? hosts.some((h) => optional.some((p) => patternCoversHost(p, h))) : optional.length > 0;
      if (granted.length > 0 && !hosts) {
        // Partial host access and an unreadable scope: cannot tell. Stay quiet,
        // whether or not the manifest also declares optional hosts.
        continue;
      }
      const id = rule.id !== undefined ? " " + rule.id : "";
      const names = [...new Set(headers)].join(", ");
      const why = granted.length === 0 && optional.length === 0
        ? "the extension has no host permissions"
        : withheld && granted.length === 0
          ? "the extension relies on " + optionalKeyName + ", which users can withhold"
          : "the rule can match hosts outside the extension's granted host permissions";
      out.push({
        ruleId: "COMPAT002",
        severity: "fix",
        confidence: "medium",
        title: "declarativeNetRequest response-header value matching needs host access",
        message: "DNR rule" + id + " matches on the value of the response header " + names + ", and " + why + ". Since Chrome 158 (stable Nov 17, 2026) such rules are skipped for requests the extension has no host access to (only CORS-safelisted response headers and Content-Encoding can be value-matched without host access)." + (src.note ?? ""),
        file: src.file,
        line: src.baseLine ?? (rule.id !== undefined ? findIdLine(src.text, rule.id) : undefined) ?? findLine(src.text, headers[0]),
        fixHint: "Request host permissions for the sites whose response header values the rule matches, or match only on whether the header is present.",
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------- COMPAT003

/** Resource patterns as Chrome stores them: a leading "/" is prepended. */
function normPattern(p: string): string {
  return p.startsWith("/") ? p : "/" + p;
}

/** A blanket wildcard: matches every path ("*", "/*", "/**", "/*.*"). */
function isBlanketWildcard(p: string): boolean {
  return /^\/\*(\.\*|\*)?$/.test(normPattern(p));
}

/** Chrome's PatternExplicitlyReferencesFavicon: the pattern path starts with "/_favicon"
 *  and is followed by nothing or "/". */
function explicitlyReferencesFavicon(p: string): boolean {
  const n = normPattern(p);
  if (!n.startsWith("/_favicon")) return false;
  const rest = n.slice("/_favicon".length);
  return rest === "" || rest.startsWith("/");
}

const FAVICON_REF_RE = /_favicon\//;

const normRef = (p: string) => p.replace(/^\/+/, "").replace(/^\.\//, "");

function readMaybe(model: ExtensionModel, rel: string): string | undefined {
  const known = model.files.find((f) => f.relPath === rel);
  if (known) return known.content;
  try { return readFileSync(posix.join(model.rootDir, rel), "utf8"); } catch { return undefined; }
}

/** Relative import/export specifiers and importScripts() arguments in a script. */
function localDeps(content: string, from: string): string[] {
  const out: string[] = [];
  const re = /(?:\bimport\s*(?:[\w$*{}\s,]+?\s*from\s*)?|\bexport\s+[\w$*{}\s,]+?\s*from\s*|\bimport\s*\(\s*|\bimportScripts\s*\(\s*)["']([^"']+)["']/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content))) {
    const spec = m[1];
    if (!spec.startsWith(".") && !spec.startsWith("/")) continue;
    const base = spec.startsWith("/") ? spec.slice(1) : posix.normalize(posix.join(posix.dirname(from), spec));
    out.push(base);
  }
  return out;
}

/** Files that run as content scripts (manifest content_scripts, plus literal
 *  registerContentScripts/executeScript file lists), the CSS they list, and the
 *  local modules they import. Extension pages are not included: they can still
 *  load /_favicon/ in Chrome 158. */
function contentScriptFiles(model: ExtensionModel): Map<string, string> {
  const roots: string[] = [];
  const addList = (v: unknown) => { for (const x of strs(v)) roots.push(normRef(x)); };
  const cs = (model.manifest as any).content_scripts;
  if (Array.isArray(cs)) for (const e of cs) { addList(e?.js); addList(e?.css); }
  const literalStrings = (n: any): string[] | undefined => {
    if (n?.type === "ArrayExpression") {
      const vals = n.elements.map((x: any) => (x?.type === "StringLiteral" ? x.value : undefined));
      return vals.every((v: unknown) => typeof v === "string") ? vals : undefined;
    }
    return undefined;
  };
  for (const script of model.scriptFiles) {
    if (!script.ast) continue;
    walk(script.ast, (node) => {
      if (node.type !== "CallExpression" && node.type !== "OptionalCallExpression") return;
      const c = node.callee;
      if ((c?.type !== "MemberExpression" && c?.type !== "OptionalMemberExpression") || c.computed) return;
      const name = c.property?.type === "Identifier" ? c.property.name : undefined;
      if (name === "registerContentScripts" || name === "updateContentScripts") {
        const arr = node.arguments?.[0];
        if (arr?.type !== "ArrayExpression") return;
        for (const el of arr.elements ?? []) {
          if (el?.type !== "ObjectExpression") continue;
          for (const p of el.properties ?? []) {
            if (p.type !== "ObjectProperty") continue;
            const k = p.key?.type === "Identifier" ? p.key.name : p.key?.value;
            if (k === "js" || k === "css") for (const v of literalStrings(p.value) ?? []) roots.push(normRef(v));
          }
        }
      } else if (name === "executeScript") {
        const arg = node.arguments?.[0];
        if (arg?.type !== "ObjectExpression") return;
        for (const p of arg.properties ?? []) {
          if (p.type !== "ObjectProperty") continue;
          const k = p.key?.type === "Identifier" ? p.key.name : p.key?.value;
          if (k === "files") for (const v of literalStrings(p.value) ?? []) roots.push(normRef(v));
        }
      }
    });
  }
  const found = new Map<string, string>();
  const queue = [...roots];
  while (queue.length) {
    const rel = queue.shift()!;
    if (found.has(rel)) continue;
    const content = readMaybe(model, rel);
    if (content === undefined) continue;
    found.set(rel, content);
    if (/\.(m|c)?(j|t)sx?$/.test(rel)) queue.push(...localDeps(content, rel));
  }
  return found;
}

export function compat003(model: ExtensionModel): Finding[] {
  const war = (model.manifest as any).web_accessible_resources;
  if (!Array.isArray(war)) return [];
  const patterns: string[] = [];
  for (const entry of war) {
    if (typeof entry === "string") patterns.push(entry);
    else if (entry && typeof entry === "object") patterns.push(...strs(entry.resources));
  }
  if (!patterns.some(isBlanketWildcard)) return [];
  if (patterns.some(explicitlyReferencesFavicon)) return [];
  for (const [relPath, content] of contentScriptFiles(model)) {
    const m = FAVICON_REF_RE.exec(content);
    if (!m) continue;
    return [{
      ruleId: "COMPAT003",
      severity: "fix",
      confidence: "medium",
      title: 'web_accessible_resources "*" no longer exposes _favicon',
      message: "web_accessible_resources has a blanket \"*\" entry and the content script file " + relPath + " uses the extension's /_favicon/ URL, but \"_favicon/*\" is not declared. Since Chrome 158 (stable Nov 17, 2026) blanket wildcards no longer expose generated paths such as _favicon, so web pages and content scripts that load the favicon are refused. Extension pages can still load it.",
      file: relPath,
      line: findLineByIndex(content, m.index),
      fixHint: 'Add "_favicon/*" to the resources of the web_accessible_resources entry whose matches cover the pages that load the favicon.',
    }];
  }
  return [];
}

// ---------------------------------------------------------------- COMPAT004

/** Headers Chrome hides from extensions on the Gaia host (ShouldHideResponseHeader). */
export const HIDDEN_RESPONSE_HEADERS = new Set(["x-chrome-id-consistency-response", "x-chrome-manage-accounts"]);
const GAIA_HOST = "accounts.google.com";

/** Could this DNR condition match a request to accounts.google.com? Conservative: true
 *  unless the condition clearly limits the rule to other hosts. */
export function conditionCanMatchGaia(cond: any): boolean {
  if (!cond || typeof cond !== "object") return true;
  const hostMatches = (d: string) => {
    const h = d.toLowerCase().replace(/^\*\./, "").replace(/^\.+|\.+$/g, "");
    return h === GAIA_HOST || GAIA_HOST.endsWith("." + h);
  };
  const inc = strs(cond.requestDomains);
  if (inc.length && !inc.some(hostMatches)) return false;
  if (strs(cond.excludedRequestDomains).some((d) => {
    const h = d.toLowerCase().replace(/^\./, "").replace(/\.+$/, "");
    return GAIA_HOST === h || GAIA_HOST.endsWith("." + h);
  })) return false;
  if (typeof cond.urlFilter === "string") {
    const anchored = /^(?:\|\|?|\*?)((?:[a-z][a-z0-9+.-]*|\*):\/\/)?([^/*|^]*)/i.exec(cond.urlFilter);
    const host = (anchored?.[2] ?? "").replace(/:\d+$/, "");
    const isAnchored = /^\|/.test(cond.urlFilter) || /^[a-z*]+:\/\//i.test(cond.urlFilter);
    if (isAnchored && /^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.?$/i.test(host) && !hostMatches(host)) return false;
  }
  return true;
}

export function compat004(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  for (const src of collectDnrRuleSources(model)) {
    if (!Array.isArray(src.rules)) continue;
    for (const rule of src.rules as any[]) {
      if (!rule || typeof rule !== "object" || rule.action?.type !== "modifyHeaders") continue;
      const hits = (Array.isArray(rule.action.responseHeaders) ? rule.action.responseHeaders : []).filter(
        (h: any) => typeof h?.header === "string" && HIDDEN_RESPONSE_HEADERS.has(h.header.trim().toLowerCase()),
      );
      if (hits.length === 0 || !conditionCanMatchGaia(rule.condition)) continue;
      const id = rule.id !== undefined ? ` ${rule.id}` : "";
      const what = [...new Set(hits.map((h: any) => `${h.operation ?? "modify"} ${h.header}`))].join(", ");
      const line = src.baseLine ?? (rule.id !== undefined ? findIdLine(src.text, rule.id) : undefined) ?? findLine(src.text, hits[0].header);
      out.push({
        ruleId: "COMPAT004",
        severity: "fix",
        confidence: "high",
        title: "declarativeNetRequest modifyHeaders targets a response header Chrome hides",
        message: `DNR rule${id} uses modifyHeaders to ${what}. Since Chrome 156, declarativeNetRequest drops response header modifications that target a header Chrome hides from extensions, silently and with no error, while the rule's other modifications still apply. Chrome hides X-Chrome-ID-Consistency-Response (since 156) and X-Chrome-Manage-Accounts (since 157) on accounts.google.com.${src.note ?? ""}`,
        file: src.file,
        line,
        fixHint: "Do not rely on declarativeNetRequest to set, append or remove these Google sign-in response headers on accounts.google.com; Chrome offers no extension API that replaces them.",
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------- COMPAT005

const DYNAMIC_METHODS = new Set(["updateDynamicRules", "updateSessionRules"]);
const HEADER_REDIRECT_TYPES = new Set(["modifyHeaders", "redirect"]);

interface Compat005Hit {
  what: string;
  file: string;
  line?: number;
}

function memberName(n: any): string | undefined {
  if (!n || (n.type !== "MemberExpression" && n.type !== "OptionalMemberExpression")) return undefined;
  if (!n.computed && n.property?.type === "Identifier") return n.property.name;
  if (n.computed && n.property?.type === "StringLiteral") return n.property.value;
  return undefined;
}

function findCompat005Hits(model: ExtensionModel): Compat005Hit[] {
  const hits: Compat005Hit[] = [];
  for (const src of collectDnrRuleSources(model)) {
    if (!Array.isArray(src.rules)) continue;
    for (const rule of src.rules as any[]) {
      const t = rule?.action?.type;
      if (typeof t === "string" && HEADER_REDIRECT_TYPES.has(t)) {
        hits.push({
          what: `a declarativeNetRequest ${t} rule${src.dynamic ? " added at runtime" : ""}`,
          file: src.file,
          line: src.baseLine ?? (rule.id !== undefined ? findIdLine(src.text, rule.id) : undefined),
        });
        break;
      }
    }
  }
  for (const script of model.scriptFiles) {
    let wr: number | undefined;
    let dyn = false;
    if (script.ast) {
      walk(script.ast, (node) => {
        // <...>.webRequest.<event>.addListener(...)
        if (node.type === "CallExpression" || node.type === "OptionalCallExpression") {
          const c = node.callee;
          if (memberName(c) === "addListener") {
            const ev = c.object;
            const ns = ev && (ev.type === "MemberExpression" || ev.type === "OptionalMemberExpression") ? ev.object : undefined;
            if (memberName(ns) === "webRequest" && wr === undefined) wr = node.loc?.start.line;
          }
          if (DYNAMIC_METHODS.has(memberName(c) ?? "")) dyn = true;
        }
      });
    } else {
      // Unparsed script: fall back to text.
      const m = /webRequest\s*(\.\s*[\w$]+|\[[^\]]*\])\s*\.\s*addListener/.exec(script.content);
      if (m) wr = findLineByIndex(script.content, m.index);
      dyn = /update(Dynamic|Session)Rules/.test(script.content);
    }
    if (wr !== undefined) hits.push({ what: "a webRequest listener", file: script.relPath, line: wr });
    // Runtime rules built from variables are not readable as literals; if the script
    // registers dynamic/session rules and names modifyHeaders or redirect, count it.
    if (dyn && !hits.some((h) => h.file === script.relPath && h.what.startsWith("a declarativeNetRequest"))) {
      const already = collectDnrRuleSources(model).some((s) => s.file === script.relPath && s.dynamic && Array.isArray(s.rules));
      const m = /\btype\s*:\s*["'`](modifyHeaders|redirect)["'`]/.exec(script.content);
      if (!already && m) {
        hits.push({ what: `a declarativeNetRequest ${m[1]} rule added at runtime`, file: script.relPath, line: findLineByIndex(script.content, m.index) });
      }
    }
  }
  return hits;
}

export const COMPAT005_MESSAGE_TAIL =
  "From Chrome 160 (stable Jan 5, 2027) declarativeNetRequest header and redirect rules and webRequest listeners stop matching requests the extension itself initiates (from its service worker or an extension page) wherever the user withheld the target host, silently and with no error. Set ordinary headers in fetch() instead, and for headers that fetch() cannot set (Cookie, Origin, Referer) request the host with permissions.request on a user gesture. Info only: static analysis cannot tell which requests the extension initiates itself.";

export function compat005(model: ExtensionModel): Finding[] {
  const oh = strs((model.manifest as any).optional_host_permissions);
  if (oh.length === 0) return [];
  const hits = findCompat005Hits(model);
  if (hits.length === 0) return [];
  const kinds = [...new Set(hits.map((h) => h.what))];
  const first = hits[0];
  return [{
    ruleId: "COMPAT005",
    severity: "info",
    confidence: "medium",
    title: "Withheld hosts: extension-initiated requests lose header rules and webRequest from Chrome 160",
    message: `The manifest uses optional_host_permissions, so users can withhold hosts, and the extension has ${kinds.join(" and ")}. ${COMPAT005_MESSAGE_TAIL}`,
    file: first.file,
    line: first.line,
    fixHint: "Check every header/redirect rule and webRequest listener that can see requests your own extension initiates, and test on Chrome 160.0.8195.78 or later.",
  }];
}

// ---------------------------------------------------------------- PERM006

export function perm006(model: ExtensionModel): Finding[] {
  const m = model.manifest as any;
  const key = m.mime_types_handler !== undefined ? "mime_types_handler" : m.mime_types !== undefined ? "mime_types" : undefined;
  if (!key) return [];
  return [{
    ruleId: "PERM006",
    severity: "info",
    confidence: "high",
    title: "mime_types_handler shows a PDF permission warning",
    message: `The manifest sets ${key}. Chrome shows a "Read and display PDF files" permission warning for extensions that handle MIME types, and disabled existing installs until users accepted it. Google confirmed on Dec 22, 2026 that the change was intentional; removing the key in an update re-enables the extension for affected users.`,
    file: "manifest.json",
    line: manifestKeyLine(model, key),
    fixHint: "Keep the key only if the extension really needs to handle those MIME types, and mention the permission warning in your listing or release notes.",
  }];
}

export const compatRules = [compat001, compat002, compat003, compat004, compat005, perm006];
