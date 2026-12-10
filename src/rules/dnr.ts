import type { ExtensionModel, Finding, Severity } from "../engine/model.js";
import { collectDnrRuleSources, findIdLine, strArr, type RuleSource } from "./security.js";

// DNR001 — declarativeNetRequest rules that redirect top-level page loads
// (resourceType main_frame) to a different site. Sending users somewhere other than
// the site they navigated to is the pattern reported to the Chrome Web Store as
// "Misleading or Unexpected Behavior" (an ~800k-user extension added runtime rules
// redirecting one domain's pages to another, with priority 10000, undisclosed in its
// listing). Deterministic from literal rules (same reader as SEC001: static rulesets
// plus literal updateDynamicRules/updateSessionRules addRules).
//  - Only `redirect` rules whose condition covers main_frame are judged: explicit
//    `resourceTypes` containing it, or `excludedResourceTypes` without it. A rule
//    with neither never matches main_frame (Chrome's default), so it is skipped.
//  - Target host from redirect.url, redirect.transform.host, or a literal host in
//    redirect.regexSubstitution. extensionPath redirects (the extension's own page)
//    and same-site rewrites (http→https, www., subdomain, path) are not flagged.
//  - Source sites from requestDomains, a domain-anchored urlFilter or a literal
//    domain in regexFilter; a rule with none redirects every matching page.
//  - Severity `fix`; `info` when the target site is named in the manifest name or
//    description or the --listing text (it looks disclosed). The message notes
//    runtime registration with priority >= 1000, the reported pattern.

/** Two-label public suffixes and multi-tenant hosting suffixes where each subdomain
 *  is a different site (approximation of the Public Suffix List, no dependency). */
const MULTI_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
  "co.kr", "co.in", "com.br", "com.cn", "com.tw", "com.hk", "com.sg", "com.mx", "com.ar", "com.tr", "co.za", "com.ua",
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
  "herokuapp.com", "blogspot.com", "appspot.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com",
]);

export function siteOf(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "").replace(/:\d+$/, "");
  if (/^\d+(\.\d+){3}$/.test(h) || h.includes(":")) return h;
  const labels = h.split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const last2 = labels.slice(-2).join(".");
  if (MULTI_SUFFIXES.has(last2)) return labels.slice(-3).join(".");
  const last3 = labels.slice(-3).join(".");
  if (MULTI_SUFFIXES.has(last3)) return labels.slice(-4).join(".");
  return last2;
}

const HOST_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i;

function hostFromUrl(u: unknown): string | undefined {
  if (typeof u !== "string") return undefined;
  const m = /^https?:\/\/([^/?#\\]+)/i.exec(u.trim());
  if (!m) return undefined;
  const host = m[1].replace(/^[^@]*@/, "").replace(/:\d+$/, "");
  return HOST_RE.test(host) ? host.toLowerCase() : undefined;
}

export function sourceHosts(cond: any): string[] {
  if (!cond || typeof cond !== "object") return [];
  const out = strArr(cond.requestDomains).filter((d) => HOST_RE.test(d)).map((d) => d.toLowerCase());
  if (typeof cond.urlFilter === "string") {
    const m = /^(?:\|\||\|?https?:\/\/|\*:\/\/)([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i.exec(cond.urlFilter);
    if (m) out.push(m[1].toLowerCase());
  }
  if (typeof cond.regexFilter === "string") {
    const m = /([a-z0-9-]+(?:\\\.[a-z0-9-]+)+)/i.exec(cond.regexFilter);
    if (m) out.push(m[1].replace(/\\\./g, ".").toLowerCase());
  }
  return [...new Set(out)];
}

export function coversMainFrame(cond: any): boolean {
  if (!cond || typeof cond !== "object") return false;
  if (Array.isArray(cond.resourceTypes)) return cond.resourceTypes.includes("main_frame");
  if (Array.isArray(cond.excludedResourceTypes)) return !cond.excludedResourceTypes.includes("main_frame");
  return false;
}

export function redirectTarget(redirect: any): string | undefined {
  if (!redirect || typeof redirect !== "object") return undefined;
  if (typeof redirect.extensionPath === "string") return undefined;
  const fromUrl = hostFromUrl(redirect.url);
  if (fromUrl) return fromUrl;
  const th = redirect.transform?.host;
  if (typeof th === "string" && HOST_RE.test(th)) return th.toLowerCase();
  return hostFromUrl(redirect.regexSubstitution);
}

function disclosed(model: ExtensionModel, site: string): boolean {
  const m = model.manifest as any;
  const texts = [m.name, m.description, model.listing?.text].filter((t): t is string => typeof t === "string");
  const label = site.split(".")[0];
  return texts.some((t) => {
    const lower = t.toLowerCase();
    return lower.includes(site) || (label.length >= 4 && new RegExp(`\\b${label.replace(/[^a-z0-9-]/g, "")}\\b`).test(lower));
  });
}

function judge(model: ExtensionModel, src: RuleSource): Finding[] {
  if (!Array.isArray(src.rules)) return [];
  const out: Finding[] = [];
  for (const rule of src.rules as any[]) {
    if (!rule || typeof rule !== "object" || rule.action?.type !== "redirect") continue;
    if (!coversMainFrame(rule.condition)) continue;
    const target = redirectTarget(rule.action.redirect);
    if (!target) continue;
    const targetSite = siteOf(target);
    const sources = sourceHosts(rule.condition);
    const crossSite = sources.filter((h) => siteOf(h) !== targetSite);
    if (sources.length && !crossSite.length) continue; // same-site rewrite
    const from = sources.length ? crossSite.slice(0, 3).join(", ") + (crossSite.length > 3 ? ", ..." : "") : "any matching site";
    const isDisclosed = disclosed(model, targetSite);
    const severity: Severity = isDisclosed ? "info" : "fix";
    const id = rule.id !== undefined ? ` ${rule.id}` : "";
    const priority = typeof rule.priority === "number" ? rule.priority : 1;
    const escalate = src.dynamic && priority >= 1000
      ? ` It is added at runtime with priority ${priority}, which overrides other extensions' rules; that combination is the pattern in a public abuse report.`
      : "";
    const disclosure = isDisclosed
      ? ` ${targetSite} is named in the extension's name, description or listing, so it looks disclosed; make sure the listing says pages are redirected.`
      : ` ${targetSite} is not named in the manifest name/description${model.listing ? " or the listing text" : ""}.`;
    out.push({
      ruleId: "DNR001",
      severity,
      confidence: "high",
      title: "declarativeNetRequest rule redirects top-level pages to another site",
      message: `DNR rule${id} redirects top-level page loads (main_frame) from ${from} to ${target}.${src.note ?? ""}${escalate}${disclosure} Sending users to a different site than the one they opened must be the extension's clearly disclosed purpose, or reviewers treat it as Misleading or Unexpected Behavior.`,
      file: src.file,
      line: src.baseLine ?? (rule.id !== undefined ? findIdLine(src.text, rule.id) : undefined),
      fixHint:
        "If the redirect is the feature, say so plainly in the listing and the extension description (which site, to where, and how to turn it off), and prefer letting the user enable it. Otherwise remove the rule, limit it to sub-resources, or redirect to a page inside the extension (redirect.extensionPath).",
    });
  }
  return out;
}

export function dnr001(model: ExtensionModel): Finding[] {
  return collectDnrRuleSources(model).flatMap((src) => judge(model, src));
}

export const dnrRules = [dnr001];
