import { describe, it, expect } from "vitest";
import { analyzeExt } from "./tmp-ext.js";
import { coversMainFrame, redirectTarget, siteOf, sourceHosts } from "../src/rules/dnr.js";

const ext = (rules: object[], opts: { description?: string; extra?: Record<string, string | object>; enabled?: boolean } = {}) =>
  analyzeExt({
    "manifest.json": {
      manifest_version: 3,
      name: "Header Tool",
      version: "1.0.0",
      ...(opts.description ? { description: opts.description } : {}),
      permissions: ["declarativeNetRequest"],
      host_permissions: ["<all_urls>"],
      declarative_net_request: { rule_resources: [{ id: "r", enabled: opts.enabled ?? true, path: "rules.json" }] },
    },
    "rules.json": JSON.stringify(rules, null, 2),
    ...(opts.extra ?? {}),
  });
const dnr = (r: ReturnType<typeof ext>) => r.findings.filter((f) => f.ruleId === "DNR001");
const redirect = (redirectSpec: object, condition: object, id = 1, priority = 1) => ({
  id,
  priority,
  action: { type: "redirect", redirect: redirectSpec },
  condition,
});
const MAIN = { resourceTypes: ["main_frame"] };

describe("DNR001 helpers", () => {
  it("siteOf approximates the registrable domain", () => {
    expect(siteOf("www.example.com")).toBe("example.com");
    expect(siteOf("a.b.example.co.uk")).toBe("example.co.uk");
    expect(siteOf("alice.github.io")).toBe("alice.github.io");
    expect(siteOf("Example.COM.")).toBe("example.com");
    expect(siteOf("10.0.0.1")).toBe("10.0.0.1");
  });

  it("coversMainFrame follows Chrome's resourceTypes defaults", () => {
    expect(coversMainFrame({ resourceTypes: ["main_frame", "image"] })).toBe(true);
    expect(coversMainFrame({ resourceTypes: ["sub_frame", "image"] })).toBe(false);
    expect(coversMainFrame({})).toBe(false); // default: everything except main_frame
    expect(coversMainFrame({ excludedResourceTypes: ["image"] })).toBe(true);
    expect(coversMainFrame({ excludedResourceTypes: ["main_frame"] })).toBe(false);
  });

  it("redirectTarget reads url, transform.host and literal regexSubstitution; ignores extensionPath", () => {
    expect(redirectTarget({ url: "https://Other.example.net/x" })).toBe("other.example.net");
    expect(redirectTarget({ transform: { host: "netmirror.gold" } })).toBe("netmirror.gold");
    expect(redirectTarget({ regexSubstitution: "https://mirror.example.org/\\1" })).toBe("mirror.example.org");
    expect(redirectTarget({ regexSubstitution: "\\1://\\2" })).toBeUndefined();
    expect(redirectTarget({ extensionPath: "/blocked.html" })).toBeUndefined();
    expect(redirectTarget({ transform: { scheme: "https" } })).toBeUndefined();
  });

  it("sourceHosts reads requestDomains, anchored urlFilter and literal regexFilter domains", () => {
    expect(sourceHosts({ requestDomains: ["a.com", "b.org"] })).toEqual(["a.com", "b.org"]);
    expect(sourceHosts({ urlFilter: "||shop.example.com/cart" })).toEqual(["shop.example.com"]);
    expect(sourceHosts({ urlFilter: "|https://example.com/" })).toEqual(["example.com"]);
    expect(sourceHosts({ regexFilter: "^https://(www\\.)?example\\.com/(.*)" })).toEqual(["example.com"]);
    expect(sourceHosts({ urlFilter: "*" })).toEqual([]);
  });
});

describe("DNR001: top-level redirects to another site", () => {
  it("the reported pattern (requestDomains → transform.host, main_frame) → fix", () => {
    const f = dnr(ext([redirect({ transform: { host: "netmirror.gold" } }, { requestDomains: ["netmirror.ltd"], ...MAIN }, 1000, 10000)]));
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].confidence).toBe("high");
    expect(f[0].file).toBe("rules.json");
    expect(f[0].line).toBe(3);
    expect(f[0].message).toContain("from netmirror.ltd to netmirror.gold");
    expect(f[0].message).toMatch(/Misleading or Unexpected Behavior/);
    expect(f[0].message).not.toMatch(/added at runtime/); // static ruleset
  });

  it("no source domain (every matching page) → fix", () => {
    const f = dnr(ext([redirect({ url: "https://partner.example/landing" }, { urlFilter: "*", resourceTypes: ["main_frame"] })]));
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("from any matching site");
  });

  it("excludedResourceTypes without main_frame still covers top-level loads", () => {
    expect(dnr(ext([redirect({ url: "https://b.example.net/" }, { requestDomains: ["a.com"], excludedResourceTypes: ["image"] })]))).toHaveLength(1);
  });

  it.each([
    ["same-site https upgrade", { transform: { scheme: "https" } }, { requestDomains: ["example.com"], ...MAIN }],
    ["www → apex", { transform: { host: "example.com" } }, { requestDomains: ["www.example.com"], ...MAIN }],
    ["subdomain rewrite (old.reddit)", { transform: { host: "old.reddit.com" } }, { requestDomains: ["www.reddit.com"], ...MAIN }],
    ["Google sample: same-site path", { url: "https://example.com/redirected" }, { urlFilter: "||example.com/original", ...MAIN }],
    ["extension page", { extensionPath: "/blocked.html" }, { requestDomains: ["ads.example"], ...MAIN }],
    ["no resourceTypes (Chrome default excludes main_frame)", { url: "https://other.example.net/x.js" }, { requestDomains: ["cdn.example.com"] }],
    ["sub-resources only", { url: "https://cdn.other.net/lib.js" }, { requestDomains: ["cdn.example.com"], resourceTypes: ["script"] }],
    ["main_frame excluded", { url: "https://b.example.net/" }, { requestDomains: ["a.com"], excludedResourceTypes: ["main_frame"] }],
    ["backreference target", { regexSubstitution: "\\1" }, { regexFilter: "^(.*)$", ...MAIN }],
  ])("%s → not flagged", (_name, spec, condition) => {
    expect(dnr(ext([redirect(spec, condition)]))).toEqual([]);
  });

  it("non-redirect rules are ignored", () => {
    expect(dnr(ext([{ id: 1, priority: 1, action: { type: "block" }, condition: { requestDomains: ["a.com"], ...MAIN } }]))).toEqual([]);
  });

  it("target named in the description → info (looks disclosed)", () => {
    const f = dnr(ext([redirect({ transform: { host: "nitter.net" } }, { requestDomains: ["twitter.com"], ...MAIN })], { description: "Redirects Twitter links to Nitter." }));
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].message).toMatch(/looks disclosed/);
  });

  it("multi-domain source reports only the cross-site ones", () => {
    const f = dnr(ext([redirect({ transform: { host: "b.example.net" } }, { requestDomains: ["example.net", "a.com", "c.org"], ...MAIN })]));
    expect(f[0].message).toContain("from a.com, c.org to b.example.net");
  });

  it("disabled static ruleset is still reported with a note", () => {
    const f = dnr(ext([redirect({ url: "https://b.example.net/" }, { requestDomains: ["a.com"], ...MAIN })], { enabled: false }));
    expect(f[0].message).toMatch(/disabled by default/);
  });

  it("literal updateDynamicRules with priority >= 1000 → fix with runtime note and call line", () => {
    const js = `chrome.runtime.onInstalled.addListener(() => {
  chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [1000],
    addRules: [{ id: 1000, priority: 10000,
      action: { type: "redirect", redirect: { transform: { host: "netmirror.gold" } } },
      condition: { requestDomains: ["netmirror.ltd"], resourceTypes: ["main_frame"] } }],
  });
});`;
    const r = analyzeExt({
      "manifest.json": { manifest_version: 3, name: "Header Tool", description: "Add, modify or remove a header for any request.", version: "1", permissions: ["declarativeNetRequest"], background: { service_worker: "bg.js" } },
      "bg.js": js,
    });
    const f = r.findings.filter((x) => x.ruleId === "DNR001");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].file).toBe("bg.js");
    expect(f[0].line).toBe(2);
    expect(f[0].message).toMatch(/added at runtime with priority 10000/);
    expect(f[0].message).toMatch(/updateDynamicRules/);
    expect(f[0].message).toMatch(/not named/);
  });
});
