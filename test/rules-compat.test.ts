import { describe, it, expect } from "vitest";
import { analyzeExt } from "./tmp-ext.js";

type Files = Record<string, string | object>;
const base = (extra: object = {}): object => ({ manifest_version: 3, name: "Compat", version: "1.0.0", ...extra });
const run = (files: Files, id: string) => analyzeExt(files).findings.filter((f) => f.ruleId === id);
const ruleset = (manifestExtra: object, rules: object[]): Files => ({
  "manifest.json": base({ permissions: ["declarativeNetRequest"], declarative_net_request: { rule_resources: [{ id: "r", enabled: true, path: "rules.json" }] }, ...manifestExtra }),
  "rules.json": JSON.stringify(rules, null, 2),
});

describe("COMPAT001 blob:/filesystem: popups", () => {
  it("flags a blob: default_popup in the manifest", () => {
    const f = run({ "manifest.json": base({ action: { default_popup: "blob:chrome-extension://abc/popup.html" } }) }, "COMPAT001");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].message).toContain("action.default_popup is a blob: URL");
    expect(f[0].message).toContain("fails to load");
  });
  it("flags a filesystem: default_popup without repeating the scheme", () => {
    const f = run({ "manifest.json": base({ action: { default_popup: "filesystem:chrome-extension://abc/temporary/popup.html" } }) }, "COMPAT001");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("is a filesystem: URL");
    expect(f[0].message).toContain("blob: and filesystem: popups are rejected");
    expect(f[0].message).not.toContain("filesystem: and filesystem:");
  });
  it("flags MV2 browser_action default_popup", () => {
    expect(run({ "manifest.json": base({ manifest_version: 2, browser_action: { default_popup: "blob:chrome-extension://abc/p.html" } }) }, "COMPAT001")).toHaveLength(1);
  });
  it("flags setPopup() with a blob: or filesystem: literal", () => {
    const f = run({
      "manifest.json": base({ action: {} }),
      "sw.js": "chrome.action.setPopup({ popup: 'blob:chrome-extension://abc/p.html' });\nchrome.action.setPopup({ tabId, popup: 'filesystem:chrome-extension://abc/temporary/p.html' });\n",
    }, "COMPAT001");
    expect(f).toHaveLength(2);
    expect(f[0].file).toBe("sw.js");
    expect(f[0].message).not.toContain("fails to load");
    expect(f[1].message).toContain("is a filesystem: URL");
  });
  it("does not flag normal popup pages", () => {
    expect(run({ "manifest.json": base({ action: { default_popup: "popup.html" } }), "popup.html": "<html></html>", "sw.js": "chrome.action.setPopup({ popup: 'other.html' });" }, "COMPAT001")).toHaveLength(0);
  });
});

describe("COMPAT002 DNR response-header value matching without host access", () => {
  const valueRule = (header: string, extra: object = {}, id = 1) => ({ id, priority: 1, action: { type: "block" }, condition: { responseHeaders: [{ header, values: ["x*"] }], ...extra } });
  it("flags a set-cookie value match when the extension has no host permissions", () => {
    const f = run(ruleset({}, [valueRule("Set-Cookie")]), "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].message).toContain("Set-Cookie");
    expect(f[0].message).toContain("Chrome 158");
    expect(f[0].file).toBe("rules.json");
  });
  it("flags excludedValues in excludedResponseHeaders", () => {
    const rules = [{ id: 2, priority: 1, action: { type: "allow" }, condition: { excludedResponseHeaders: [{ header: "x-custom", excludedValues: ["a"] }] } }];
    expect(run(ruleset({}, rules), "COMPAT002")).toHaveLength(1);
  });
  it("does not flag presence-only conditions or allowlisted headers", () => {
    const rules = [
      { id: 1, priority: 1, action: { type: "block" }, condition: { responseHeaders: [{ header: "set-cookie" }] } },
      { id: 2, priority: 1, action: { type: "block" }, condition: { responseHeaders: [{ header: "set-cookie", values: [] }] } },
      valueRule("Content-Type", {}, 3),
      valueRule("content-encoding", {}, 4),
      valueRule("Cache-Control", {}, 5),
    ];
    expect(run(ruleset({}, rules), "COMPAT002")).toHaveLength(0);
  });
  it("does not flag when the extension has <all_urls> host access", () => {
    expect(run(ruleset({ host_permissions: ["<all_urls>"] }, [valueRule("set-cookie")]), "COMPAT002")).toHaveLength(0);
    expect(run(ruleset({ host_permissions: ["*://*/*"] }, [valueRule("set-cookie")]), "COMPAT002")).toHaveLength(0);
  });
  it("does not flag a rule limited to a granted host, but flags one limited to another host", () => {
    const ok = run(ruleset({ host_permissions: ["https://*.example.com/*"] }, [valueRule("set-cookie", { requestDomains: ["api.example.com"] })]), "COMPAT002");
    expect(ok).toHaveLength(0);
    const bad = run(ruleset({ host_permissions: ["https://*.example.com/*"] }, [valueRule("set-cookie", { urlFilter: "||other.test/" })]), "COMPAT002");
    expect(bad).toHaveLength(1);
  });
  it("flags when host access is only optional", () => {
    const f = run(ruleset({ permissions: ["declarativeNetRequest"], optional_host_permissions: ["*://*/*"] }, [valueRule("set-cookie")]), "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("optional_host_permissions");
  });
  it("counts host match patterns in MV3 permissions as granted host access (regression)", () => {
    const rule = { id: 1, priority: 1, action: { type: "block" }, condition: { requestDomains: ["example.com"], responseHeaders: [{ header: "set-cookie", values: ["x"] }] } };
    const ok = run(ruleset({ permissions: ["declarativeNetRequest", "https://*.example.com/*"] }, [rule]), "COMPAT002");
    expect(ok).toHaveLength(0);
    const other = run(ruleset({ permissions: ["declarativeNetRequest", "https://*.example.com/*"] }, [{ ...rule, condition: { ...rule.condition, requestDomains: ["other.test"] } }]), "COMPAT002");
    expect(other).toHaveLength(1);
    expect(other[0].message).not.toContain("the extension has no host permissions");
    expect(run(ruleset({ permissions: ["declarativeNetRequest", "<all_urls>"] }, [valueRule("set-cookie")]), "COMPAT002")).toHaveLength(0);
  });
  it("counts host match patterns in MV2 optional_permissions as optional hosts (regression)", () => {
    const mv2 = (extra: object) => ({
      "manifest.json": { manifest_version: 2, name: "Compat", version: "1.0.0", permissions: ["declarativeNetRequest"], declarative_net_request: { rule_resources: [{ id: "r", enabled: true, path: "rules.json" }] }, ...extra },
      "rules.json": JSON.stringify([valueRule("set-cookie")]),
    });
    const f = run(mv2({ optional_permissions: ["*://*.example.com/*"] }), "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].message).not.toContain("the extension has no host permissions");
    expect(f[0].message).toContain("relies on optional_permissions, which users can withhold");
    expect(f[0].message).not.toContain("optional_host_permissions");
    const g = run(mv2({ optional_permissions: ["tabs"] }), "COMPAT002");
    expect(g).toHaveLength(1);
    expect(g[0].message).toContain("the extension has no host permissions");
  });
  it("stays quiet for an unscoped rule with partial granted hosts, with or without optional hosts (consistency)", () => {
    const unscoped = [valueRule("set-cookie")];
    expect(run(ruleset({ host_permissions: ["https://*.example.com/*"] }, unscoped), "COMPAT002")).toHaveLength(0);
    expect(run(ruleset({ host_permissions: ["https://*.example.com/*"], optional_host_permissions: ["https://*.other.test/*"] }, unscoped), "COMPAT002")).toHaveLength(0);
    expect(run(ruleset({ permissions: ["declarativeNetRequest", "https://*.example.com/*"], optional_host_permissions: ["https://*.other.test/*"] }, unscoped), "COMPAT002")).toHaveLength(0);
    expect(run(ruleset({ host_permissions: ["https://*.example.com/*"], optional_host_permissions: ["<all_urls>"] }, unscoped), "COMPAT002")).toHaveLength(0);
    const mv2 = {
      "manifest.json": { manifest_version: 2, name: "Compat", version: "1.0.0", permissions: ["declarativeNetRequest", "https://*.example.com/*"], optional_permissions: ["https://*.other.test/*"], declarative_net_request: { rule_resources: [{ id: "r", enabled: true, path: "rules.json" }] } },
      "rules.json": JSON.stringify(unscoped),
    };
    expect(run(mv2, "COMPAT002")).toHaveLength(0);
  });
  it("still flags a scoped rule outside the granted hosts when optional hosts are declared", () => {
    const partial = { host_permissions: ["https://*.example.com/*"], optional_host_permissions: ["https://*.other.test/*"] };
    const opt = run(ruleset(partial, [valueRule("set-cookie", { requestDomains: ["other.test"] })]), "COMPAT002");
    expect(opt).toHaveLength(1);
    expect(opt[0].message).toContain("outside the extension's granted host permissions");
    expect(run(ruleset(partial, [valueRule("set-cookie", { urlFilter: "||third.test/" })]), "COMPAT002")).toHaveLength(1);
    expect(run(ruleset(partial, [valueRule("set-cookie", { requestDomains: ["api.example.com"] })]), "COMPAT002")).toHaveLength(0);
  });
  it("still flags an unscoped rule when host access is only optional, and names the MV3 key", () => {
    const f = run(ruleset({ optional_host_permissions: ["https://*.other.test/*"] }, [valueRule("set-cookie")]), "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("relies on optional_host_permissions, which users can withhold");
  });
  it("names optional_host_permissions for MV2 when that key holds the optional hosts", () => {
    const mv2 = {
      "manifest.json": { manifest_version: 2, name: "Compat", version: "1.0.0", permissions: ["declarativeNetRequest"], optional_host_permissions: ["https://*.other.test/*"], declarative_net_request: { rule_resources: [{ id: "r", enabled: true, path: "rules.json" }] } },
      "rules.json": JSON.stringify([valueRule("set-cookie")]),
    };
    const f = run(mv2, "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("relies on optional_host_permissions, which users can withhold");
  });
  it("reads literal dynamic rules", () => {
    const f = run({
      "manifest.json": base({ permissions: ["declarativeNetRequest"] }),
      "sw.js": "chrome.declarativeNetRequest.updateSessionRules({ addRules: [{ id: 7, priority: 1, action: { type: 'block' }, condition: { responseHeaders: [{ header: 'set-cookie', values: ['a'] }] } }] });",
    }, "COMPAT002");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("runtime");
  });
});

describe("COMPAT003 blanket WAR wildcard no longer exposes _favicon", () => {
  const fav = "const url = new URL(chrome.runtime.getURL('/_favicon/'));\n";
  const war = (resources: string[]) => [{ resources, matches: ["<all_urls>"] }];
  it("flags a content script that loads /_favicon/ with only a blanket wildcard", () => {
    const f = run({ "manifest.json": base({ permissions: ["favicon"], content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }], web_accessible_resources: war(["*"]) }), "content.js": fav }, "COMPAT003");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].file).toBe("content.js");
  });
  it("flags /* and MV2 string-form web_accessible_resources", () => {
    expect(run({ "manifest.json": base({ content_scripts: [{ matches: ["<all_urls>"], js: ["/content.js"] }], web_accessible_resources: war(["/*"]) }), "content.js": fav }, "COMPAT003")).toHaveLength(1);
    expect(run({ "manifest.json": base({ manifest_version: 2, content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }], web_accessible_resources: ["*"] }), "content.js": fav }, "COMPAT003")).toHaveLength(1);
  });
  it("flags content script CSS and dynamically registered content scripts", () => {
    expect(run({ "manifest.json": base({ content_scripts: [{ matches: ["<all_urls>"], css: ["style.css"] }], web_accessible_resources: war(["*"]) }), "style.css": ".a{background:url('chrome-extension://__MSG_@@extension_id__/_favicon/')}" }, "COMPAT003")).toHaveLength(1);
    expect(run({ "manifest.json": base({ web_accessible_resources: war(["*"]) }), "sw.js": "chrome.scripting.registerContentScripts([{ id: 'a', matches: ['<all_urls>'], js: ['dyn.js'] }]);", "dyn.js": fav }, "COMPAT003")).toHaveLength(1);
  });
  it("flags a module imported by a content script", () => {
    expect(run({ "manifest.json": base({ content_scripts: [{ matches: ["<all_urls>"], js: ["cs/content.js"] }], web_accessible_resources: war(["*"]) }), "cs/content.js": "import { f } from './lib/fav.js';", "cs/lib/fav.js": fav }, "COMPAT003")).toHaveLength(1);
  });
  it("does not flag extension-page-only favicon use (popup, new tab override)", () => {
    expect(run({ "manifest.json": base({ action: { default_popup: "popup.html" }, web_accessible_resources: war(["*"]) }), "popup.html": "<script src='popup.js'><\/script>", "popup.js": fav }, "COMPAT003")).toHaveLength(0);
    expect(run({ "manifest.json": base({ chrome_url_overrides: { newtab: "newtab.html" }, content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }], web_accessible_resources: war(["*"]) }), "newtab.html": "<script src='newtab.js'><\/script>", "newtab.js": fav, "content.js": "console.log(1);" }, "COMPAT003")).toHaveLength(0);
  });
  it("does not flag when _favicon/* is declared explicitly, or without a blanket wildcard", () => {
    expect(run({ "manifest.json": base({ content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }], web_accessible_resources: war(["*", "_favicon/*"]) }), "content.js": fav }, "COMPAT003")).toHaveLength(0);
    expect(run({ "manifest.json": base({ content_scripts: [{ matches: ["<all_urls>"], js: ["content.js"] }], web_accessible_resources: war(["images/*"]) }), "content.js": fav }, "COMPAT003")).toHaveLength(0);
  });
});

describe("COMPAT003 rule metadata", () => {
  it("describes the content-script-only check", async () => {
    const { RULE_INFO } = await import("../src/rules/ids.js");
    expect(RULE_INFO.COMPAT003.shortDescription).toContain("while a content script loads /_favicon/");
  });
});

describe("COMPAT004 DNR modifyHeaders on hidden Gaia response headers", () => {
  const mh = (header: string, condition: object = {}, id = 1) => ({ id, priority: 1, action: { type: "modifyHeaders", responseHeaders: [{ header, operation: "remove" }] }, condition });
  it("flags removing X-Chrome-ID-Consistency-Response", () => {
    const f = run(ruleset({ host_permissions: ["<all_urls>"] }, [mh("X-Chrome-ID-Consistency-Response")]), "COMPAT004");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].message).toContain("Chrome 156");
  });
  it("flags x-chrome-manage-accounts case-insensitively on accounts.google.com", () => {
    expect(run(ruleset({}, [mh("x-chrome-manage-accounts", { requestDomains: ["accounts.google.com"] })]), "COMPAT004")).toHaveLength(1);
  });
  it("does not flag rules limited to other hosts, request headers, or other headers", () => {
    expect(run(ruleset({}, [mh("X-Chrome-Manage-Accounts", { requestDomains: ["example.com"] })]), "COMPAT004")).toHaveLength(0);
    expect(run(ruleset({}, [mh("X-Chrome-Manage-Accounts", { excludedRequestDomains: ["google.com"] })]), "COMPAT004")).toHaveLength(0);
    const req = [{ id: 1, priority: 1, action: { type: "modifyHeaders", requestHeaders: [{ header: "X-Chrome-ID-Consistency-Response", operation: "remove" }] }, condition: {} }];
    expect(run(ruleset({}, req), "COMPAT004")).toHaveLength(0);
    expect(run(ruleset({}, [mh("X-Frame-Options")]), "COMPAT004")).toHaveLength(0);
  });
});

describe("COMPAT005 withheld hosts and extension-initiated requests", () => {
  const opt = { optional_host_permissions: ["*://*/*"] };
  it("flags optional_host_permissions with a static redirect rule, naming Chrome 160 and Jan 5, 2027", () => {
    const f = run(ruleset(opt, [{ id: 1, priority: 1, action: { type: "redirect", redirect: { url: "https://example.com/" } }, condition: {} }]), "COMPAT005");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].message).toContain("Chrome 160 (stable Jan 5, 2027)");
    expect(f[0].message).not.toContain("161");
  });
  it("flags a webRequest listener", () => {
    const f = run({ "manifest.json": base({ ...opt, permissions: ["webRequest"] }), "sw.js": "chrome.webRequest.onBeforeSendHeaders.addListener(() => {}, { urls: ['<all_urls>'] });" }, "COMPAT005");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("webRequest listener");
  });
  it("flags runtime rules built from variables (fallback)", () => {
    const f = run({ "manifest.json": base({ ...opt, permissions: ["declarativeNetRequest"] }), "sw.js": "const rules = makeRules();\nchrome.declarativeNetRequest.updateDynamicRules({ addRules: rules.map((r) => ({ ...r, action: { type: 'modifyHeaders' } })) });" }, "COMPAT005");
    expect(f).toHaveLength(1);
  });
  it("does not use the fallback for an unrelated 'redirect' string", () => {
    expect(run({ "manifest.json": base({ ...opt, permissions: ["declarativeNetRequest"] }), "sw.js": "const rules = makeRules();\nchrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: rules });\nconst mode = 'redirect';" }, "COMPAT005")).toHaveLength(0);
  });
  it("does not flag without optional_host_permissions, or with only block rules", () => {
    expect(run(ruleset({}, [{ id: 1, priority: 1, action: { type: "redirect", redirect: { url: "https://example.com/" } }, condition: {} }]), "COMPAT005")).toHaveLength(0);
    expect(run(ruleset(opt, [{ id: 1, priority: 1, action: { type: "block" }, condition: {} }]), "COMPAT005")).toHaveLength(0);
  });
});

describe("PERM006 mime_types_handler PDF warning", () => {
  it("flags mime_types_handler as info", () => {
    const f = run({ "manifest.json": base({ mime_types_handler: { "application/pdf": { handler_url: "viewer.html" } } }) }, "PERM006");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].message).toContain("Read and display PDF files");
  });
  it("flags the older mime_types key", () => {
    expect(run({ "manifest.json": base({ mime_types: ["application/pdf"] }) }, "PERM006")).toHaveLength(1);
  });
  it("does not flag manifests without the key", () => {
    expect(run({ "manifest.json": base() }, "PERM006")).toHaveLength(0);
  });
});
