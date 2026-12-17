import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { analyze } from "../src/engine/analyze.js";
import { JANUARY_REMINDER } from "../src/rules/privacy.js";
import { run } from "../src/cli.js";
import { fixtureDir } from "./helpers.js";

function lint(files: Record<string, string | object>, listing?: string) {
  const dir = mkdtempSync(join(tmpdir(), "tsl-priv-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(dir, rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, typeof content === "string" ? content : JSON.stringify(content, null, 2));
    }
    return analyze(dir, { version: "t", ...(listing !== undefined ? { listing: { name: "listing.md", text: listing } } : {}) }).browsers.chrome;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
const manifest = (extra: object = {}) => ({ manifest_version: 3, name: "Tab Helper", version: "1.0.0", background: { service_worker: "bg.js" }, ...extra });
const priv = (r: ReturnType<typeof lint>) => r.findings.filter((f) => f.ruleId === "PRIV001");
const titles = (r: ReturnType<typeof lint>) => priv(r).map((f) => f.title);

describe("PRIV001: privacy disclosure hints (info only)", () => {
  it("a plain extension with no network or tracking has no PRIV001 findings", () => {
    expect(priv(lint({ "manifest.json": manifest(), "bg.js": "chrome.runtime.onInstalled.addListener(() => {});" }))).toEqual([]);
  });

  it("analytics endpoint → info naming the SDK and the User activity category, with file and line", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "const x = 1;\nfetch('https://www.google-analytics.com/g/collect?v=2');" });
    const f = priv(r);
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].message).toContain("Google Analytics");
    expect(f[0].message).toContain("User activity");
    expect(f[0].file).toBe("bg.js");
    expect(f[0].line).toBe(2);
  });

  it("several SDKs are named together in one finding", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "mixpanel.track('open'); posthog.capture('x');" });
    const f = priv(r).filter((x) => x.title === "Analytics or telemetry in the package");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("Mixpanel, PostHog");
  });

  it("every PRIV001 message carries the standing January reminder and never claims the Dashboard can be checked", () => {
    const r = lint({ "manifest.json": manifest({ permissions: ["gcm"] }), "bg.js": "" }, "Just a description");
    const f = priv(r);
    expect(f.length).toBeGreaterThanOrEqual(2);
    for (const x of f) {
      expect(x.severity).toBe("info");
      expect(x.message).toContain(JANUARY_REMINDER);
    }
    expect(JANUARY_REMINDER).toContain("I do not collect any user data");
    expect(JANUARY_REMINDER).toContain("Privacy Policy URL");
    expect(JANUARY_REMINDER).toContain("cannot check them");
  });

  it("tab URLs read + network requests → Web history hint (low confidence)", () => {
    const r = lint({
      "manifest.json": manifest({ permissions: ["tabs"] }),
      "bg.js": "chrome.tabs.query({}, (tabs) => { fetch('https://api.example.org/sync', { method: 'POST', body: JSON.stringify(tabs.map((tab) => tab.url)) }); });",
    });
    const f = priv(r).filter((x) => x.title.startsWith("Page URLs"));
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("Web history");
    expect(f[0].confidence).toBe("low");
  });

  it("tab URLs read without any network request → no Web history hint", () => {
    const r = lint({ "manifest.json": manifest({ permissions: ["tabs"] }), "bg.js": "chrome.tabs.query({}, (tabs) => console.log(tabs[0].url));" });
    expect(titles(r).filter((t) => t.startsWith("Page URLs"))).toEqual([]);
  });

  it("page content read + network requests → Website content hint", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "const text = document.body.innerText; fetch('https://api.example.org/', { method: 'POST', body: text });" });
    const f = priv(r).filter((x) => x.title.startsWith("Page content"));
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("Website content");
  });

  it("bundled third-party analytics library is named by file", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "", "lib/mixpanel.min.js": "/* vendor */" });
    const f = priv(r).filter((x) => x.title === "Bundled third-party analytics library");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("lib/mixpanel.min.js");
    expect(f[0].file).toBe("lib/mixpanel.min.js");
  });

  it("plain http:// URL → hint; namespaces, localhost and example hosts are skipped", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "fetch('http://tracker.example.net/collect');" });
    // example.net is skipped as an example host
    expect(titles(r)).not.toContain("Plain http:// URL in the code");
    const r2 = lint({ "manifest.json": manifest(), "bg.js": "const ns = 'http://www.w3.org/2000/svg'; fetch('http://localhost:3000/x');\nfetch('http://stats.tracker-site.io/collect');" });
    const f = priv(r2).filter((x) => x.title === "Plain http:// URL in the code");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("stats.tracker-site.io");
    expect(f[0].line).toBe(2);
  });

  it("data put in a request URL → hint naming the parameter", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "fetch(`https://api.example.org/lookup?url=${encodeURIComponent(u)}`);" });
    const f = priv(r).filter((x) => x.title === "Data put in a request URL");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain('"url" parameter');
    const r2 = lint({ "manifest.json": manifest(), "bg.js": "fetch('https://api.example.org/lookup?email=' + user.email);" });
    expect(titles(r2)).toContain("Data put in a request URL");
    const r3 = lint({ "manifest.json": manifest(), "bg.js": "fetch('https://api.example.org/lookup?v=2&format=json');" });
    expect(titles(r3)).not.toContain("Data put in a request URL");
  });

  it("Web Push: PushManager.subscribe or the gcm permission", () => {
    const r = lint({ "manifest.json": manifest(), "bg.js": "self.registration.pushManager.subscribe({ userVisibleOnly: true });" });
    expect(titles(r)).toContain("Web Push");
    const g = lint({ "manifest.json": manifest({ permissions: ["gcm"] }), "bg.js": "" });
    const f = priv(g).filter((x) => x.title === "Web Push");
    expect(f).toHaveLength(1);
    expect(f[0].file).toBe("manifest.json");
  });

  it("--listing without a privacy policy mention → hint; with one → no hint; without --listing → no hint", () => {
    const files = { "manifest.json": manifest(), "bg.js": "" };
    const a = priv(lint(files, "Groups your tabs.")).filter((x) => x.title === "Listing text does not mention a privacy policy");
    expect(a).toHaveLength(1);
    expect(a[0].message).toContain("--listing listing.md");
    expect(priv(lint(files, "Groups your tabs. Privacy policy: https://example.org/privacy"))).toEqual([]);
    expect(priv(lint(files))).toEqual([]);
  });

  it("PRIV001 never changes the verdict or the exit code", () => {
    const ctx = { env: { TABSMITH_TELEMETRY: "0" }, interactive: false };
    const r = run([fixtureDir("pass-basic-mv3"), "--format", "json"], ctx);
    const base = JSON.parse(r.stdout!);
    const dir = mkdtempSync(join(tmpdir(), "tsl-priv-cli-"));
    try {
      const p = join(dir, "store.md");
      writeFileSync(p, "A description with no policy link.");
      const withListing = run([fixtureDir("pass-basic-mv3"), "--listing", p, "--format", "json"], ctx);
      const rep = JSON.parse(withListing.stdout!);
      expect(rep.browsers.chrome.findings.some((f: any) => f.ruleId === "PRIV001")).toBe(true);
      expect(rep.browsers.chrome.verdict).toBe(base.browsers.chrome.verdict);
      expect(withListing.exitCode).toBe(r.exitCode);
      expect(withListing.exitCode).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
