import { describe, it, expect } from "vitest";
import { analyzeExt } from "./tmp-ext.js";
import { fixtureReport, fixtureDir } from "./helpers.js";
import { analyzeInput } from "../src/engine/analyze.js";
import { rewriteHexEscapes, checkCatalog, parseMessagesJson, isChromeLocaleDir } from "../src/engine/locales.js";
import { messageRefs } from "../src/rules/locales.js";
import { buildZip } from "./zip-writer.js";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Expected results below follow Chrome 156 loading each case unpacked
// (Extensions.loadUnpacked); see the cycle's chrome-probe results.

const manifest = (extra: Record<string, unknown> = {}) => ({ manifest_version: 3, name: "__MSG_appName__", version: "1.0", default_locale: "en", ...extra });
const EN = { appName: { message: "Hello" }, desc: { message: "A description" } };
const f3 = (files: Record<string, string | object>) => analyzeExt(files).findings.filter((f) => f.ruleId === "FUNC003");
const sev = (files: Record<string, string | object>) => f3(files).map((f) => f.severity);

describe("FUNC003: valid localization passes", () => {
  it("no _locales and no default_locale", () => {
    expect(f3({ "manifest.json": { manifest_version: 3, name: "Plain", version: "1" } })).toEqual([]);
  });
  it("__MSG_ name without _locales and without default_locale loads in Chrome, so no finding", () => {
    expect(f3({ "manifest.json": { manifest_version: 3, name: "__MSG_appName__", version: "1" } })).toEqual([]);
  });
  it("complete localized extension", () => {
    expect(f3({ "manifest.json": manifest({ description: "__MSG_desc__" }), "_locales/en/messages.json": EN, "_locales/de/messages.json": EN })).toEqual([]);
  });
  it("comments and a UTF-8 BOM are accepted by Chrome", () => {
    expect(f3({ "manifest.json": manifest(), "_locales/en/messages.json": '\uFEFF// c\n{ /* x */ "appName": { "message": "Hello" } }' })).toEqual([]);
  });
  it("\\xHH escapes are accepted by Chrome", () => {
    expect(f3({ "manifest.json": manifest(), "_locales/en/messages.json": '{"appName":{"message":"Hola","description":"extensi\\xC3\\xB3n"}}' })).toEqual([]);
  });
  it("message keys match case-insensitively", () => {
    expect(f3({ "manifest.json": manifest({ name: "__MSG_APPNAME__" }), "_locales/en/messages.json": EN })).toEqual([]);
  });
  it("@@ui_locale and @@bidi_* are predefined; lowercase __msg_ is not a reference; dotted names are not references", () => {
    expect(f3({ "manifest.json": manifest({ description: "__MSG_@@ui_locale__ __MSG_@@bidi_dir__ __msg_nope__ __MSG_a.b__ __MSG_nope" }), "_locales/en/messages.json": EN })).toEqual([]);
  });
  it("__MSG_ in fields Chrome does not localize (permissions, popup path, homepage) is not checked", () => {
    expect(f3({ "manifest.json": manifest({ permissions: ["__MSG_nope__"], homepage_url: "https://__MSG_nope__.example", action: { default_popup: "__MSG_nope__.html" } }), "_locales/en/messages.json": EN, "popup.html": "" })).toEqual([]);
  });
  it("locale folders Chrome ignores (pt-BR, DE, sh) with broken files are info, not reject", () => {
    const r = f3({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/pt-BR/messages.json": "{", "_locales/DE/messages.json": "{", "_locales/sh/messages.json": "{" });
    expect(r.map((f) => f.severity)).toEqual(["info", "info", "info"]);
  });
  it("dot folders such as .git are skipped", () => {
    expect(f3({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/.git/messages.json": "{" })).toEqual([]);
  });
});

describe("FUNC003: reject conditions", () => {
  it("_locales present but no default_locale", () => {
    const m = manifest(); delete (m as any).default_locale;
    const r = f3({ "manifest.json": { ...m, name: "Literal" }, "_locales/en/messages.json": EN });
    expect(r).toHaveLength(1);
    expect(r[0].severity).toBe("reject");
    expect(r[0].message).toContain("default_locale");
  });
  it.each(["english", "EN", "pt-BR", "pt_br", "de-AT", "xx"])("default_locale %s is not a Chrome locale name -> reject", (dl) => {
    const r = f3({ "manifest.json": manifest({ default_locale: dl }), ["_locales/" + dl + "/messages.json"]: EN });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
    expect(r[0].title).toContain("is not a Chrome locale name");
  });
  it.each(["en", "en_US", "pt_BR", "es_419", "zh_CN"])("default_locale %s is a Chrome locale name -> no finding", (dl) => {
    expect(f3({ "manifest.json": manifest({ default_locale: dl }), ["_locales/" + dl + "/messages.json"]: EN })).toEqual([]);
  });
  it("default_locale is not a string", () => {
    const r = f3({ "manifest.json": { manifest_version: 3, name: "L", version: "1", default_locale: 5 }, "_locales/en/messages.json": EN });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
  });
  it("_locales is a file", () => {
    expect(sev({ "manifest.json": { manifest_version: 3, name: "L", version: "1" }, "_locales": "x" })).toEqual(["reject"]);
  });
  it("_Locales (wrong case) is refused by Chrome", () => {
    expect(sev({ "manifest.json": manifest(), "_Locales/en/messages.json": EN })).toEqual(["reject"]);
  });
  it("default_locale set but no _locales directory", () => {
    const r = f3({ "manifest.json": manifest() });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
    expect(r[0].message).toContain("_locales subtree is missing");
  });
  it("default_locale set but _locales/<default>/ folder missing", () => {
    const r = f3({ "manifest.json": manifest({ default_locale: "fr" }), "_locales/en/messages.json": EN });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
    expect(r[0].title).toContain("_locales/fr/");
  });
  it("default locale folder without messages.json", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/en/other.json": EN, "_locales/de/messages.json": EN })).toEqual(["reject"]);
  });
  it.each([
    ["trailing comma", '{"appName":{"message":"Hello"},}'],
    ["single quotes", "{'appName':{'message':'A'}}"],
    ["empty file", ""],
    ["UTF-16", Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('{"appName":{"message":"A"}}', "utf16le")]).toString("latin1")],
    ["top-level array", "[]"],
    ["top-level null", "null"],
    ["entry without message", '{"appName":{"description":"x"}}'],
    ["entry message not a string", '{"appName":{"message":5}}'],
    ["entry is a string", '{"appName":"Hello"}'],
    ["invalid key characters", '{"appName":{"message":"A"},"bad-key":{"message":"B"}}'],
    ["reserved key", '{"appName":{"message":"A"},"@@ui_locale":{"message":"x"}}'],
    ["placeholders not an object", '{"appName":{"message":"A","placeholders":[]}}'],
    ["placeholder content not a string", '{"appName":{"message":"A","placeholders":{"p":{"content":3}}}}'],
  ])("default messages.json invalid: %s → reject", (_n, content) => {
    const r = f3({ "manifest.json": manifest(), "_locales/en/messages.json": content });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
  });
  it("non-default supported locale with invalid JSON → reject", () => {
    const r = f3({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/de/messages.json": '{"appName":{"message":"Hallo"},}' });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
    expect(r[0].file).toBe("_locales/de/messages.json");
  });
  it("non-default supported locale folder without messages.json → reject", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/de/readme.txt": "x" })).toEqual(["reject"]);
  });
  it.each([
    ["name", { name: "__MSG_nope__" }],
    ["description", { description: "__MSG_nope__" }],
    ["short_name", { short_name: "__MSG_nope__" }],
    ["action.default_title", { action: { default_title: "__MSG_nope__" } }],
    ["omnibox.keyword", { omnibox: { keyword: "__MSG_nope__" } }],
    ["commands description", { commands: { _execute_action: { description: "__MSG_nope__" } } }],
    ["embedded", { name: "App __MSG_nope__ x" }],
  ])("undefined __MSG_ key in %s → reject", (_n, extra) => {
    const r = f3({ "manifest.json": manifest(extra), "_locales/en/messages.json": EN });
    expect(r.map((x) => x.severity)).toEqual(["reject"]);
    expect(r[0].file).toBe("manifest.json");
  });
  it("key defined only in a non-default locale → reject", () => {
    expect(sev({ "manifest.json": manifest({ name: "__MSG_onlyDe__" }), "_locales/en/messages.json": EN, "_locales/de/messages.json": { onlyDe: { message: "Nur" } } })).toContain("reject");
  });
  it("__MSG_@@extension_id__ is not available in manifests → reject", () => {
    expect(sev({ "manifest.json": manifest({ description: "__MSG_@@extension_id__" }), "_locales/en/messages.json": EN })).toEqual(["reject"]);
  });
  it("empty default catalog → reject for the undefined name", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/en/messages.json": {} })).toEqual(["reject"]);
  });
  it("fixture locales-undefined-msg reproduces Chrome's load failure", () => {
    const r = fixtureReport("locales-undefined-msg").findings.filter((f) => f.ruleId === "FUNC003");
    expect(r.map((x) => x.severity)).toEqual(["reject", "info"]);
    expect(r[0].title).toContain("__MSG_extDescription__");
    expect(fixtureDir("locales-undefined-msg")).toContain("locales-undefined-msg");
  });
});

describe("FUNC003: case mismatches are fix (depends on the file system)", () => {
  it("default locale folder differs in case", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/EN/messages.json": EN })).toEqual(["fix"]);
  });
  it("default messages file differs in case", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/en/Messages.json": EN })).toEqual(["fix"]);
  });
  it("non-default messages file differs in case", () => {
    expect(sev({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/de/Messages.json": EN })).toEqual(["fix"]);
  });
});

describe("FUNC003: missing translations are info", () => {
  it("keys missing from a non-default locale → one info finding", () => {
    const r = f3({ "manifest.json": manifest({ description: "__MSG_desc__" }), "_locales/en/messages.json": EN, "_locales/de/messages.json": { appName: { message: "Hallo" } } });
    expect(r.map((x) => x.severity)).toEqual(["info"]);
    expect(r[0].message).toContain("de (1: desc)");
  });
  it("verdict: info alone keeps pass", () => {
    const r = analyzeExt({ "manifest.json": manifest(), "_locales/en/messages.json": EN, "_locales/de/messages.json": { appName: { message: "Hallo" } } });
    expect(r.verdict).toBe("pass");
  });
});

describe("FUNC003: archive input", () => {
  it("zip with _locales but no default_locale → reject", () => {
    const dir = mkdtempSync(join(tmpdir(), "tsl-loc-"));
    try {
      const zip = buildZip([
        { name: "manifest.json", data: { manifest_version: 3, name: "Z", version: "1" } },
        { name: "_locales/en/messages.json", data: EN },
      ]);
      const p = join(dir, "ext.zip");
      writeFileSync(p, zip);
      const r = analyzeInput(p, { version: "t" }).browsers.chrome;
      expect(r.findings.filter((f) => f.ruleId === "FUNC003").map((f) => f.severity)).toEqual(["reject"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("FUNC003 helpers", () => {
  it("messageRefs follows Chrome's scan", () => {
    expect(messageRefs("__MSG___MSG_appName____")).toEqual([]);
    expect(messageRefs("___MSG_nope___")).toEqual(["nope"]);
    expect(messageRefs("__MSG_a-b__")).toEqual([]);
    expect(messageRefs("a __MSG_x__ b __MSG_Y__")).toEqual(["x", "Y"]);
  });
  it("rewriteHexEscapes only touches \\xHH inside strings", () => {
    expect(rewriteHexEscapes('{"a":"\\xC3\\x28"}')).toBe('{"a":"\\u00C3\\u0028"}');
    expect(rewriteHexEscapes('{"a":"\\\\xC3"}')).toBe('{"a":"\\\\xC3"}');
    expect(JSON.parse(rewriteHexEscapes('{"a":"\\x41"}')).a).toBe("A");
  });
  it("parseMessagesJson accepts comments, BOM already stripped, and \\x escapes", () => {
    expect(parseMessagesJson('// c\n{"a":{"message":"\\x41"}}')).toEqual({ ok: true, value: { a: { message: "A" } } });
    expect(parseMessagesJson('{"a":{},}').ok).toBe(false);
  });
  it("checkCatalog", () => {
    expect(checkCatalog({ A: { message: "x" } })).toMatchObject({ status: "ok" });
    expect(checkCatalog([])).toMatchObject({ status: "invalid" });
  });
  it("isChromeLocaleDir", () => {
    for (const l of ["en", "de", "pt_BR", "es_419", "zh_CN", "fil", "he"]) expect(isChromeLocaleDir(l)).toBe(true);
    for (const l of ["pt-BR", "DE", "pt_br", "sh", "hmn", "iw", ".svn", "xx"]) expect(isChromeLocaleDir(l)).toBe(false);
  });
});

describe("FUNC003: __MSG_ in fields Chrome never localizes (v0.13.0)", () => {
  // Chrome 156 refuses to load each of these whether or not the key is defined
  // (verified with Extensions.loadUnpacked); a normal localized name/description loads.
  const DEFINED = { ...EN, pat: { message: "https://*.example.com/*" }, nope: { message: "schema.json" }, img: { message: "x.png" } };
  const cs = (extra: Record<string, unknown>) => manifest({ description: "__MSG_desc__", content_scripts: [{ matches: ["<all_urls>"], js: ["c.js"], ...extra }] });
  const msgs = (m: object) => ({ "_locales/en/messages.json": m, "c.js": "", "schema.json": "{}", "x.png": "" });

  it("negative: a normal localized name and description loads cleanly (no FUNC003)", () => {
    const r = analyzeExt({ "manifest.json": manifest({ description: "__MSG_desc__", content_scripts: [{ matches: ["<all_urls>"], exclude_matches: ["https://a.example/*"], js: ["c.js"] }], storage: { managed_schema: "schema.json" } }), ...msgs(DEFINED) });
    expect(r.findings.filter((f) => f.ruleId === "FUNC003")).toEqual([]);
  });

  for (const [label, m] of [["defined", DEFINED], ["undefined", EN]] as const) {
    it(`content_scripts matches with a ${label} __MSG_ key -> reject`, () => {
      const r = f3({ "manifest.json": cs({ matches: ["__MSG_pat__"] }), ...msgs(m) });
      expect(r.map((f) => f.severity)).toEqual(["reject"]);
      expect(r[0].message).toContain("content script match patterns");
      expect(r[0].message).not.toContain("paths");
    });
    it(`content_scripts exclude_matches with a ${label} __MSG_ key -> reject`, () => {
      expect(sev({ "manifest.json": cs({ exclude_matches: ["__MSG_pat__"] }), ...msgs(m) })).toEqual(["reject"]);
    });
    it(`storage.managed_schema with a ${label} __MSG_ key -> reject`, () => {
      const r = f3({ "manifest.json": manifest({ description: "__MSG_desc__", storage: { managed_schema: "__MSG_nope__.json" } }), ...msgs(m) });
      expect(r.map((f) => f.severity)).toEqual(["reject"]);
      expect(r[0].message).toContain("managed storage schema file path");
      expect(r[0].message).not.toContain("match patterns");
    });
    it(`theme.images with a ${label} __MSG_ key -> reject`, () => {
      const r = f3({ "manifest.json": manifest({ description: "__MSG_desc__", theme: { images: { theme_frame: "__MSG_img__.png" } } }), ...msgs(m) });
      expect(r.map((f) => f.severity)).toEqual(["reject"]);
      expect(r[0].message).toContain("theme image file paths");
      expect(r[0].message).not.toContain("match patterns");
    });
  }

  it("plain match patterns, schema and theme image paths are not flagged", () => {
    expect(f3({ "manifest.json": manifest({ content_scripts: [{ matches: ["https://*.example.com/*"], exclude_matches: ["*://a.example/*"], js: ["c.js"] }], storage: { managed_schema: "schema.json" }, theme: { images: { theme_frame: "x.png" } } }), ...msgs(EN) })).toEqual([]);
  });
});
