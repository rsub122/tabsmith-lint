import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { analyze, stripJsonComments } from "../src/engine/analyze.js";
import { brandFamilies, hasTagsBlock, termRun, followsFunctionalHeading } from "../src/rules/listing.js";
import { run } from "../src/cli.js";
import { fixtureDir } from "./helpers.js";

/** Analyze a throwaway extension, optionally with --listing text. */
function lint(files: Record<string, string | object>, listing?: string) {
  const dir = mkdtempSync(join(tmpdir(), "tsl-meta-"));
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
const manifest = (extra: object = {}) => ({ manifest_version: 3, name: "Tab Helper", version: "1.0.0", ...extra });
const only = (r: ReturnType<typeof lint>, id: string) => r.findings.filter((f) => f.ruleId === id);

describe("META002: name/description length limits", () => {
  it("name of exactly 75 and description of exactly 132 characters pass", () => {
    const r = lint({ "manifest.json": manifest({ name: "n".repeat(75), description: "d".repeat(132) }) });
    expect(only(r, "META002")).toEqual([]);
  });

  it("literal name > 75 → fix on manifest.json with a line", () => {
    const f = only(lint({ "manifest.json": manifest({ name: "n".repeat(76) }) }), "META002");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].file).toBe("manifest.json");
    expect(f[0].line).toBe(3);
    expect(f[0].message).toContain("76 characters");
    expect(f[0].message).toContain("75");
  });

  it("literal description > 132 → fix", () => {
    const f = only(lint({ "manifest.json": manifest({ description: "d".repeat(133) }) }), "META002");
    expect(f).toHaveLength(1);
    expect(f[0].title).toMatch(/description/);
    expect(f[0].message).toContain("133 characters");
  });

  it("counts characters, not UTF-16 units or bytes (75 emoji pass)", () => {
    expect(only(lint({ "manifest.json": manifest({ name: "😀".repeat(75) }) }), "META002")).toEqual([]);
    expect(only(lint({ "manifest.json": manifest({ name: "é".repeat(76) }) }), "META002")).toHaveLength(1);
  });

  const localized = (msgs: Record<string, string>, dl = "en") => {
    const files: Record<string, string | object> = {
      "manifest.json": manifest({ name: "__MSG_appName__", description: "__MSG_appDesc__", default_locale: dl }),
    };
    for (const [loc, desc] of Object.entries(msgs)) {
      files[`_locales/${loc}/messages.json`] = { appName: { message: "Tab Helper" }, appDesc: { message: desc } };
    }
    return lint(files);
  };

  it("default locale message > 132 → fix pointing at that messages.json", () => {
    const f = only(localized({ en: "x".repeat(140), de: "kurz" }), "META002");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].file).toBe("_locales/en/messages.json");
    expect(f[0].message).toContain("140 characters in the default locale (en)");
  });

  it("only non-default locales over the limit → info (published extensions ship like this)", () => {
    const f = only(localized({ en: "short", de: "y".repeat(150), pl: "z".repeat(140) }), "META002");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].message).toContain("de (150)");
    expect(f[0].message).toContain("pl (140)");
  });

  it("message keys are case-insensitive and comments in messages.json are tolerated", () => {
    const r = lint({
      "manifest.json": manifest({ description: "__MSG_APPDESC__", default_locale: "en" }),
      "_locales/en/messages.json": `{\n  // the store summary\n  "appdesc": { "message": "${"q".repeat(133)}" } /* end */\n}`,
    });
    expect(only(r, "META002")).toHaveLength(1);
  });

  it("unresolvable or invalid locale messages are skipped, never guessed", () => {
    const r = lint({
      "manifest.json": manifest({ description: "__MSG_missing__", default_locale: "en" }),
      "_locales/en/messages.json": { other: { message: "x".repeat(200) } },
      "_locales/fr/messages.json": "{ not json",
    });
    expect(only(r, "META002")).toEqual([]);
  });

  it("stripJsonComments keeps // and /* inside strings", () => {
    const src = `{"a": {"message": "see https://x.y/*z*/ // ok"}} // trailing`;
    expect(JSON.parse(stripJsonComments(src)).a.message).toBe("see https://x.y/*z*/ // ok");
  });
});

describe("META004: keyword spam (Yellow Argon)", () => {
  it("brand detection: case-sensitive, word-bounded, families collapse, platform excluded", () => {
    expect(brandFamilies("Works with Jira, GitHub, Slack and Notion")).toEqual(["Jira", "GitHub", "Slack", "Notion"]);
    expect(brandFamilies("Gmail, Google Docs, Google Sheets and Google Drive")).toEqual(["Gmail"]);
    expect(brandFamilies("Outlook, OneDrive, Microsoft Teams")).toHaveLength(1);
    expect(brandFamilies("a slack rope, a notion of claude-like discord")).toEqual([]);
    expect(brandFamilies("Built for Google Chrome and the Chrome Web Store")).toEqual([]);
    expect(brandFamilies("GitHub Copilot and Copilot")).toEqual(["GitHub Copilot"]);
    expect(brandFamilies("Zoom in, Edge cases, Medium size, Linear layout, Teams of two")).toEqual([]);
  });

  it("tags block detection is line/sentence-anchored", () => {
    expect(hasTagsBlock("Great tool.\nTags: tabs, productivity")).toBe(true);
    expect(hasTagsBlock("Keywords: a, b")).toBe(true);
    expect(hasTagsBlock("Organize tabs. Search terms: tab manager")).toBe(true);
    expect(hasTagsBlock("- **Keywords:** tab, group")).toBe(true);
    expect(hasTagsBlock("Add tags: work, home to any tab")).toBe(false);
    expect(hasTagsBlock("Highlights keywords: on any page")).toBe(false);
  });

  it("the reported trigger (6 tool names in the listing) → fix with the names", () => {
    const listing = "Paste a ticket into Cursor, Claude, ChatGPT, GitHub, Jira, Linear or Slack and get a summary.";
    const f = only(lint({ "manifest.json": manifest() }, listing), "META004");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("fix");
    expect(f[0].confidence).toBe("medium");
    expect(f[0].chromeViolationId).toBe("Yellow Argon");
    expect(f[0].file).toBeUndefined();
    expect(f[0].message).toContain("--listing listing.md");
    expect(f[0].message).toMatch(/names 5 third-party products \(Claude, ChatGPT, GitHub, Jira, Slack\)/);
  });

  it("two brands is fine; Tags: block alone is a fix", () => {
    expect(only(lint({ "manifest.json": manifest() }, "Save GitHub issues to Notion in one click."), "META004")).toEqual([]);
    const f = only(lint({ "manifest.json": manifest() }, "Save tabs for later.\n\nTags: tabs, tab manager, session"), "META004");
    expect(f).toHaveLength(1);
    expect(f[0].message).toContain("Tags:/Keywords:");
  });

  it("manifest description with 3+ brands → fix on manifest.json", () => {
    const f = only(lint({ "manifest.json": manifest({ description: "Download from YouTube, Instagram, TikTok and Facebook." }) }), "META004");
    expect(f).toHaveLength(1);
    expect(f[0].file).toBe("manifest.json");
    expect(f[0].line).toBe(5);
  });

  it("brands in the extension's own name are its subject and do not count in its description", () => {
    const r = lint({ "manifest.json": manifest({ name: "Netflix Party", description: "Watch Netflix together with Hulu and Disney+ friends." }) });
    expect(only(r, "META004")).toEqual([]);
  });

  it("a name that is itself a brand list is flagged", () => {
    const r = lint({ "manifest.json": manifest({ name: "Video Downloader for YouTube Instagram TikTok" }) });
    expect(only(r, "META004")).toHaveLength(1);
  });

  it("localized description is resolved in the default locale", () => {
    const r = lint({
      "manifest.json": manifest({ description: "__MSG_d__", default_locale: "en" }),
      "_locales/en/messages.json": { d: { message: "Keywords: tab, tabs, tab manager" } },
    });
    const f = only(r, "META004");
    expect(f).toHaveLength(1);
    expect(f[0].file).toBe("_locales/en/messages.json");
  });

  it("a bare unit-style term list → info only (low confidence)", () => {
    expect(termRun("Length, Weight, Temperature, Volume, Speed, Area, Time")).toHaveLength(7);
    expect(termRun("Converts length, weight and temperature in a click")).toEqual([]);
    const f = only(lint({ "manifest.json": manifest() }, "Convert units fast.\nLength, Weight, Temperature, Volume, Speed, Area, Time"), "META004");
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe("info");
    expect(f[0].confidence).toBe("low");
  });

  describe("META004 calibration: lists under functional headings (v0.12.0)", () => {
    const L = "English, French, German, Spanish, Italian, Japanese, Korean";
    const meta = (listing: string, extra: object = {}) => only(lint({ "manifest.json": manifest(extra) }, listing), "META004");

    it("a list after 'Supported languages:' on the same line is not flagged", () => {
      expect(meta(`Translate the page.
Supported languages: ${L}`)).toEqual([]);
    });

    it("a list on the lines under a functional heading is not flagged", () => {
      expect(meta(`Export your data.
Supported formats:
CSV, JSON, XML, PDF, TXT, HTML, Markdown`)).toEqual([]);
      expect(meta(`Export your data.
Export columns:
- Name, Date, Amount, Category, Notes, Tags, Account`)).toEqual([]);
      expect(meta(`Works with your tools.
Integrations:
Slack notifications, email digests, calendar sync, webhooks, CSV export, Zapier hooks`)).toEqual([]);
    });

    it("'templates (...)' and 'recognized in ...' inline lists are not flagged", () => {
      expect(meta(`Ships with templates (Invoice, Receipt, Quote, Report, Letter, Resume, Memo)`)).toEqual([]);
      expect(meta(`Shortcuts recognized in the address bar, tab strip, toolbar, side panel, options page, context menu, devtools`)).toEqual([]);
    });

    it("a bare list without a functional heading is still info", () => {
      const f = meta(`Convert units fast.
${L}`);
      expect(f).toHaveLength(1);
      expect(f[0].severity).toBe("info");
      expect(meta(`Tab manager
Keywords
foo
${L}`)[0]?.severity ?? "info").toBe("info");
    });

    it("explicit Tags:/Keywords:/Search terms: blocks stay fix, even under a functional heading", () => {
      for (const label of ["Tags", "Keywords", "Search terms"]) {
        const f = meta(`Supported languages:
${label}: tabs, tab manager, productivity`);
        expect(f).toHaveLength(1);
        expect(f[0].severity).toBe("fix");
      }
      const g = meta(`Supported languages: ${L}
Tags: translate, translator`);
      expect(g).toHaveLength(1);
      expect(g[0].severity).toBe("fix");
    });

    it("3+ third-party product names stay fix even under a functional heading", () => {
      const f = meta("Supported integrations: Slack, Notion, Trello, Asana, Figma");
      expect(f).toHaveLength(1);
      expect(f[0].severity).toBe("fix");
    });

    it("followsFunctionalHeading only looks at the heading, not the list itself", () => {
      const t = `Supported languages: ${L}`;
      expect(followsFunctionalHeading(t, t.indexOf("English"))).toBe(true);
      const u = `Length, Weight, Temperature, Volume, Speed, Area, Time`;
      expect(followsFunctionalHeading(u, 0)).toBe(false);
    });
  });

  it("an ordinary descriptive listing has no META findings", () => {
    const listing = `Tab Helper groups your open tabs by site so you can find things faster.\n\nFeatures:\n- One click to group tabs\n- Restore a closed group\n\nNo data leaves your browser.`;
    const r = lint({ "manifest.json": manifest({ description: "Group open tabs by site." }) }, listing);
    // META001 reports "no icons declared" (info) for this manifest, which has none.
    expect(r.findings.filter((f) => f.ruleId.startsWith("META") && f.ruleId !== "META001")).toEqual([]);
    expect(r.findings.filter((f) => f.ruleId === "META001").map((f) => f.severity)).toEqual(["info"]);
  });
});

describe("CLI --listing", () => {
  const ctx = { env: { TABSMITH_TELEMETRY: "0" }, interactive: false };
  it("reads the file and reports META004 (exit 1)", () => {
    const dir = mkdtempSync(join(tmpdir(), "tsl-listing-"));
    try {
      const p = join(dir, "store.md");
      writeFileSync(p, "\uFEFFTags: tabs, productivity\nWorks with Jira, GitHub and Slack.");
      const r = run([fixtureDir("pass-basic-mv3"), "--listing", p, "--format", "json"], ctx);
      expect(r.exitCode).toBe(1);
      const f = JSON.parse(r.stdout!).browsers.chrome.findings.filter((x: any) => x.ruleId === "META004");
      expect(f).toHaveLength(1);
      expect(f[0].message).toContain("--listing store.md");
      expect(r.stdout).not.toContain(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("missing --listing file or value → exit 3", () => {
    expect(run([fixtureDir("pass-basic-mv3"), "--listing", join(tmpdir(), "nope-tsl.md")], ctx).exitCode).toBe(3);
    expect(run([fixtureDir("pass-basic-mv3"), "--listing"], ctx).exitCode).toBe(3);
    expect(run([fixtureDir("pass-basic-mv3"), "--listing", fixtureDir("pass-basic-mv3")], ctx).stderr).toMatch(/Cannot read --listing/);
  });

  it("--help documents --listing and the listing checks", () => {
    const h = run(["--help"], ctx).stdout!;
    expect(h).toMatch(/--listing FILE/);
    expect(h).toMatch(/Yellow Argon/);
    expect(h).toMatch(/redirect top-level page loads/);
  });
});
