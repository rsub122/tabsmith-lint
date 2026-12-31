import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { analyze } from "../src/engine/analyze.js";
import { imageInfoFromBuffer } from "../src/engine/image-size.js";
import { parseChromeVersion, compareVersions } from "../src/rules/assets.js";
import { run } from "../src/cli.js";
import { buildZip } from "./zip-writer.js";

// ---- image builders (headers only; the readers never decode pixels) ----
function chunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  return Buffer.concat([len, Buffer.from(type, "latin1"), data, Buffer.alloc(4)]);
}
export function png(w: number, h: number, opts: { alpha?: boolean; trns?: boolean } = {}): Buffer {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = opts.alpha ? 6 : 2;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    ...(opts.trns ? [chunk("tRNS", Buffer.from([0, 0, 0, 0, 0, 0]))] : []),
    chunk("IDAT", Buffer.from([0x78, 0x9c])),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
function jpeg(w: number, h: number): Buffer {
  const app0 = Buffer.concat([Buffer.from([0xff, 0xe0, 0x00, 0x10]), Buffer.from("JFIF\0"), Buffer.alloc(9)]);
  const sof = Buffer.alloc(11);
  sof[0] = 0xff; sof[1] = 0xc0; sof.writeUInt16BE(9, 2); sof[4] = 8; sof.writeUInt16BE(h, 5); sof.writeUInt16BE(w, 7);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), app0, sof, Buffer.from([0xff, 0xd9])]);
}
function gif(w: number, h: number): Buffer {
  const b = Buffer.alloc(13); b.write("GIF89a", 0, "latin1"); b.writeUInt16LE(w, 6); b.writeUInt16LE(h, 8);
  return b;
}

type Files = Record<string, string | object | Buffer>;
function withDir<T>(files: Files, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "tsl-assets-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(dir, rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, Buffer.isBuffer(content) ? content : typeof content === "string" ? content : JSON.stringify(content));
    }
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const manifest = (extra: Record<string, unknown> = {}) => ({ manifest_version: 3, name: "Tab Helper", version: "1.0.0", description: "Groups tabs.", ...extra });
const GOOD_ICONS = { icons: { "16": "i16.png", "128": "i128.png" } };
const goodIconFiles = { "i16.png": png(16, 16), "i128.png": png(128, 128) };

function lint(files: Files, opts: { previousVersions?: string[]; assets?: Files } = {}) {
  return withDir(files, (dir) => {
    const go = (assets?: { dir: string }) =>
      analyze(dir, { version: "t", ...(opts.previousVersions ? { previousVersions: opts.previousVersions } : {}), ...(assets ? { assets } : {}) }).browsers.chrome;
    return opts.assets ? withDir(opts.assets, (a) => go({ dir: a })) : go();
  });
}
const only = (r: { findings: any[] }, id: string) => r.findings.filter((f) => f.ruleId === id);
const sev = (fs: any[]) => fs.map((f) => f.severity);

describe("image header reader", () => {
  it("reads PNG, JPEG and GIF dimensions and PNG transparency", () => {
    expect(imageInfoFromBuffer(png(128, 128))).toEqual({ format: "png", width: 128, height: 128, alpha: false });
    expect(imageInfoFromBuffer(png(1280, 800, { alpha: true })).alpha).toBe(true);
    expect(imageInfoFromBuffer(png(640, 400, { trns: true })).alpha).toBe(true);
    expect(imageInfoFromBuffer(jpeg(440, 280))).toEqual({ format: "jpeg", width: 440, height: 280 });
    expect(imageInfoFromBuffer(gif(48, 48))).toEqual({ format: "gif", width: 48, height: 48 });
    expect(imageInfoFromBuffer(Buffer.from("not an image"))).toEqual({ format: "unknown" });
    expect(imageInfoFromBuffer(Buffer.alloc(0))).toEqual({ format: "unknown" });
  });
});

describe("META001: 128x128 store icon", () => {
  it("a correct 128 PNG (and matching 16) has no META001/META003 findings", () => {
    const r = lint({ "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles });
    expect(only(r, "META001")).toEqual([]);
    expect(only(r, "META003")).toEqual([]);
  });
  it("no icons declared -> info only, verdict stays pass", () => {
    const r = lint({ "manifest.json": manifest() });
    expect(sev(only(r, "META001"))).toEqual(["info"]);
    expect(r.verdict).toBe("pass");
  });
  it("icons declared without 128 -> fix, never reject", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "16": "i16.png", "48": "i16.png" } }), "i16.png": png(16, 16) });
    const f = only(r, "META001");
    expect(sev(f)).toEqual(["fix"]);
    expect(f[0].message).toContain("only 16, 48");
    expect(r.verdict).toBe("needs_fixes");
  });
  it("128 image not 128x128 -> fix", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "128": "i.png" } }), "i.png": png(96, 96) });
    const f = only(r, "META001");
    expect(sev(f)).toEqual(["fix"]);
    expect(f[0].title).toContain("96x96, not 128x128");
  });
  it("128 image is a JPEG -> fix (store icon must be PNG)", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "128": "i.jpg" } }), "i.jpg": jpeg(128, 128) });
    const f = only(r, "META001");
    expect(sev(f)).toEqual(["fix"]);
    expect(f[0].title).toContain("JPEG");
  });
  it("128 image is not an image -> fix", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "128": "i.png" } }), "i.png": "hello" });
    expect(sev(only(r, "META001"))).toEqual(["fix"]);
  });
  it("missing icon file is left to FUNC001 (no META001 duplicate)", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "128": "missing.png" } }) });
    expect(only(r, "META001")).toEqual([]);
    expect(only(r, "FUNC001")).toHaveLength(1);
  });
  it("icons outside the package or localized paths are skipped", () => {
    expect(only(lint({ "manifest.json": manifest({ icons: { "128": "../../x.png" } }) }), "META001")).toEqual([]);
  });
  it("icons given as a string -> fix", () => {
    expect(sev(only(lint({ "manifest.json": manifest({ icons: "i.png" }), "i.png": png(128, 128) }), "META001"))).toEqual(["fix"]);
  });
  it("works on .zip input (images are extracted)", () => {
    const zip = buildZip([
      { name: "manifest.json", data: manifest({ icons: { "128": "i.png" } }) },
      { name: "i.png", data: png(64, 64) },
    ]);
    withDir({ "e.zip": zip }, (d) => {
      const res = run([join(d, "e.zip"), "--format", "json"], { env: { TABSMITH_TELEMETRY: "0" }, interactive: false });
      const f = JSON.parse(res.stdout!).browsers.chrome.findings.filter((x: any) => x.ruleId === "META001");
      expect(f).toHaveLength(1);
      expect(f[0].title).toContain("64x64");
    });
  });
});

describe("META003: other declared icon sizes", () => {
  it("a 16 entry pointing at a 128x128 image -> info", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "16": "i128.png", "128": "i128.png" } }), "i128.png": png(128, 128) });
    const f = only(r, "META003");
    expect(sev(f)).toEqual(["info"]);
    expect(f[0].title).toContain("128x128, not 16x16");
    expect(r.verdict).toBe("pass");
  });
  it("a GIF of the right size matches", () => {
    const r = lint({ "manifest.json": manifest({ icons: { "48": "i.gif", "128": "i128.png" } }), "i.gif": gif(48, 48), "i128.png": png(128, 128) });
    expect(only(r, "META003")).toEqual([]);
  });
});

describe("META005: manifest version", () => {
  it("parses Chrome versions", () => {
    for (const v of ["1", "1.0", "0.1", "1.2.3.4", "65535"]) expect(parseChromeVersion(v), v).not.toBeNull();
    for (const v of ["", "1.2.3.4.5", "01.2", "1.02", "1.2.3-beta", "1..2", "65536", "0", "0.0", "v1", 1.2, undefined]) expect(parseChromeVersion(v), String(v)).toBeNull();
    expect(compareVersions([1, 2], [1, 2, 0, 0])).toBe(0);
    expect(compareVersions([1, 10], [1, 9, 9])).toBe(1);
  });
  it("valid versions have no finding", () => {
    for (const v of ["1", "1.0.0", "2026.12.21"]) expect(only(lint({ "manifest.json": manifest({ ...GOOD_ICONS, version: v }), ...goodIconFiles }), "META005")).toEqual([]);
  });
  it("invalid versions -> fix, never reject", () => {
    for (const v of ["1.0.0-beta", "01.0", "1.2.3.4.5", "0.0.0", 2]) {
      const f = only(lint({ "manifest.json": manifest({ ...GOOD_ICONS, version: v }), ...goodIconFiles }), "META005");
      expect(sev(f), String(v)).toEqual(["fix"]);
    }
    expect(sev(only(lint({ "manifest.json": manifest({ ...GOOD_ICONS, version: undefined }), ...goodIconFiles }), "META005"))).toEqual(["fix"]);
  });
  it("--previous-version: must be strictly greater than every given version", () => {
    const files = { "manifest.json": manifest({ ...GOOD_ICONS, version: "1.2.0" }), ...goodIconFiles };
    expect(only(lint(files, { previousVersions: ["1.1.9"] }), "META005")).toEqual([]);
    expect(only(lint(files, { previousVersions: ["1.2"] }), "META005")).toHaveLength(1); // equal
    expect(only(lint(files, { previousVersions: ["1.0", "1.3"] }), "META005")).toHaveLength(1); // below one of them
    const f = only(lint(files, { previousVersions: ["2.0.0"] }), "META005");
    expect(sev(f)).toEqual(["fix"]);
  });
});

describe("META006: --assets screenshots and promo tiles", () => {
  const ext = { "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles };
  it("is silent without --assets", () => {
    expect(only(lint(ext), "META006")).toEqual([]);
  });
  it("valid screenshots plus a small promo tile -> no findings", () => {
    const r = lint(ext, { assets: { "s1.png": png(1280, 800), "s2.png": png(640, 400), "promo.png": png(440, 280), "marquee.png": jpeg(1400, 560) } });
    expect(only(r, "META006")).toEqual([]);
  });
  it("wrong screenshot size -> fix", () => {
    const r = lint(ext, { assets: { "s1.png": png(1280, 800), "bad.png": png(1000, 800), "promo.png": png(440, 280), "marquee.png": png(1400, 560) } });
    const f = only(r, "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([["fix", 'Screenshot "bad.png" is 1000x800']]);
  });
  it("more than 5 screenshots in one group -> fix; per-locale subfolders count separately", () => {
    const six: Files = {}; for (let i = 1; i <= 6; i++) six[`s${i}.png`] = png(1280, 800);
    six["promo.png"] = png(440, 280);
    six["marquee.png"] = png(1400, 560);
    expect(only(lint(ext, { assets: six }), "META006").map((x) => x.severity)).toEqual(["fix"]);
    const loc: Files = { "promo.png": png(440, 280), "marquee.png": png(1400, 560) };
    for (let i = 1; i <= 3; i++) { loc[`en/s${i}.png`] = png(1280, 800); loc[`de/s${i}.png`] = png(640, 400); }
    expect(only(lint(ext, { assets: loc }), "META006")).toEqual([]);
  });
  it("transparent screenshot -> info only", () => {
    const r = lint(ext, { assets: { "s1.png": png(1280, 800, { alpha: true }), "promo.png": png(440, 280), "marquee.png": png(1400, 560) } });
    expect(only(r, "META006").map((x) => [x.severity, x.title])).toEqual([["info", 'Screenshot "s1.png" has transparency']]);
    expect(r.verdict).toBe("pass");
  });
  it("missing small promo tile -> info; no images -> fix", () => {
    expect(only(lint(ext, { assets: { "s1.png": png(1280, 800), "marquee.png": png(1400, 560) } }), "META006").map((x) => [x.severity, x.title])).toEqual([["info", "No 440x280 small promo tile in --assets"]]);
    for (const assets of [{}, { "readme.txt": "x" }, { ".hidden.png": png(1280, 800) }] as Files[]) {
      const r = lint(ext, { assets });
      const f = only(r, "META006");
      expect(f).toHaveLength(1);
      expect(f[0].severity).toBe("fix");
      expect(f[0].title).toContain("No images found in --assets");
      expect(f[0].message).toContain("at least 1 screenshot");
      expect(r.verdict).toBe("needs_fixes");
    }
  });
  it("a group with no valid screenshot -> fix", () => {
    const f = only(lint(ext, { assets: { "promo.png": png(440, 280), "en/a.png": png(800, 600), "marquee.png": png(1400, 560) } }), "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([["fix", 'Screenshot "en/a.png" is 800x600']]);
  });
  it("never reports reject", () => {
    const r = lint(ext, { assets: { "a.png": png(1, 1), "b.txt": "" } });
    expect(r.findings.every((f) => f.severity !== "reject")).toBe(true);
  });
});

describe("CLI: --assets and --previous-version", () => {
  const ctx = { env: { TABSMITH_TELEMETRY: "0" }, interactive: false };
  it("accepts both flags, and --flag=value form", () => {
    withDir({ "manifest.json": manifest({ ...GOOD_ICONS, version: "1.0.0" }), ...goodIconFiles, "assets/s.png": png(100, 100), "assets/p.png": png(440, 280), "assets/marquee.png": png(1400, 560) }, (d) => {
      const r = run([d, "--assets", join(d, "assets"), "--previous-version", "1.0.0", "--format", "json"], ctx);
      const ids = JSON.parse(r.stdout!).browsers.chrome.findings.map((f: any) => f.ruleId).sort();
      expect(ids).toEqual(["META005", "META006"]);
      expect(r.exitCode).toBe(1);
      const r2 = run([d, `--assets=${join(d, "assets")}`, "--previous-version=0.9,1.0", "--format", "json"], ctx);
      expect(JSON.parse(r2.stdout!).browsers.chrome.findings.map((f: any) => f.ruleId).sort()).toEqual(["META005", "META006"]);
    });
  });
  it("bad values are tool errors (exit 3)", () => {
    withDir({ "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles }, (d) => {
      expect(run([d, "--assets", join(d, "nope")], ctx).exitCode).toBe(3);
      expect(run([d, "--assets"], ctx).exitCode).toBe(3);
      const bad = run([d, "--previous-version", "abc"], ctx);
      expect(bad.exitCode).toBe(3);
      expect(bad.stderr).toContain("Invalid --previous-version");
    });
  });
  it("findings never contain the absolute assets path", () => {
    withDir({ "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles, "store-assets/bad.png": png(10, 10) }, (d) => {
      const r = run([d, "--assets", join(d, "store-assets"), "--format", "json"], ctx);
      const fs = JSON.parse(r.stdout!).browsers.chrome.findings.filter((f: any) => f.ruleId === "META006");
      expect(fs.length).toBeGreaterThan(0);
      expect(JSON.stringify(fs)).not.toContain(tmpdir());
      expect(fs.some((f: any) => f.file === "store-assets/bad.png")).toBe(true);
    });
  });
  it("--help documents the new flags", () => {
    const h = run(["--help"], ctx).stdout!;
    expect(h).toContain("--assets DIR");
    expect(h).toContain("--previous-version");
  });
});

describe("META006: edge cases", () => {
  const ext = { "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles };
  it("only promo tiles -> fix: no screenshots", () => {
    const f = only(lint(ext, { assets: { "promo.png": png(440, 280), "marquee.png": png(1400, 560) } }), "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([["fix", "No screenshots in --assets " + f[0].title.split("--assets ")[1]]]);
  });
  it("a 128x128 icon copy is ignored", () => {
    expect(only(lint(ext, { assets: { "icon128.png": png(128, 128), "s.png": png(1280, 800), "p.png": png(440, 280), "marquee.png": png(1400, 560) } }), "META006")).toEqual([]);
  });
});

describe("META006: 1400x560 marquee tile", () => {
  const ext = { "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles };
  const base = { "s1.png": png(1280, 800), "promo.png": png(440, 280) };

  it("missing marquee -> info only, verdict stays pass", () => {
    const r = lint(ext, { assets: base });
    const f = only(r, "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([["info", "No 1400x560 marquee promo tile in --assets"]]);
    expect(f[0].message).toContain("optional");
    expect(r.verdict).toBe("pass");
  });
  it("a 1400x560 image in a subfolder satisfies the check regardless of its name", () => {
    expect(only(lint(ext, { assets: { ...base, "promo/banner.jpg": jpeg(1400, 560) } }), "META006")).toEqual([]);
  });
  it("wrongly sized file named marquee -> info and not counted as a screenshot", () => {
    const r = lint(ext, { assets: { ...base, "de/Store-MARQUEE.png": png(1200, 500) } });
    const f = only(r, "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([["info", 'Marquee tile "de/Store-MARQUEE.png" is 1200x500, not 1400x560']]);
    expect(f[0].file).toMatch(/de\/Store-MARQUEE\.png$/);
    expect(r.verdict).toBe("pass");
  });
  it("reports each wrongly sized or unreadable marquee even when a valid one exists", () => {
    const f = only(lint(ext, { assets: { ...base, "a-marquee.png": png(1400, 560), "b-marquee.png": png(560, 1400), "c-marquee.png": "broken" } }), "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([
      ["info", 'Marquee tile "b-marquee.png" is 560x1400, not 1400x560'],
      ["info", 'Marquee tile "c-marquee.png" is unreadable, size unreadable, not 1400x560'],
    ]);
  });
  it("only a wrongly sized marquee still reports missing screenshots", () => {
    const f = only(lint(ext, { assets: { "promo.png": png(440, 280), "marquee.png": png(100, 100) } }), "META006");
    expect(f.map((x) => x.severity)).toEqual(["fix", "info"]);
    expect(f[0].title).toContain("No screenshots");
  });
  it("valid screenshots named after a marquee remain screenshots", () => {
    const f = only(lint(ext, { assets: { "marquee-screenshot.png": png(1280, 800), "promo.png": png(440, 280) } }), "META006");
    expect(f.map((x) => x.title)).toEqual(["No 1400x560 marquee promo tile in --assets"]);
  });
  it("a folder named marquee does not make its files marquee tiles", () => {
    const f = only(lint(ext, { assets: { ...base, "promo2/marquee/x.png": png(10, 10) } }), "META006");
    expect(f.map((x) => [x.severity, x.title])).toEqual([
      ["fix", 'Screenshot "promo2/marquee/x.png" is 10x10'],
      ["info", "No 1400x560 marquee promo tile in --assets"],
    ]);
  });
});

describe("CLI: empty --previous-version and --assets", () => {
  const ctx = { env: { TABSMITH_TELEMETRY: "0" }, interactive: false };
  const ext = { "manifest.json": manifest(GOOD_ICONS), ...goodIconFiles };

  it("rejects every occurrence of --previous-version that gives no version", () => {
    withDir(ext, (d) => {
      const cases = [
        ["--previous-version"],
        ["--previous-version", ""],
        ["--previous-version", "   "],
        ["--previous-version", ","],
        ["--previous-version="],
        ["--previous-version= , "],
        ["--previous-version", "0.9", "--previous-version="],
        ["--previous-version=", "--previous-version", "0.9"],
        ["--previous-version=", "--fail-on", "none"],
      ];
      for (const args of cases) {
        const r = run([d, ...args], ctx);
        expect(r.exitCode, JSON.stringify(args)).toBe(3);
        expect(r.stderr, JSON.stringify(args)).toContain("Invalid --previous-version: no version given");
        expect(r.stdout).toBeUndefined();
      }
    });
  });
  it("still accepts repeated and trailing-comma version lists, and omitting the flag", () => {
    withDir(ext, (d) => {
      expect(run([d], ctx).exitCode).toBe(0);
      expect(run([d, "--previous-version", "0.8,", "--previous-version=0.9"], ctx).exitCode).toBe(0);
    });
  });
  it("rejects empty --assets values", () => {
    withDir(ext, (d) => {
      for (const args of [["--assets"], ["--assets", ""], ["--assets="]]) {
        const r = run([d, "--fail-on", "none", ...args], ctx);
        expect(r.exitCode).toBe(3);
        expect(r.stderr).toContain("Cannot read --assets directory: (missing value)");
      }
    });
  });
  it("an assets folder without images exits 1; --fail-on reject and --ignore still apply", () => {
    withDir(ext, (d) => {
      const empty = join(d, "empty");
      mkdirSync(empty);
      expect(run([d, "--assets", empty], ctx).exitCode).toBe(1);
      expect(run([d, "--assets", empty, "--fail-on", "reject"], ctx).exitCode).toBe(0);
      expect(run([d, "--assets", empty, "--ignore", "META006"], ctx).exitCode).toBe(0);
    });
  });
});
