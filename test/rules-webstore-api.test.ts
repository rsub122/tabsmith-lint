import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { analyze, analyzeInput } from "../src/engine/analyze.js";
import { run } from "../src/cli.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { buildZip } from "./zip-writer.js";

type Files = Record<string, string | object | Buffer>;
function withDir<T>(files: Files, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "tsl-cws-"));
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
const manifest = { manifest_version: 3, name: "Tab Helper", version: "1.0.0" };
const legacy = "https://www.googleapis.com/chromewebstore/v1.1/items/example";
const hits = (r: ReturnType<typeof analyze>) => r.browsers.chrome.findings.filter((f) => f.ruleId === "PKG004");
const lint = (files: Files) => withDir({ "manifest.json": manifest, ...files }, (d) => analyze(d, { version: "t" }));
const ctx = { env: { TABSMITH_TELEMETRY: "0" }, interactive: false };

describe("PKG004: legacy Chrome Web Store API", () => {
  it("finds references in scripts, HTML, package.json, shell scripts and workflows", () => {
    const r = lint({
      "background.js": "fetch('" + legacy + "');",
      "page.html": "<p>" + legacy + "</p>",
      "package.json": { scripts: { publish: "curl https://www.googleapis.com/upload/chromewebstore/v1.1/items/example" } },
      "scripts/publish.sh": "#!/bin/sh\ncurl " + legacy + "\n",
      "tools/release.bash": "curl " + legacy,
      ".github/workflows/publish.yml": "run: curl " + legacy,
      ".github/workflows/other.yaml": "run: curl " + legacy,
    });
    expect(hits(r).map((f) => f.file).sort()).toEqual([
      ".github/workflows/other.yaml", ".github/workflows/publish.yml", "background.js",
      "package.json", "page.html", "scripts/publish.sh", "tools/release.bash",
    ]);
    expect(hits(r).every((f) => f.severity === "info")).toBe(true);
    expect(r.browsers.chrome.verdict).toBe("pass");
  });

  it("reports one finding per file at the first matching line, without echoing the line", () => {
    const text = ["#!/bin/sh", "curl -H 'X-Example: private-value' " + legacy, "echo done", "curl " + legacy].join("\r\n");
    const f = hits(lint({ "publish.sh": text }));
    expect(f).toHaveLength(1);
    expect(f[0].line).toBe(2);
    expect(f[0].message).toContain("April 6, 2027");
    expect(f[0].message).toContain("acknowledgeDeprecation");
    expect(f[0].message).toContain("June 30, 2027");
    expect(f[0].message).toContain("2 lines");
    expect(f[0].fixHint).toContain("https://developer.chrome.com/docs/webstore/api/migration");
    expect(JSON.stringify(f)).not.toContain("private-value");
  });

  it("does not flag API v2 or different paths that only resemble v1.1", () => {
    const r = lint({
      "publish.sh": [
        "https://chromewebstore.googleapis.com/v2/publishers/p/items/i:upload",
        "https://www.googleapis.com/chromewebstore/v1.10/items/example",
        "https://www.googleapis.com/chromewebstore/v1/items/example",
        "chromewebstore",
      ].join("\n"),
    });
    expect(hits(r)).toEqual([]);
  });

  it("skips archives (.zip and .crx)", () => {
    const entries = [
      { name: "manifest.json", data: manifest },
      { name: "background.js", data: "fetch('" + legacy + "');" },
      { name: "publish.sh", data: "curl " + legacy },
    ];
    withDir({ "e.zip": buildZip(entries), "e.crx": buildZip(entries, { crx: true }) }, (d) => {
      for (const name of ["e.zip", "e.crx"]) expect(hits(analyzeInput(join(d, name), { version: "t" }))).toEqual([]);
    });
  });

  it("skips excluded folders, documentation, unrelated config and symbolic links", () => {
    withDir({
      "ext/manifest.json": manifest,
      "ext/node_modules/pkg/package.json": legacy,
      "ext/.git/publish.sh": legacy,
      "ext/dist/publish.sh": legacy,
      "ext/build/package.json": legacy,
      "ext/.cache/publish.sh": legacy,
      "ext/coverage/publish.sh": legacy,
      "ext/README.md": legacy,
      "ext/config.yml": legacy,
      "outside.sh": legacy,
      "parent-publish.sh": legacy,
    }, (d) => {
      const ext = join(d, "ext");
      symlinkSync(join(d, "outside.sh"), join(ext, "link.sh"));
      symlinkSync(d, join(ext, "linked-dir"));
      expect(hits(analyze(ext, { version: "t" }))).toEqual([]);
    });
  });

  it("does not change scanned-file stats and honors --ignore and --min-severity", () => {
    withDir({ "manifest.json": manifest, "publish.sh": "curl " + legacy, "background.js": "console.log(1);" }, (d) => {
      const r = analyze(d, { version: "t" });
      expect(r.browsers.chrome.stats.filesScanned).toBe(1);
      expect(hits(r)).toHaveLength(1);
      expect(renderSarif(r)).toContain("LegacyWebStoreApi");
      expect(hits(analyze(d, { version: "t", ignore: ["PKG004"] }))).toEqual([]);
      expect(hits(analyze(d, { version: "t", minSeverity: "fix" }))).toEqual([]);
      const cli = run([d, "--format", "json"], ctx);
      expect(cli.exitCode).toBe(0);
      expect(cli.ruleIds).toContain("PKG004");
      expect(run([d, "--ignore", "pkg004"], ctx).ruleIds).not.toContain("PKG004");
    });
  });
});
