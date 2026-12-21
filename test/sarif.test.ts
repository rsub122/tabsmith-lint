import { describe, it, expect } from "vitest";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { run } from "../src/cli.js";
import { analyze } from "../src/engine/analyze.js";
import { renderSarif, SARIF_LEVEL, EXTENSION_ROOT, SRCROOT, ruleHelpUri } from "../src/reporters/sarif.js";
import { KNOWN_RULE_IDS, RULE_INFO } from "../src/rules/ids.js";
import type { LintReport } from "../src/engine/model.js";
import { fixtureDir } from "./helpers.js";
import { buildZip, withArchive } from "./zip-writer.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PKG = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const ctx = { env: { TABSMITH_HOME: "/nonexistent-tabsmith-home", TABSMITH_TELEMETRY_URL: "" }, interactive: false };

const sarifOf = (name: string, extra: string[] = []) => {
  const r = run([fixtureDir(name), "--format", "sarif", ...extra], ctx);
  return { r, log: JSON.parse(r.stdout ?? "{}") };
};
const uris = (log: any): string[] => log.runs[0].results.map((x: any) => x.locations[0].physicalLocation.artifactLocation.uri);

describe("SARIF 2.1.0 output: shape", () => {
  it("one run with tool.driver name/version and the 2.1.0 schema", () => {
    const { r, log } = sarifOf("unused-storage");
    expect(r.exitCode).toBe(1); // exit code is the same as for human/json output
    expect(log.version).toBe("2.1.0");
    expect(log.$schema).toMatch(/sarif-2\.1\.0/);
    expect(log.runs).toHaveLength(1);
    const driver = log.runs[0].tool.driver;
    expect(driver.name).toBe("tabsmith-lint");
    expect(driver.version).toBe(PKG.version);
    expect(driver.informationUri).toBe("https://github.com/rsub122/tabsmith-lint");
  });

  it("rules come from the registry: every known ID once, with shortDescription and helpUri", () => {
    const { log } = sarifOf("pass-basic-mv3");
    const rules = log.runs[0].tool.driver.rules;
    expect(rules.map((x: any) => x.id)).toEqual([...KNOWN_RULE_IDS]);
    for (const rule of rules) {
      expect(rule.shortDescription.text.length).toBeGreaterThan(10);
      expect(rule.helpUri).toBe(ruleHelpUri(rule.id));
      expect(rule.name).toMatch(/^[A-Z][A-Za-z0-9]+$/);
    }
  });

  it("each result has ruleId, a ruleIndex pointing at that rule, level, message and a physical location", () => {
    const { log } = sarifOf("remote-script");
    const run0 = log.runs[0];
    expect(run0.results.length).toBeGreaterThan(0);
    for (const res of run0.results) {
      expect(run0.tool.driver.rules[res.ruleIndex].id).toBe(res.ruleId);
      expect(["error", "warning", "note"]).toContain(res.level);
      expect(typeof res.message.text).toBe("string");
      expect(res.message.text.length).toBeGreaterThan(0);
      const loc = res.locations[0].physicalLocation;
      expect(typeof loc.artifactLocation.uri).toBe("string");
      if (loc.region) expect(Number.isInteger(loc.region.startLine) && loc.region.startLine >= 1).toBe(true);
    }
  });

  it("a finding with a known line gets region.startLine", () => {
    const { log } = sarifOf("unused-storage");
    const res = log.runs[0].results.find((x: any) => x.ruleId === "PERM001");
    expect(res.locations[0].physicalLocation.region.startLine).toBe(5);
  });

  it("no findings → empty results array, still valid", () => {
    const { r, log } = sarifOf("pass-basic-mv3");
    expect(r.exitCode).toBe(0);
    // pass-basic-mv3 declares no icons, so only the META001 "no icons" info remains.
    expect(log.runs[0].results.map((x: any) => [x.ruleId, x.level])).toEqual([["META001", "note"]]);
  });

  it("invalid --format still errors and names sarif", () => {
    const r = run([fixtureDir("pass-basic-mv3"), "--format", "xml"], ctx);
    expect(r.exitCode).toBe(3);
    expect(r.stderr).toMatch(/human\|json\|sarif/);
  });

  it("no star line in SARIF output, even interactively", () => {
    const r = run([fixtureDir("pass-basic-mv3"), "--format", "sarif"], { ...ctx, interactive: true });
    expect(() => JSON.parse(r.stdout ?? "")).not.toThrow();
    expect(r.stdout).not.toMatch(/Star the repo/);
  });
});

describe("SARIF: severity mapping", () => {
  it("reject→error, fix→warning, info→note", () => {
    expect(SARIF_LEVEL).toEqual({ reject: "error", fix: "warning", info: "note" });
  });

  it("levels in a real run follow each finding's severity", () => {
    const json = JSON.parse(run([fixtureDir("remote-script"), "--format", "json"], ctx).stdout!);
    const { log } = sarifOf("remote-script");
    const findings = json.browsers.chrome.findings;
    expect(log.runs[0].results).toHaveLength(findings.length);
    log.runs[0].results.forEach((res: any, i: number) => {
      expect(res.ruleId).toBe(findings[i].ruleId);
      expect(res.level).toBe(SARIF_LEVEL[findings[i].severity as "reject" | "fix" | "info"]);
      expect(res.properties.severity).toBe(findings[i].severity);
    });
    expect(log.runs[0].results.some((x: any) => x.level === "error")).toBe(true);
  });
});

describe("SARIF: repo-relative paths", () => {
  it("directory input under cwd: uri is relative to cwd with forward slashes and %SRCROOT%", () => {
    const { log } = sarifOf("unused-storage");
    for (const res of log.runs[0].results) {
      const al = res.locations[0].physicalLocation.artifactLocation;
      expect(al.uri).toBe("fixtures/unused-storage/manifest.json");
      expect(al.uriBaseId).toBe(SRCROOT);
    }
  });

  it("never emits absolute paths, backslashes or the local checkout path", () => {
    for (const name of ["remote-script", "eval", "missing-file", "obfuscated-vendor", "dnr-strip-headers"]) {
      const { r, log } = sarifOf(name);
      for (const u of uris(log)) {
        expect(u.startsWith("/")).toBe(false);
        expect(u).not.toMatch(/^[A-Za-z]:|\\|^\.\.\//);
        expect(u.startsWith("fixtures/")).toBe(true);
      }
      expect(r.stdout).not.toContain(ROOT);
    }
  });

  it("explicit cwd option: paths follow it", () => {
    const report = analyze(fixtureDir("unused-storage"), { version: "0.0.0-test" });
    const log = JSON.parse(renderSarif(report, { cwd: join(ROOT, "fixtures") }));
    expect([...new Set(uris(log))]).toEqual(["unused-storage/manifest.json"]);
    const atRoot = JSON.parse(renderSarif(report, { cwd: fixtureDir("unused-storage") }));
    expect([...new Set(uris(atRoot))]).toEqual(["manifest.json"]);
  });

  it("input outside cwd: extension-relative uri under EXTENSION_ROOT, no absolute path", () => {
    const dir = mkdtempSync(join(tmpdir(), "tsl-sarif-"));
    try {
      mkdirSync(join(dir, "src"), { recursive: true });
      writeFileSync(join(dir, "manifest.json"), JSON.stringify({ manifest_version: 3, name: "x", version: "1.0", background: { service_worker: "src/bg.js" } }));
      writeFileSync(join(dir, "src", "bg.js"), "eval('1+1');\n");
      const report = analyze(dir, { version: "0.0.0-test" });
      const out = renderSarif(report, { cwd: ROOT });
      const log = JSON.parse(out);
      expect(uris(log)).toContain("src/bg.js");
      for (const res of log.runs[0].results) expect(res.locations[0].physicalLocation.artifactLocation.uriBaseId).toBe(EXTENSION_ROOT);
      expect(log.runs[0].originalUriBaseIds[EXTENSION_ROOT].description.text).toBeTruthy();
      expect(out).not.toContain(dir);
      expect(out).not.toContain(tmpdir());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("archive input: paths inside the zip, under EXTENSION_ROOT, never the temp dir", () => {
    const zip = buildZip([
      { name: "manifest.json", data: { manifest_version: 3, name: "z", version: "1.0", permissions: ["storage"], background: { service_worker: "bg.js" } } },
      { name: "bg.js", data: "console.log(1);\n" },
      { name: ".env", data: "X=1\n" },
    ]);
    withArchive(zip, ".zip", (p) => {
      const r = run([p, "--format", "sarif"], ctx);
      const log = JSON.parse(r.stdout!);
      const ids = log.runs[0].results.map((x: any) => x.ruleId);
      expect(ids).toContain("PKG001");
      expect(ids).toContain("PERM001");
      for (const res of log.runs[0].results) {
        const al = res.locations[0].physicalLocation.artifactLocation;
        expect(al.uriBaseId).toBe(EXTENSION_ROOT);
        expect(al.uri.startsWith("/")).toBe(false);
      }
      expect(uris(log)).toContain(".env");
      expect(r.stdout).not.toContain(tmpdir());
    });
  });

  it("a finding without a file is attributed to manifest.json", () => {
    const report: LintReport = {
      tool: "tabsmith-lint",
      version: "0.0.0-test",
      inputPath: fixtureDir("pass-basic-mv3"),
      manifestVersion: 3,
      browsers: { chrome: { verdict: "high_rejection_risk", findings: [{ ruleId: "PKG003", severity: "reject", confidence: "high", title: "Too big", message: "m" }], stats: { filesScanned: 1, scriptsParsed: 0, parseErrors: 0 } } },
    };
    const log = JSON.parse(renderSarif(report, { cwd: ROOT }));
    expect(uris(log)).toEqual(["fixtures/pass-basic-mv3/manifest.json"]);
    expect(log.runs[0].results[0].locations[0].physicalLocation.region).toBeUndefined();
  });
});

describe("SARIF: --ignore, --min-severity and --fail-on", () => {
  it("--ignore drops results (rules list stays complete) and the exit code follows", () => {
    const { r, log } = sarifOf("unused-storage", ["--ignore", "PERM001"]);
    expect(log.runs[0].results.map((x: any) => x.ruleId)).not.toContain("PERM001");
    expect(log.runs[0].tool.driver.rules.map((x: any) => x.id)).toContain("PERM001");
    expect(r.exitCode).toBe(0);
  });

  it("--fail-on reject / none change only the exit code, not the SARIF", () => {
    const base = sarifOf("unused-storage");
    const rej = sarifOf("unused-storage", ["--fail-on", "reject"]);
    expect(base.r.exitCode).toBe(1);
    expect(rej.r.exitCode).toBe(0);
    expect(rej.r.stdout).toBe(base.r.stdout);
    const none = sarifOf("remote-script", ["--fail-on", "none"]);
    expect(none.r.exitCode).toBe(0);
    expect(none.log.runs[0].results.some((x: any) => x.level === "error")).toBe(true);
    expect(sarifOf("remote-script").r.exitCode).toBe(2);
  });

  it("--min-severity reject keeps only error-level results", () => {
    const { log } = sarifOf("remote-script", ["--min-severity", "reject"]);
    expect(log.runs[0].results.length).toBeGreaterThan(0);
    expect(log.runs[0].results.every((x: any) => x.level === "error")).toBe(true);
  });
});

describe("SARIF: fixture snapshot", () => {
  it("remote-script renders stably", () => {
    const report = analyze(fixtureDir("remote-script"), { version: "0.0.0-test" });
    expect(JSON.parse(renderSarif(report, { cwd: ROOT }))).toMatchSnapshot();
  });
});

describe("rule registry metadata", () => {
  it("RULE_INFO has exactly the KNOWN_RULE_IDS", () => {
    expect(Object.keys(RULE_INFO).sort()).toEqual([...KNOWN_RULE_IDS].sort());
  });
  it("the README has a rule-<id> anchor for every helpUri", () => {
    const readme = readFileSync(join(ROOT, "README.md"), "utf8");
    for (const id of KNOWN_RULE_IDS) expect(readme).toContain(`id="rule-${id.toLowerCase()}"`);
  });
});

describe("action.yml (composite GitHub Action)", () => {
  const action = parseYaml(readFileSync(join(ROOT, "action.yml"), "utf8"));
  it("parses and is a composite action with path/format/fail-on inputs", () => {
    expect(action.name).toBe("tabsmith-lint");
    expect(action.runs.using).toBe("composite");
    for (const k of ["path", "format", "fail-on", "output", "version"]) expect(action.inputs[k]).toBeDefined();
    expect(action.inputs.format.default).toBe("human");
    expect(action.inputs["fail-on"].default).toBe("fix");
  });
  it("pins the version in package.json and runs npx tabsmith-lint@<version>", () => {
    expect(action.inputs.version.default).toBe(PKG.version);
    const step = action.runs.steps[0];
    expect(step.shell).toBe("bash");
    expect(step.run).toMatch(/npx --yes "tabsmith-lint@\$TABSMITH_VERSION"/);
    expect(step.env.TABSMITH_VERSION).toBe("${{ inputs.version }}");
  });
  it("never interpolates inputs directly into the script (injection-safe) and disables telemetry", () => {
    const step = action.runs.steps[0];
    expect(step.run).not.toMatch(/\$\{\{/);
    expect(step.env.TABSMITH_TELEMETRY).toBe("0");
  });
  it("has an optional listing input passed via env as --listing only when set", () => {
    expect(action.inputs.listing.default).toBe("");
    const step = action.runs.steps[0];
    expect(step.env.TABSMITH_LISTING).toBe("${{ inputs.listing }}");
    expect(step.run).toMatch(/if \[ -n "\$TABSMITH_LISTING" \]; then args\+=\(--listing "\$TABSMITH_LISTING"\); fi/);
  });
});
