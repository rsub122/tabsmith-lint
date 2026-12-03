import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { run } from "../src/cli.js";
import { KNOWN_RULE_IDS } from "../src/rules/ids.js";
import { fixtureDir } from "./helpers.js";

const ctx = { env: { TABSMITH_HOME: "/nonexistent-tabsmith-home", TABSMITH_TELEMETRY_URL: "" }, interactive: false };
const ids = (r: ReturnType<typeof run>) => (r.ruleIds ?? []).slice().sort();

describe("--ignore", () => {
  it("drops the findings of an ignored rule and the verdict follows (fix-only → pass)", () => {
    const base = run([fixtureDir("unused-storage"), "--format", "json"], ctx);
    expect(base.exitCode).toBe(1);
    expect(ids(base)).toContain("PERM001");
    const r = run([fixtureDir("unused-storage"), "--ignore", "PERM001", "--format", "json"], ctx);
    expect(ids(r)).not.toContain("PERM001");
    const rest = JSON.parse(r.stdout).browsers.chrome;
    expect(rest.findings.every((f: any) => f.ruleId !== "PERM001")).toBe(true);
    expect(r.exitCode).toBe(rest.verdict === "pass" ? 0 : rest.verdict === "needs_fixes" ? 1 : 2);
  });

  it("accepts comma lists, repeats and lower case", () => {
    const r = run([fixtureDir("remote-script"), "--ignore", "mv3001", "--ignore", "perm001,perm002", "--format", "json"], ctx);
    expect(ids(r)).not.toContain("MV3001");
    expect(r.exitCode).not.toBe(3);
  });

  it("an ignored reject-level rule no longer makes the run fail", () => {
    const before = run([fixtureDir("remote-script"), "--format", "json"], ctx);
    expect(before.exitCode).toBe(2);
    const rejectIds = [...new Set(JSON.parse(before.stdout).browsers.chrome.findings.filter((f: any) => f.severity === "reject").map((f: any) => f.ruleId))] as string[];
    const after = run([fixtureDir("remote-script"), "--ignore", rejectIds.join(","), "--format", "json"], ctx);
    expect(after.exitCode).toBeLessThan(2);
  });

  it("unknown rule ID → exit 3 naming it; empty value is harmless", () => {
    const r = run([fixtureDir("pass-basic-mv3"), "--ignore", "PERM001,NOPE999"], ctx);
    expect(r.exitCode).toBe(3);
    expect(r.stderr).toMatch(/NOPE999/);
    expect(r.stderr).not.toMatch(/Unknown rule ID in --ignore: PERM001/);
    expect(run([fixtureDir("pass-basic-mv3"), "--ignore", ""], ctx).exitCode).toBe(0);
  });

  it("KNOWN_RULE_IDS covers every ruleId literal in src/rules and src/engine", () => {
    const found = new Set<string>();
    for (const dir of ["src/rules", "src/engine"]) {
      for (const f of readdirSync(dir)) {
        if (!f.endsWith(".ts") || f === "ids.ts") continue;
        for (const m of readFileSync(join(dir, f), "utf8").matchAll(/ruleId:\s*"([A-Z]+[0-9]*)"/g)) found.add(m[1]);
      }
    }
    expect([...found].filter((x) => !KNOWN_RULE_IDS.includes(x))).toEqual([]);
    expect(found.size).toBeGreaterThan(10);
  });
});

describe("--fail-on", () => {
  it("default: fix-level findings exit 1, reject exit 2", () => {
    expect(run([fixtureDir("unused-storage")], ctx).exitCode).toBe(1);
    expect(run([fixtureDir("remote-script")], ctx).exitCode).toBe(2);
  });
  it("--fail-on fix is the default behaviour", () => {
    expect(run([fixtureDir("unused-storage"), "--fail-on", "fix"], ctx).exitCode).toBe(1);
  });
  it("--fail-on reject: fix-only exits 0, reject still exits 2, output unchanged", () => {
    const a = run([fixtureDir("unused-storage"), "--fail-on", "reject"], ctx);
    expect(a.exitCode).toBe(0);
    expect(a.stdout).toMatch(/PERM001/);
    expect(run([fixtureDir("remote-script"), "--fail-on", "reject"], ctx).exitCode).toBe(2);
  });
  it("--fail-on none: always 0 for a lint, but tool errors stay 3", () => {
    expect(run([fixtureDir("remote-script"), "--fail-on", "none"], ctx).exitCode).toBe(0);
    expect(run([fixtureDir("does-not-exist"), "--fail-on", "none"], ctx).exitCode).toBe(3);
  });
  it("invalid value → exit 3", () => {
    const r = run([fixtureDir("pass-basic-mv3"), "--fail-on", "warn"], ctx);
    expect(r.exitCode).toBe(3);
    expect(r.stderr).toMatch(/--fail-on/);
    expect(run([fixtureDir("pass-basic-mv3"), "--fail-on"], ctx).exitCode).toBe(3);
  });
  it("--help and usage document both options", () => {
    const h = run(["--help"], ctx).stdout!;
    expect(h).toMatch(/--ignore RULE/);
    expect(h).toMatch(/--fail-on reject\|fix\|none/);
  });
  it("combines with --ignore", () => {
    expect(run([fixtureDir("unused-storage"), "--ignore", "PERM001", "--fail-on", "fix"], ctx).exitCode).toBeLessThanOrEqual(1);
  });
});
