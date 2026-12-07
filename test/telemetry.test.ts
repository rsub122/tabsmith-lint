import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync, readdirSync, readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir, homedir, userInfo } from "node:os";
import { join, dirname } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  afterRun, buildPayload, decide, installId, isCI, readConfig, resolveEndpoint, saveChoice, sendPing, tabsmithHome,
  DEFAULT_ENDPOINT, PROMPT_TEXT, askOnce, type Env,
} from "../src/telemetry/index.js";
import { run, STAR_LINE } from "../src/cli.js";
import { fixtureDir } from "./helpers.js";
import { PassThrough } from "node:stream";

// No test here touches the real home directory or the real network: every env
// sets TABSMITH_HOME to a temp dir, and pings go to a local HTTP server on 127.0.0.1.

interface Hit { method?: string; url?: string; headers: Record<string, unknown>; body: string }

let home: string;
let server: Server;
let hits: Hit[];
let status = 204;
let hang = false;
let url: string;

beforeEach(async () => {
  home = mkdtempSync(join(tmpdir(), "tsl-home-"));
  hits = [];
  status = 204;
  hang = false;
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      hits.push({ method: req.method, url: req.url, headers: req.headers, body });
      if (hang) return; // never answer
      res.statusCode = status;
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/ping`;
});

afterEach(async () => {
  server.closeAllConnections?.();
  await new Promise<void>((r) => server.close(() => r()));
  rmSync(home, { recursive: true, force: true });
});

// Tests must never reach the real built-in endpoint: default every test env to
// an explicit empty URL (= inert). Tests that want a (local) endpoint pass one.
const env = (extra: Env = {}): Env => ({ TABSMITH_HOME: home, TABSMITH_TELEMETRY_URL: "", ...extra });
const noAsk = async (): Promise<"on" | "off"> => {
  throw new Error("must not prompt");
};

describe("telemetry: built-in endpoint, opt-in only", () => {
  it("DEFAULT_ENDPOINT is the https Worker URL and is used when nothing overrides it", () => {
    expect(DEFAULT_ENDPOINT).toBe("https://tabsmith-lint-telemetry.tabsmith-lint.workers.dev/v1/events");
    expect(new URL(DEFAULT_ENDPOINT).protocol).toBe("https:");
    expect(resolveEndpoint({ TABSMITH_HOME: home })).toBe(DEFAULT_ENDPOINT);
    expect(resolveEndpoint(env())).toBeUndefined(); // TABSMITH_TELEMETRY_URL="" = inert
  });

  it("with the built-in endpoint, a fresh interactive user is PROMPTED (never auto-enrolled) and non-interactive/CI users are not", () => {
    const e = { TABSMITH_HOME: home };
    expect(decide({ env: e, interactive: true })).toEqual({ action: "prompt", endpoint: DEFAULT_ENDPOINT });
    expect(decide({ env: e, interactive: false }).action).toBe("none");
    expect(decide({ env: { ...e, CI: "true" }, interactive: true }).action).toBe("none");
    expect(decide({ env: { ...e, GITHUB_ACTIONS: "true" }, interactive: true }).action).toBe("none");
    expect(decide({ env: { ...e, TABSMITH_TELEMETRY: "0" }, interactive: true }).action).toBe("none");
    saveChoice("off", e);
    expect(decide({ env: e, interactive: true }).action).toBe("none");
    expect(PROMPT_TEXT).toMatch(/\(y\/N\)/); // default answer is No
  });

  it("the prompt defaults to No: an empty answer saves off and sends nothing", async () => {
    const e = { TABSMITH_HOME: home };
    const r = await afterRun({ version: "1.0.0", ruleIds: ["PERM001"], ctx: { env: e, interactive: true }, ask: async () => "off" });
    expect(r).toBe("declined");
    expect(readConfig(e).telemetry).toBe("off");
    expect(hits).toHaveLength(0);
  });

  it("with no endpoint: no prompt, no ID file, no network, even if opted in every way", async () => {
    saveChoice("on", env());
    for (const e of [env(), env({ TABSMITH_TELEMETRY: "1" })]) {
      expect(decide({ env: e, interactive: true }).action).toBe("none");
      expect(await afterRun({ version: "1.0.0", ruleIds: ["PERM001"], ctx: { env: e, interactive: true }, ask: noAsk })).toBe("none");
    }
    expect(existsSync(join(home, "id"))).toBe(false);
    expect(hits).toHaveLength(0);
  });

  it("a fresh home stays empty after an inert run", async () => {
    const fresh = join(home, "fresh");
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx: { env: { TABSMITH_HOME: fresh, TABSMITH_TELEMETRY_URL: "" }, interactive: true }, ask: noAsk })).toBe("none");
    expect(existsSync(fresh)).toBe(false);
  });
});

describe("telemetry: configuration", () => {
  it("TABSMITH_HOME overrides ~/.tabsmith", () => {
    expect(tabsmithHome(env())).toBe(home);
    expect(tabsmithHome({})).toBe(join(homedir(), ".tabsmith"));
  });

  it("endpoint: https anywhere, http only to localhost, garbage ignored; env beats config", () => {
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "https://t.example.com/p" }))).toBe("https://t.example.com/p");
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "http://localhost:9/x" }))).toBe("http://localhost:9/x");
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "http://t.example.com/p" }))).toBeUndefined();
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "not a url" }))).toBeUndefined();
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "ftp://x/" }))).toBeUndefined();
    mkdirSync(home, { recursive: true });
    writeFileSync(join(home, "config.json"), JSON.stringify({ endpoint: "https://cfg.example.com/p" }));
    expect(resolveEndpoint({ TABSMITH_HOME: home })).toBe("https://cfg.example.com/p");
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "https://env.example.com/p" }))).toBe("https://env.example.com/p");
    expect(resolveEndpoint(env({ TABSMITH_TELEMETRY_URL: "" }))).toBeUndefined(); // empty env = explicitly inert
  });

  it("saveChoice keeps other config keys; a corrupt config reads as empty", () => {
    writeFileSync(join(home, "config.json"), JSON.stringify({ endpoint: "https://cfg.example.com/p" }));
    saveChoice("off", env());
    expect(readConfig(env())).toEqual({ endpoint: "https://cfg.example.com/p", telemetry: "off" });
    writeFileSync(join(home, "config.json"), "{nope");
    expect(readConfig(env())).toEqual({});
  });

  it("isCI recognizes CI=true / GITHUB_ACTIONS and ignores CI=false", () => {
    expect(isCI({ CI: "true" })).toBe(true);
    expect(isCI({ GITHUB_ACTIONS: "true" })).toBe(true);
    expect(isCI({ CI: "false" })).toBe(false);
    expect(isCI({ CI: "0" })).toBe(false);
    expect(isCI({})).toBe(false);
  });
});

describe("telemetry: consent", () => {
  it("first interactive run asks once; No (default) is saved and nothing is sent", async () => {
    let asked = 0;
    const ask = async () => { asked++; return "off" as const; };
    const ctx = { env: env({ TABSMITH_TELEMETRY_URL: url }), interactive: true };
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask })).toBe("declined");
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask })).toBe("none");
    expect(asked).toBe(1);
    expect(readConfig(ctx.env).telemetry).toBe("off");
    expect(hits).toHaveLength(0);
    expect(existsSync(join(home, "id"))).toBe(false);
  });

  it("answering yes saves it, sends now and on later runs without asking again", async () => {
    let asked = 0;
    const ask = async () => { asked++; return "on" as const; };
    const ctx = { env: env({ TABSMITH_TELEMETRY_URL: url }), interactive: true };
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask })).toBe("sent");
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask })).toBe("sent");
    expect(asked).toBe(1);
    expect(hits).toHaveLength(2);
    expect(JSON.parse(hits[0].body).id).toBe(JSON.parse(hits[1].body).id);
  });

  it("askOnce: y/yes → on; empty, n or anything else → off; prompt text is exact", async () => {
    for (const [answer, want] of [["y\n", "on"], ["YES\n", "on"], ["\n", "off"], ["n\n", "off"], ["sure\n", "off"], ["", "off"]] as const) {
      const input = new PassThrough();
      const output = new PassThrough();
      let printed = "";
      output.on("data", (c) => (printed += c));
      const p = askOnce(input, output);
      input.end(answer);
      expect(await p).toBe(want);
      expect(printed).toBe(PROMPT_TEXT);
    }
    expect(PROMPT_TEXT).toBe("Send anonymous usage stats to help improve tabsmith-lint? (y/N) ");
  });

  it("CI and non-TTY: off and never prompt, even with a saved yes", async () => {
    saveChoice("on", env());
    for (const ctx of [
      { env: env({ TABSMITH_TELEMETRY_URL: url, CI: "true" }), interactive: true },
      { env: env({ TABSMITH_TELEMETRY_URL: url, GITHUB_ACTIONS: "true" }), interactive: true },
      { env: env({ TABSMITH_TELEMETRY_URL: url }), interactive: false },
    ]) {
      expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask: noAsk })).toBe("none");
    }
    expect(hits).toHaveLength(0);
  });

  it("TABSMITH_TELEMETRY=0/false/off disables even after a saved yes", async () => {
    saveChoice("on", env());
    for (const v of ["0", "false", "off", "OFF"]) {
      const ctx = { env: env({ TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: v }), interactive: true };
      expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask: noAsk })).toBe("none");
    }
    expect(hits).toHaveLength(0);
  });

  it("TABSMITH_TELEMETRY=1 is an explicit opt-in that also works in CI (ci: true in the payload)", async () => {
    const ctx = { env: env({ TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1", CI: "true" }), interactive: false };
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx, ask: noAsk })).toBe("sent");
    expect(JSON.parse(hits[0].body).ci).toBe(true);
  });
});

describe("telemetry: payload and ping", () => {
  it("sends exactly the documented fields and nothing identifying", async () => {
    const fixture = fixtureDir("unused-storage");
    const e = env({ TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1" });
    const r = run([fixture], { env: e, interactive: false });
    expect(r.exitCode).toBe(1);
    expect(r.ruleIds).toContain("PERM001");
    expect(await afterRun({ version: "9.9.9", ruleIds: r.ruleIds!, ctx: { env: e, interactive: false } })).toBe("sent");
    expect(hits).toHaveLength(1);
    expect(hits[0].method).toBe("POST");
    expect(hits[0].url).toBe("/v1/ping");
    expect(hits[0].headers["content-type"]).toBe("application/json");
    const body = JSON.parse(hits[0].body);
    expect(Object.keys(body).sort()).toEqual(["ci", "id", "node", "os", "rules", "schema", "timestamp", "tool", "version"]);
    expect(body.schema).toBe(1);
    expect(body.tool).toBe("tabsmith-lint");
    expect(body.version).toBe("9.9.9");
    expect(body.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    expect(body.id).toBe(readFileSync(join(home, "id"), "utf8").trim());
    expect(Number.isNaN(Date.parse(body.timestamp))).toBe(false);
    expect(body.node).toBe(process.versions.node);
    expect(body.ci).toBe(false);
    expect(body.rules.PERM001).toBeGreaterThanOrEqual(1);
    const manifest = readFileSync(join(fixture, "manifest.json"), "utf8");
    const raw = hits[0].body;
    for (const secret of [fixture, "unused-storage", "fixtures", home, homedir(), JSON.parse(manifest).name, "manifest"]) {
      expect(raw).not.toContain(secret);
    }
    const user = userInfo().username;
    if (user.length >= 4) expect(raw).not.toContain(user);
    expect(raw).not.toMatch(/@|[\\/]/); // no emails, no paths of any kind
  });

  it("rule IDs are whitelisted by shape; the version string is sanitized", () => {
    const p = buildPayload({ id: "x", version: "1.2.3; rm -rf /", ruleIds: ["PERM001", "PERM001", "MV3001", "/home/me/x.js", "a b"], env: {} });
    expect(p.rules).toEqual({ PERM001: 2, MV3001: 1 });
    expect(p.version).toBe("unknown");
  });

  it("the install ID is created once and reused", () => {
    const a = installId(env());
    const b = installId(env());
    expect(a).toBeDefined();
    expect(a).toBe(b);
  });

  it("server errors are silent and return 'failed'", async () => {
    status = 500;
    const ctx = { env: env({ TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1" }), interactive: false };
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx })).toBe("failed");
  });

  it("an unreachable endpoint fails fast and quietly", async () => {
    const dead = createServer();
    await new Promise<void>((r) => dead.listen(0, "127.0.0.1", () => r()));
    const port = (dead.address() as AddressInfo).port;
    await new Promise<void>((r) => dead.close(() => r()));
    const t0 = Date.now();
    expect(await sendPing(`http://127.0.0.1:${port}/`, buildPayload({ id: "x", version: "1", ruleIds: [], env: {} }))).toBe(false);
    expect(Date.now() - t0).toBeLessThan(1500);
  });

  it("a server that never answers is abandoned at the timeout", async () => {
    hang = true;
    const t0 = Date.now();
    expect(await sendPing(url, buildPayload({ id: "x", version: "1", ruleIds: [], env: {} }), 200)).toBe(false);
    const dt = Date.now() - t0;
    expect(dt).toBeGreaterThanOrEqual(150);
    expect(dt).toBeLessThan(1000);
  });

  it("an unwritable TABSMITH_HOME never throws", async () => {
    const file = join(home, "not-a-dir");
    writeFileSync(file, "x");
    const e = { TABSMITH_HOME: join(file, "sub"), TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1" };
    expect(saveChoice("on", e)).toBe(false);
    expect(await afterRun({ version: "1.0.0", ruleIds: [], ctx: { env: e, interactive: true }, ask: async () => "on" })).toBe("failed");
    expect(hits).toHaveLength(0);
  });
});

describe("CLI: --telemetry and the star line", () => {
  it("--telemetry on|off saves the choice; alone it exits 0 without linting", () => {
    const r = run(["--telemetry", "on"], { env: env(), interactive: false });
    expect(r.exitCode).toBe(0);
    expect(r.stdout).toMatch(/Telemetry enabled/);
    expect(r.stdout).toMatch(/No telemetry endpoint is configured in this version, so nothing is sent/); // env() sets an empty URL
    const withEp = run(["--telemetry", "on"], { env: { TABSMITH_HOME: home }, interactive: false });
    expect(withEp.stdout).not.toMatch(/No telemetry endpoint/);
    expect(readConfig(env()).telemetry).toBe("on");
    const off = run(["--telemetry", "off"], { env: env(), interactive: false });
    expect(off.exitCode).toBe(0);
    expect(off.stdout).toMatch(/Telemetry disabled/);
    expect(readConfig(env()).telemetry).toBe("off");
    expect(off.ruleIds).toBeUndefined();
  });

  it("--telemetry with an extension lints normally (note on stderr, exit code unchanged)", () => {
    const r = run([fixtureDir("unused-storage"), "--telemetry", "off", "--format", "json"], { env: env(), interactive: false });
    expect(r.exitCode).toBe(1);
    expect(JSON.parse(r.stdout!).tool).toBe("tabsmith-lint");
    expect(r.stderr).toMatch(/Telemetry disabled/);
  });

  it("invalid --telemetry value → exit 3", () => {
    expect(run(["--telemetry", "maybe"], { env: env(), interactive: false }).exitCode).toBe(3);
    expect(run(["--telemetry"], { env: env(), interactive: false }).exitCode).toBe(3);
  });

  it("star line: interactive human runs only; never in JSON, CI or piped output", () => {
    const dir = fixtureDir("pass-basic-mv3");
    expect(STAR_LINE).toBe("Using tabsmith-lint? Star the repo or tell us at https://github.com/rsub122/tabsmith-lint/issues");
    expect(run([dir], { env: env(), interactive: true }).stdout).toMatch(/\n\nUsing tabsmith-lint\? Star the repo/);
    expect(run([dir, "--format", "json"], { env: env(), interactive: true }).stdout).not.toMatch(/Star the repo/);
    expect(JSON.parse(run([dir, "--format", "json"], { env: env(), interactive: true }).stdout!).tool).toBe("tabsmith-lint");
    expect(run([dir], { env: env({ CI: "true" }), interactive: true }).stdout).not.toMatch(/Star the repo/);
    expect(run([dir], { env: env(), interactive: false }).stdout).not.toMatch(/Star the repo/);
  });

  it("--help documents --telemetry", () => {
    expect(run(["--help"]).stdout).toMatch(/--telemetry on\|off/);
  });
});

// The built binary end to end (CI builds before testing). Child env is minimal and
// TABSMITH_HOME points at a temp dir.
const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");
function runBin(args: string[], childEnv: Env): Promise<{ code: number | null; stdout: string; stderr: string; ms: number }> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const child = spawn(process.execPath, [CLI, ...args], { env: { PATH: process.env.PATH, ...childEnv } as NodeJS.ProcessEnv, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("close", (code) => resolve({ code, stdout, stderr, ms: Date.now() - t0 }));
  });
}

describe.skipIf(!existsSync(CLI))("built CLI (dist/cli.js)", () => {
  // A default endpoint is built in (v0.8.0+); TABSMITH_TELEMETRY_URL="" overrides it so this run is fully inert.
  it("built-in endpoint disabled via TABSMITH_TELEMETRY_URL=\"\": same output and exit code, no files in TABSMITH_HOME, no requests", async () => {
    const r = await runBin([fixtureDir("unused-storage")], { TABSMITH_HOME: home, TABSMITH_TELEMETRY_URL: "" });
    expect(r.code).toBe(1);
    expect(r.stderr).toBe("");
    expect(r.stdout).toMatch(/PERM001/);
    expect(r.stdout).not.toMatch(/Star the repo/); // piped = not a TTY
    expect(readdirSync(home)).toEqual([]);
    expect(hits).toHaveLength(0);
  });

  it("endpoint + explicit opt-in: one ping, exit code preserved, nothing printed about it", async () => {
    const r = await runBin([fixtureDir("unused-storage"), "--format", "json"], { TABSMITH_HOME: home, TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1" });
    expect(r.code).toBe(1);
    expect(r.stderr).toBe("");
    expect(JSON.parse(r.stdout).tool).toBe("tabsmith-lint");
    expect(hits).toHaveLength(1);
    expect(JSON.parse(hits[0].body).rules.PERM001).toBeGreaterThanOrEqual(1);
  });

  it("endpoint that never answers: the run still finishes within the ping timeout", async () => {
    hang = true;
    const r = await runBin([fixtureDir("pass-basic-mv3")], { TABSMITH_HOME: home, TABSMITH_TELEMETRY_URL: url, TABSMITH_TELEMETRY: "1" });
    expect(r.code).toBe(0);
    expect(r.stderr).toBe("");
    expect(r.ms).toBeLessThan(5000);
  });

  it("endpoint set but not a TTY and no opt-in: no prompt, no ping", async () => {
    const r = await runBin([fixtureDir("pass-basic-mv3")], { TABSMITH_HOME: home, TABSMITH_TELEMETRY_URL: url });
    expect(r.code).toBe(0);
    expect(r.stderr).toBe("");
    expect(r.stdout).not.toMatch(/anonymous usage stats/);
    expect(hits).toHaveLength(0);
    expect(readdirSync(home)).toEqual([]);
  });
});
