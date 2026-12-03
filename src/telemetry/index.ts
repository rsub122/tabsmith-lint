import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, platform } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";

// Opt-in, anonymous usage stats. Design rules (documented in the README):
//   - OFF unless the user says yes. The default answer is No.
//   - INERT unless an endpoint is configured. Since v0.8.0 a built-in endpoint
//     exists, but nothing is sent until the user opts in (default answer: No);
//     CI and non-TTY runs never prompt and never send unless
//     TABSMITH_TELEMETRY=1 is set explicitly. TABSMITH_TELEMETRY_URL="" makes
//     it inert again.
//   - Never sends file names, paths, code, manifest contents, usernames or
//     emails. The whole payload is built in buildPayload() below.
//   - Fire-and-forget: short timeout, errors are swallowed, it never changes
//     the exit code or the output of a lint run.

/** Built-in endpoint (a Cloudflare Worker + D1). Empty would mean inert.
 *  TABSMITH_TELEMETRY_URL or config.json "endpoint" override it. */
export const DEFAULT_ENDPOINT = "https://tabsmith-lint-telemetry.tabsmith-lint.workers.dev/v1/events";
export const PING_TIMEOUT_MS = 1500;
export const PROMPT_TEXT = "Send anonymous usage stats to help improve tabsmith-lint? (y/N) ";

export type Env = Record<string, string | undefined>;
export type TelemetryChoice = "on" | "off";

export interface TelemetryConfig {
  telemetry?: TelemetryChoice;
  endpoint?: string;
}

/** ~/.tabsmith, or $TABSMITH_HOME (used by tests so they never touch the real home). */
export function tabsmithHome(env: Env = process.env): string {
  return env.TABSMITH_HOME && env.TABSMITH_HOME.trim() ? env.TABSMITH_HOME : join(homedir(), ".tabsmith");
}

function configPath(env: Env): string {
  return join(tabsmithHome(env), "config.json");
}

export function readConfig(env: Env = process.env): TelemetryConfig {
  try {
    const raw = JSON.parse(readFileSync(configPath(env), "utf8"));
    if (!raw || typeof raw !== "object") return {};
    const out: TelemetryConfig = {};
    if (raw.telemetry === "on" || raw.telemetry === "off") out.telemetry = raw.telemetry;
    if (typeof raw.endpoint === "string") out.endpoint = raw.endpoint;
    return out;
  } catch {
    return {};
  }
}

/** Save the user's choice. Returns false (silently) when the home dir is not writable. */
export function saveChoice(choice: TelemetryChoice, env: Env = process.env): boolean {
  try {
    const dir = tabsmithHome(env);
    mkdirSync(dir, { recursive: true });
    const cfg = { ...readConfig(env), telemetry: choice };
    writeFileSync(configPath(env), JSON.stringify(cfg, null, 2) + "\n");
    return true;
  } catch {
    return false;
  }
}

/** Random install ID, created the first time a ping is actually sent. */
export function installId(env: Env = process.env): string | undefined {
  try {
    const dir = tabsmithHome(env);
    const p = join(dir, "id");
    if (existsSync(p)) {
      const id = readFileSync(p, "utf8").trim();
      if (/^[0-9a-f-]{36}$/i.test(id)) return id;
    }
    mkdirSync(dir, { recursive: true });
    const id = randomUUID();
    writeFileSync(p, id + "\n");
    return id;
  } catch {
    return undefined;
  }
}

/** True on common CI providers (they all set CI, plus a few that do not). */
export function isCI(env: Env = process.env): boolean {
  const ci = env.CI;
  if (ci !== undefined && ci !== "" && ci !== "0" && ci.toLowerCase() !== "false") return true;
  return [
    "CONTINUOUS_INTEGRATION", "BUILD_NUMBER", "RUN_ID", "GITHUB_ACTIONS", "GITLAB_CI",
    "CIRCLECI", "TRAVIS", "BUILDKITE", "TF_BUILD", "JENKINS_URL", "TEAMCITY_VERSION", "CODEBUILD_BUILD_ID",
  ].some((k) => !!env[k]);
}

const FALSY = new Set(["0", "false", "off", "no"]);
const TRUTHY = new Set(["1", "true", "on", "yes"]);

/** The configured endpoint, or undefined (= inert). Only https:// is accepted,
 *  plus plain http:// to localhost for local testing. */
export function resolveEndpoint(env: Env = process.env, cfg: TelemetryConfig = readConfig(env)): string | undefined {
  const raw = (env.TABSMITH_TELEMETRY_URL ?? cfg.endpoint ?? DEFAULT_ENDPOINT).trim();
  if (!raw) return undefined;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return undefined;
  }
  if (u.protocol === "https:") return u.toString();
  if (u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return u.toString();
  return undefined;
}

export interface TelemetryContext {
  env: Env;
  /** stdin AND stdout are terminals */
  interactive: boolean;
}

export type Decision =
  | { action: "none"; reason: string }
  | { action: "prompt"; endpoint: string }
  | { action: "send"; endpoint: string };

/**
 * What to do after a lint run. Order of precedence:
 *  1. no endpoint configured         → none (inert: no prompt, no network)
 *  2. TABSMITH_TELEMETRY=0/false/off → none
 *  3. TABSMITH_TELEMETRY=1/true/on   → send (explicit opt-in; the only way to opt in from CI)
 *  4. CI or non-interactive          → none, never prompts (a saved "on" does not apply)
 *  5. saved choice on/off            → send / none
 *  6. no saved choice                → prompt once
 */
export function decide(ctx: TelemetryContext): Decision {
  const cfg = readConfig(ctx.env);
  const endpoint = resolveEndpoint(ctx.env, cfg);
  if (!endpoint) return { action: "none", reason: "no endpoint configured" };
  const flag = (ctx.env.TABSMITH_TELEMETRY ?? "").trim().toLowerCase();
  if (FALSY.has(flag)) return { action: "none", reason: "TABSMITH_TELEMETRY disables it" };
  if (TRUTHY.has(flag)) return { action: "send", endpoint };
  if (isCI(ctx.env)) return { action: "none", reason: "CI" };
  if (!ctx.interactive) return { action: "none", reason: "not a TTY" };
  if (cfg.telemetry === "on") return { action: "send", endpoint };
  if (cfg.telemetry === "off") return { action: "none", reason: "user said no" };
  return { action: "prompt", endpoint };
}

export interface TelemetryPayload {
  schema: 1;
  id: string;
  tool: "tabsmith-lint";
  version: string;
  timestamp: string;
  os: string;
  node: string;
  ci: boolean;
  /** rule ID → number of findings, e.g. { "PERM001": 2 } */
  rules: Record<string, number>;
}

/** The COMPLETE payload. Rule IDs are filtered to the [A-Z]+[0-9]+ shape so no
 *  free text can ever ride along. */
export function buildPayload(input: { id: string; version: string; ruleIds: string[]; env: Env; now?: Date }): TelemetryPayload {
  const rules: Record<string, number> = {};
  for (const r of input.ruleIds) {
    if (/^[A-Z]{2,8}[0-9]{1,4}$/.test(r)) rules[r] = (rules[r] ?? 0) + 1;
  }
  return {
    schema: 1,
    id: input.id,
    tool: "tabsmith-lint",
    version: /^[0-9A-Za-z.+-]{1,32}$/.test(input.version) ? input.version : "unknown",
    timestamp: (input.now ?? new Date()).toISOString(),
    os: platform(),
    node: process.versions.node,
    ci: isCI(input.env),
    rules,
  };
}

/** POST the payload. Resolves (never rejects) within PING_TIMEOUT_MS; true on a 2xx. */
export function sendPing(endpoint: string, payload: TelemetryPayload, timeoutMs = PING_TIMEOUT_MS): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(ok);
    };
    const timer = setTimeout(() => {
      req?.destroy();
      finish(false);
    }, timeoutMs);
    timer.unref?.();
    let req: ReturnType<typeof httpRequest> | undefined;
    try {
      const u = new URL(endpoint);
      const body = JSON.stringify(payload);
      const fn = u.protocol === "https:" ? httpsRequest : httpRequest;
      req = fn(u, {
        method: "POST",
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), "user-agent": `tabsmith-lint/${payload.version}` },
      }, (res) => {
        res.resume();
        finish(!!res.statusCode && res.statusCode >= 200 && res.statusCode < 300);
      });
      req.on("error", () => finish(false));
      req.end(body);
    } catch {
      finish(false);
    }
  });
}

/** Ask once on the terminal. Anything but y/yes counts as No. */
export async function askOnce(
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stderr,
): Promise<TelemetryChoice> {
  const { createInterface } = await import("node:readline");
  const rl = createInterface({ input, output, terminal: false });
  try {
    const answer: string = await new Promise((resolve) => {
      output.write(PROMPT_TEXT);
      rl.once("line", resolve);
      rl.once("close", () => resolve(""));
    });
    return /^\s*y(es)?\s*$/i.test(answer) ? "on" : "off";
  } finally {
    rl.close();
  }
}

export interface AfterRunInput {
  version: string;
  ruleIds: string[];
  ctx: TelemetryContext;
  ask?: () => Promise<TelemetryChoice>;
}

/** Called once after a lint run. Never throws; resolves to what happened (for tests). */
export async function afterRun(input: AfterRunInput): Promise<"none" | "declined" | "sent" | "failed"> {
  try {
    let d = decide(input.ctx);
    if (d.action === "prompt") {
      const choice = await (input.ask ?? (() => askOnce()))();
      saveChoice(choice, input.ctx.env);
      if (choice !== "on") return "declined";
      d = { action: "send", endpoint: d.endpoint };
    }
    if (d.action !== "send") return "none";
    const id = installId(input.ctx.env);
    if (!id) return "failed";
    const ok = await sendPing(d.endpoint, buildPayload({ id, version: input.version, ruleIds: input.ruleIds, env: input.ctx.env }));
    return ok ? "sent" : "failed";
  } catch {
    return "failed";
  }
}
