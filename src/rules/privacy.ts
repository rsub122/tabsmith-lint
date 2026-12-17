import type { ExtensionModel, Finding } from "../engine/model.js";
import { findLineByIndex } from "../engine/source-lines.js";

// PRIV001 — privacy disclosure hints (info only; never changes the verdict or exit code).
//
// From January 2027 every Chrome Web Store submission and update must select either
// "I do not collect any user data" or at least one data-collection category, and give
// a valid Privacy Policy URL. The Dashboard's Privacy fields are not in the package,
// so tabsmith-lint cannot check them; instead it lists what the package itself does
// that a declaration should cover, mapped to the store's data-collection categories:
//   - analytics/telemetry SDKs and endpoints (User activity);
//   - page URLs / tab titles read while the extension makes network requests (Web history),
//     page content read while it makes network requests (Website content);
//   - bundled third-party analytics libraries, named by file;
//   - data sent to plain http:// URLs or put in a request URL;
//   - Web Push (PushManager.subscribe, push events, the "gcm" permission).
// When --listing text is supplied and does not mention a privacy policy, it adds a hint
// about the policy URL. Every PRIV001 message ends with the standing January reminder.

interface Hit {
  file: string;
  line?: number;
}

export const JANUARY_REMINDER =
  'Reminder: from January 2027, every Chrome Web Store submission and update must select either "I do not collect any user data" or at least one data-collection category, and must give a valid Privacy Policy URL (four-week transition). Those are Dashboard fields, which are not in the package, so tabsmith-lint cannot check them; compare your declarations and privacy policy with what the code does.';

const PRIVACY_HINT =
  "Make sure the Privacy tab declares every category the code actually collects (including data collected by bundled third-party libraries), and that the privacy policy says the same. Inaccurate declarations are a policy violation (Purple Argon).";

/** Analytics / telemetry SDKs and collection endpoints → User activity. */
const ANALYTICS: [RegExp, string][] = [
  [/(?<![\w.-])(?:https?:)?\/\/?(?:www\.)?google-analytics\.com\/(?:g\/collect|j\/collect|collect|analytics\.js|ga\.js)\b|(?:https?:)?\/\/(?:www\.)?googletagmanager\.com\/(?:gtag\/js|gtm\.js)/i, "Google Analytics"],
  [/\bgtag\s*\(\s*['"](?:config|event)['"]/, "Google Analytics (gtag)"],
  [/\bapi(?:-eu)?\.mixpanel\.com\b|\bmixpanel\.(?:track|init)\s*\(/i, "Mixpanel"],
  [/\bapi(?:2)?\.amplitude\.com\b|\bamplitude\.(?:track|logEvent|getInstance)\s*\(/i, "Amplitude"],
  [/\bapi\.segment\.(?:io|com)\/v1\b|\banalytics\.track\s*\(/i, "Segment"],
  [/\bposthog\.(?:capture|init)\s*\(|\b(?:app|us|eu)\.posthog\.com\b|\bi\.posthog\.com\b/i, "PostHog"],
  [/\bplausible\.io\/api\/event\b/i, "Plausible"],
  [/\bheap\.(?:track|load)\s*\(|\bheapanalytics\.com\b/i, "Heap"],
  [/\bhotjar\.com\b|\bhj\s*\(\s*['"](?:event|identify)['"]/i, "Hotjar"],
  [/\b[\w.-]*sentry(?:-cdn)?\.io\b|\bSentry\.init\s*\(/, "Sentry"],
  [/\bnotify\.bugsnag\.com\b|\bBugsnag\.(?:start|notify)\s*\(/, "Bugsnag"],
  [/\bmc\.yandex\.(?:ru|com)\/(?:watch|metrika)|\bym\s*\(\s*\d+\s*,\s*['"](?:init|reachGoal)['"]/i, "Yandex Metrica"],
  [/\b_paq\.push\s*\(/, "Matomo"],
  [/\bclarity\.ms\b/i, "Microsoft Clarity"],
];

/** Bundled library file names that are analytics/telemetry by name. */
const ANALYTICS_FILE_RE =
  /(?:^|\/)((?:google-)?analytics|(?:google-)?gtag|gtm|mixpanel(?:-[\w.]+)?|amplitude(?:-[\w.]+)?|posthog(?:-[\w.]+)?|segment(?:\.min)?|heap(?:-\d+)?|hotjar(?:-[\w.]+)?|sentry(?:\.[\w.]+)?|bugsnag(?:\.[\w.]+)?|clarity|matomo|piwik)(?:\.[\w-]+)*\.(?:m?js|cjs)$/i;

const NETWORK_RE =
  /\bfetch\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\.send\s*\(|\baxios(?:\.\w+)?\s*\(|\$\.(?:ajax|post|get)\s*\(|\bnew\s+WebSocket\s*\(|\bnew\s+EventSource\s*\(/;
const PAGE_CONTENT_RE = /(?:\bdocument\.(?:body|documentElement)\.(?:innerText|textContent|innerHTML|outerHTML)\b|\.serializeToString\s*\([^)]*\))(?!\s*=[^=])/;
const TEST_FILE_RE = /(?:^|\/)(?:tests?|__tests__|spec)\/|\.(?:test|spec)\.[mc]?[jt]sx?$/i;

/** Plain-http URL literals that are not namespaces, local hosts or example hosts. */
const HTTP_RE =
  /(?:\bfetch\s*\(|\.open\s*\(|\bsendBeacon\s*\(|\baxios(?:\.\w+)?\s*\(|\$\.(?:ajax|post|get|getJSON)\s*\(|\bnew\s+(?:WebSocket|EventSource)\s*\(|\bimportScripts\s*\(|\burl\s*:|\bredirectUrl\s*:)\s*(?:\w+\s*,\s*)?[`'"]http:\/\/([a-z0-9.-]+\.[a-z]{2,})/gi;
const HTTP_SKIP_HOST_RE =
  /^(?:www\.)?(?:w3\.org|xml\.org|schemas\.[\w.]+|purl\.org|ns\.adobe\.com|openxmlformats\.org|creativecommons\.org|apache\.org|mozilla\.org)$|^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0)$|\.local$|(?:^|\.)example\.(?:com|org|net)$/i;

/** Request URLs that carry data: a data-ish query parameter whose value is built at
 *  runtime (template expression or string concatenation). */
const URL_DATA_RE =
  /https?:\/\/[^\s"'`?]*\?(?:[^\s"'`#]*&)?(url|href|link|page|title|q|query|search|email|mail|user|uid|userid|user_id|userID|token|text|content|data|history|domain|site|host)=(?:[^&\s"'`]{0,40}\$\{|["'`]\s*\+\s*\w)/gi;

const PUSH_RE = /\bPushManager\b|\bpushManager\.subscribe\s*\(|addEventListener\s*\(\s*['"]push['"]|\bonpush\b/;

function firstMatch(content: string, re: RegExp): RegExpExecArray | undefined {
  const m = new RegExp(re.source, re.flags.replace("g", "")).exec(content);
  return m ?? undefined;
}

const listNames = (xs: string[]) => (xs.length <= 6 ? xs.join(", ") : `${xs.slice(0, 6).join(", ")} and ${xs.length - 6} more`);

export function priv001(model: ExtensionModel): Finding[] {
  const sources = [
    ...model.scriptFiles.map((s) => ({ relPath: s.relPath, content: s.content })),
    ...model.htmlFiles.map((h) => ({ relPath: h.relPath, content: h.content })),
  ];
  const out: Finding[] = [];
  const push = (title: string, message: string, hit: Hit | undefined, confidence: Finding["confidence"] = "medium") =>
    out.push({
      ruleId: "PRIV001",
      severity: "info",
      confidence,
      title,
      message: `${message} ${JANUARY_REMINDER}`,
      ...(hit ? { file: hit.file } : {}),
      ...(hit?.line ? { line: hit.line } : {}),
      fixHint: PRIVACY_HINT,
    });

  const anyNetwork = sources.some((s) => NETWORK_RE.test(s.content));

  // 1. analytics / telemetry SDKs and endpoints
  const analytics = new Map<string, Hit>();
  for (const s of sources) {
    for (const [re, name] of ANALYTICS) {
      if (analytics.has(name)) continue;
      const m = firstMatch(s.content, re);
      if (m) analytics.set(name, { file: s.relPath, line: findLineByIndex(s.content, m.index) });
    }
  }
  if (analytics.size) {
    push(
      "Analytics or telemetry in the package",
      `The package uses ${listNames([...analytics.keys()])}. Usage analytics and telemetry are "User activity" in the store's data-collection categories; declare it unless the data never leaves the device.`,
      [...analytics.values()][0],
    );
  }

  // 2. page URL / content read while the extension makes network requests
  const urlReads = model.sensitiveTabReads.filter((r) => r.property === "url" || r.property === "pendingUrl" || r.property === "title");
  if (anyNetwork && urlReads.length) {
    const r = urlReads[0];
    push(
      "Page URLs or titles are read, and the extension makes network requests",
      `The code reads tab ${[...new Set(urlReads.map((x) => x.property))].join("/")} (${urlReads.length} place${urlReads.length === 1 ? "" : "s"}) and the extension makes network requests. If URLs or titles are transmitted, that is "Web history". Check where these values go.`,
      { file: r.file, line: r.line },
      "low",
    );
  }
  {
    for (const s of sources) {
      if (!NETWORK_RE.test(s.content) || TEST_FILE_RE.test(s.relPath)) continue;
      const m = firstMatch(s.content, PAGE_CONTENT_RE);
      if (!m) continue;
      push(
        "Page content is read, and the extension makes network requests",
        `${s.relPath} reads page content, and the same file makes network requests. If page text or HTML is transmitted, that is "Website content". Check where the content goes.`,
        { file: s.relPath, line: findLineByIndex(s.content, m.index) },
        "low",
      );
      break;
    }
  }

  // 3. bundled third-party analytics libraries, named
  const libs = [...new Set([...model.files, ...model.scriptFiles].filter((f) => ANALYTICS_FILE_RE.test(f.relPath)).map((f) => f.relPath))].sort();
  if (libs.length) {
    push(
      "Bundled third-party analytics library",
      `Bundled analytics/telemetry library file${libs.length === 1 ? "" : "s"}: ${listNames(libs)}. Data collected by bundled third-party libraries counts as your collection and must be declared.`,
      { file: libs[0] },
    );
  }

  // 4a. plain http:// endpoints
  outer: for (const s of sources) {
    const re = new RegExp(HTTP_RE.source, "gi");
    let m: RegExpExecArray | null;
    while ((m = re.exec(s.content)) !== null) {
      if (HTTP_SKIP_HOST_RE.test(m[1])) continue;
      push(
        "Plain http:// URL in the code",
        `${s.relPath} contains an http:// URL for ${m[1]}. Anything sent to it, including data in the URL itself, travels unencrypted. Prefer https:// and check whether user data is sent there.`,
        { file: s.relPath, line: findLineByIndex(s.content, m.index) },
        "low",
      );
      break outer;
    }
  }

  // 4b. data put in a request URL
  for (const s of sources) {
    const m = firstMatch(s.content, URL_DATA_RE);
    if (!m) continue;
    push(
      "Data put in a request URL",
      `${s.relPath} builds a request URL with a "${m[1]}" parameter whose value is filled in at runtime. Data in URLs ends up in server and proxy logs; make sure it is covered by your declaration and policy.`,
      { file: s.relPath, line: findLineByIndex(s.content, m.index) },
      "low",
    );
    break;
  }

  // 5. Web Push
  const arr = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
  const perms = [...arr(model.manifest.permissions), ...arr(model.manifest.optional_permissions)];
  let pushHit: Hit | undefined;
  let pushWhat = "";
  for (const s of sources) {
    const m = firstMatch(s.content, PUSH_RE);
    if (m) {
      pushHit = { file: s.relPath, line: findLineByIndex(s.content, m.index) };
      pushWhat = "uses Web Push (PushManager / push events)";
      break;
    }
  }
  if (!pushHit && perms.includes("gcm")) {
    pushHit = { file: "manifest.json" };
    pushWhat = 'declares the "gcm" permission (push messaging)';
  }
  if (pushHit) {
    push(
      "Web Push",
      `The extension ${pushWhat}. A push subscription's endpoint and keys identify the user's browser to your push service, so make sure the privacy declaration and policy cover it.`,
      pushHit,
    );
  }

  // 6. --listing text without a privacy policy mention
  if (model.listing && !/privacy[\s_-]*policy/i.test(model.listing.text)) {
    push(
      "Listing text does not mention a privacy policy",
      `The store listing text (--listing ${model.listing.name}) does not mention a privacy policy. Check that the Dashboard has a working Privacy Policy URL.`,
      undefined,
      "low",
    );
  }

  return out;
}

export const privacyRules = [priv001];
