import type { ExtensionModel, Finding, LocaleMessages } from "../engine/model.js";
import { findLine } from "../engine/source-lines.js";

// Store-listing metadata (the "META" family).
//  META002 — manifest `name` longer than 75 characters or `description` longer than
//            132 characters (the documented manifest limits). `fix` for a literal
//            value or the default locale's message. Other locales are `info` only:
//            the corpus has published store extensions (SponsorBlock, Stylus, Dark
//            Reader) whose translated descriptions exceed 132 characters, so the
//            limit is evidently not enforced per translation. `__MSG_key__` values
//            are resolved from _locales/<locale>/messages.json; a locale whose message
//            cannot be resolved is skipped (never guessed).
//  META004 — keyword spam ("Yellow Argon"), checked on the manifest name and
//            description (default locale) and on the store listing text passed with
//            --listing <file>:
//              `fix`  when the text has a `Tags:` / `Keywords:` block, or names 3+
//                     distinct third-party products from a curated list (Google and
//                     Microsoft product families count once each; brands that appear
//                     in the extension's own name are not counted in its description
//                     or listing, since they are its subject);
//              `info` when a line is a bare run of 6+ short comma/slash/bullet
//                     separated terms (the unit-list pattern behind a reported
//                     Yellow Argon removal), since honest feature lists look similar.
//            Deliberately conservative: matching is case-sensitive on brand
//            spellings, browsers and the Chrome platform are not counted, and
//            ambiguous English words (Zoom, Teams, Edge, Medium, Linear) are left out.

export const NAME_LIMIT = 75;
export const DESCRIPTION_LIMIT = 132;
const BRAND_THRESHOLD = 3;
const TERM_RUN_THRESHOLD = 6;
const MSG_RE = /__MSG_(\w+)__/g;

/** Curated third-party product names → the family they count as. Order does not
 *  matter: longer spellings are matched first. */
const BRAND_FAMILY: Record<string, string> = {
  // Google family counts once (Workspace integrations name several of these honestly)
  Google: "Google", Gmail: "Google", "Google Docs": "Google", "Google Sheets": "Google", "Google Slides": "Google",
  "Google Drive": "Google", "Google Meet": "Google", "Google Maps": "Google", "Google Calendar": "Google",
  "Google Translate": "Google", "Google Search": "Google", "Google Analytics": "Google",
  // Microsoft family counts once
  Microsoft: "Microsoft", Outlook: "Microsoft", OneDrive: "Microsoft", "Microsoft Teams": "Microsoft",
  "Office 365": "Microsoft", "Microsoft 365": "Microsoft", Bing: "Microsoft", SharePoint: "Microsoft",
  YouTube: "YouTube", Facebook: "Facebook", Instagram: "Instagram", WhatsApp: "WhatsApp", Threads: "Threads",
  TikTok: "TikTok", Twitter: "Twitter", LinkedIn: "LinkedIn", Reddit: "Reddit", Pinterest: "Pinterest",
  Snapchat: "Snapchat", Tumblr: "Tumblr", Twitch: "Twitch", Discord: "Discord", Telegram: "Telegram",
  Slack: "Slack", Yahoo: "Yahoo", DuckDuckGo: "DuckDuckGo", Amazon: "Amazon", eBay: "eBay",
  AliExpress: "AliExpress", Etsy: "Etsy", Shopify: "Shopify", Walmart: "Walmart", Netflix: "Netflix",
  Hulu: "Hulu", "Disney+": "Disney+", Spotify: "Spotify", SoundCloud: "SoundCloud", "Prime Video": "Prime Video",
  "HBO Max": "HBO Max", Crunchyroll: "Crunchyroll", ChatGPT: "ChatGPT", OpenAI: "OpenAI", Claude: "Claude",
  Anthropic: "Anthropic", Gemini: "Gemini", Copilot: "Copilot", "GitHub Copilot": "Copilot",
  Perplexity: "Perplexity", Midjourney: "Midjourney", DeepSeek: "DeepSeek", Grok: "Grok", GitHub: "GitHub",
  GitLab: "GitLab", Bitbucket: "Bitbucket", Jira: "Jira", Confluence: "Confluence", Trello: "Trello",
  Asana: "Asana", Notion: "Notion", ClickUp: "ClickUp", "Monday.com": "Monday.com", Figma: "Figma",
  Canva: "Canva", Miro: "Miro", Dropbox: "Dropbox", Evernote: "Evernote", Todoist: "Todoist",
  Salesforce: "Salesforce", HubSpot: "HubSpot", Zendesk: "Zendesk", Grammarly: "Grammarly",
  Wikipedia: "Wikipedia", "Stack Overflow": "Stack Overflow", Coinbase: "Coinbase", Binance: "Binance",
  MetaMask: "MetaMask", PayPal: "PayPal", Airbnb: "Airbnb", "Booking.com": "Booking.com", Vercel: "Vercel",
  Netlify: "Netlify", Postman: "Postman", Duolingo: "Duolingo", Quizlet: "Quizlet", Coursera: "Coursera",
  Udemy: "Udemy",
};
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const BRAND_RE = new RegExp(
  `(?<![\\w.+-])(${Object.keys(BRAND_FAMILY).sort((a, b) => b.length - a.length).map(escapeRe).join("|")})(?![\\w+-]|\\.\\w)`,
  "g",
);
/** Platform names that describe where the extension runs, not third-party products. */
const PLATFORM_RE = /\b(Google Chrome|Chrome Web Store|Chrome)\b/g;
const TAGS_RE = /(^|\n|[.!?]\s+)[ \t#*_>\-•]*(tags|keywords|search terms)[*_ \t]*[:：]/i;

const chars = (s: string) => Array.from(s).length;

/** Distinct brand families named in `text` (excluding any in `exclude`). */
export function brandFamilies(text: string, exclude: Set<string> = new Set()): string[] {
  const found = new Map<string, string>();
  for (const m of text.replace(PLATFORM_RE, " ").matchAll(BRAND_RE)) {
    const family = BRAND_FAMILY[m[1]];
    if (family && !exclude.has(family) && !found.has(family)) found.set(family, m[1]);
  }
  return [...found.values()];
}

export function hasTagsBlock(text: string): boolean {
  return TAGS_RE.test(text);
}

/** A heading/phrase that introduces a functional list (supported languages, export
 *  formats, columns, integrations, templates (...)). Such lists describe what the
 *  extension does and are not keyword spam. */
const FUNCTIONAL_HEADING_RE =
  /\b(?:languages?|locales?|formats?|file types?|columns?|fields?|integrations?|templates?|units?|currenc(?:y|ies)|themes?|shortcuts?)\b/i;
const FUNCTIONAL_QUALIFIER_RE = /\b(?:supported|supports?|available|output|export(?:s|ed)?|input|import(?:s|ed)?|recogni[sz]ed|templates?)\b/i;
const TAG_HEADING_RE = /\b(?:tags?|keywords?|search terms?|regions?|locations?|countries)\b/i;

/** True when the list in `segment` (which starts at `start` in `text`) follows a
 *  functional heading: a "<label>:" prefix on the same line, "templates (" / "recognized in"
 *  just before it, or a heading line shortly above it. Tags:/Keywords:/Search terms:
 *  labels never count. */
export function followsFunctionalHeading(text: string, start: number): boolean {
  const lineStart = text.lastIndexOf("\n", start - 1) + 1;
  const before = text.slice(lineStart, start);
  const functional = (label: string) =>
    !TAG_HEADING_RE.test(label) &&
    ((FUNCTIONAL_HEADING_RE.test(label) && (FUNCTIONAL_QUALIFIER_RE.test(label) || /:\s*$/.test(label.trimEnd()))) ||
      /\brecogni[sz]ed in\b/i.test(label));
  // same line: "Supported languages: a, b, c" or "templates (a, b, c)"
  const colon = before.lastIndexOf(":");
  if (colon >= 0 && functional(before.slice(0, colon + 1))) return true;
  const paren = before.lastIndexOf("(");
  if (paren >= 0 && /\b(?:templates?|columns?|fields?)\s*$/i.test(before.slice(0, paren))) return true;
  if (/\brecogni[sz]ed in\s*$/i.test(before)) return true;
  if (before.trim()) return false;
  // previous non-empty lines (up to 3), stopping at another list
  const prev = text.slice(0, lineStart).split("\n").map((l) => l.trim()).filter(Boolean).slice(-3).reverse();
  for (const line of prev) {
    if (TAG_HEADING_RE.test(line) && /:\s*$/.test(line)) return false;
    if (line.split(/\s*(?:,|\/|\||•|·)\s*/).length >= TERM_RUN_THRESHOLD) return false;
    if (functional(line)) return true;
    if (!/^[-*•✓]\s*/.test(line)) return false;
  }
  return false;
}

/** Longest bare run of short separated terms on one line/sentence, or [] if under the threshold.
 *  Runs that follow a functional heading are skipped (META004 calibration, v0.12.0). */
export function termRun(text: string): string[] {
  let best: string[] = [];
  const sep = /[\n.!?;:()]/g;
  let segStart = 0;
  const segments: [string, number][] = [];
  let mm: RegExpExecArray | null;
  while ((mm = sep.exec(text)) !== null) {
    segments.push([text.slice(segStart, mm.index), segStart]);
    segStart = mm.index + 1;
  }
  segments.push([text.slice(segStart), segStart]);
  for (const [segment, start] of segments) {
    const items = segment
      .split(/\s*(?:,|\/|\||•|·)\s*/)
      .map((x) => x.trim().replace(/^(and|or|&)\s+/i, ""))
      .filter(Boolean);
    if (items.length < TERM_RUN_THRESHOLD) continue;
    if (items.every((x) => x.split(/\s+/).length <= 3 && x.length <= 30) && items.length > best.length) {
      if (followsFunctionalHeading(text, start + (segment.length - segment.trimStart().length))) continue;
      best = items;
    }
  }
  return best;
}

function defaultLocale(model: ExtensionModel): LocaleMessages | undefined {
  const dl = (model.manifest as any).default_locale;
  return typeof dl === "string" ? model.locales.find((l) => l.locale === dl) : undefined;
}

/** Resolve __MSG_key__ placeholders against one locale; undefined if any key is unresolved. */
function resolveIn(value: string, loc: LocaleMessages | undefined): string | undefined {
  if (!value.match(MSG_RE)) return value;
  if (!loc?.messages) return undefined;
  let missing = false;
  const out = value.replace(MSG_RE, (_m, key: string) => {
    const msg = loc.messages![key.toLowerCase()];
    if (msg === undefined) { missing = true; return ""; }
    return msg;
  });
  return missing ? undefined : out;
}

const listLocales = (ls: string[]) => (ls.length <= 5 ? ls.join(", ") : `${ls.slice(0, 5).join(", ")} and ${ls.length - 5} more`);

export function meta002(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  const fields: [("name" | "description"), number][] = [["name", NAME_LIMIT], ["description", DESCRIPTION_LIMIT]];
  for (const [field, limit] of fields) {
    const value = (model.manifest as any)[field];
    if (typeof value !== "string") continue;
    const fixHint = field === "name"
      ? `Shorten "name" to ${limit} characters or fewer (use "short_name" for a compact label; keep the long pitch for the store listing).`
      : `Shorten "description" to ${limit} characters or fewer: one plain-text sentence about what the extension does. Longer copy belongs in the store listing's detailed description.`;
    if (!value.match(MSG_RE)) {
      const n = chars(value);
      if (n > limit) {
        out.push({
          ruleId: "META002",
          severity: "fix",
          confidence: "high",
          title: `Manifest ${field} is longer than ${limit} characters`,
          message: `"${field}" is ${n} characters; the manifest limit is ${limit}. The Chrome Web Store can refuse the upload or cut the text off.`,
          file: "manifest.json",
          line: findLine(model.manifestRaw, `"${field}"`),
          fixHint,
        });
      }
      continue;
    }
    const key = [...value.matchAll(MSG_RE)][0][1];
    const dl = defaultLocale(model);
    const over: { locale: string; n: number; loc: LocaleMessages }[] = [];
    for (const loc of model.locales) {
      const resolved = resolveIn(value, loc);
      if (resolved === undefined) continue;
      const n = chars(resolved);
      if (n > limit) over.push({ locale: loc.locale, n, loc });
    }
    const defaultOver = dl ? over.find((o) => o.loc === dl) : undefined;
    const others = over.filter((o) => o !== defaultOver);
    if (defaultOver) {
      out.push({
        ruleId: "META002",
        severity: "fix",
        confidence: "high",
        title: `Manifest ${field} is longer than ${limit} characters`,
        message: `"${field}" (${value}) is ${defaultOver.n} characters in the default locale (${defaultOver.locale}); the manifest limit is ${limit}. The Chrome Web Store can refuse the upload or cut the text off.${others.length ? ` ${others.length} other locale${others.length === 1 ? " is" : "s are"} over the limit too.` : ""}`,
        file: defaultOver.loc.relPath,
        line: findLine(defaultOver.loc.content, `"${key}"`),
        fixHint,
      });
    } else if (others.length) {
      out.push({
        ruleId: "META002",
        severity: "info",
        confidence: "medium",
        title: `Translated ${field} is longer than ${limit} characters`,
        message: `"${field}" (${value}) is over ${limit} characters in ${others.length} non-default locale${others.length === 1 ? "" : "s"}: ${listLocales(others.map((o) => `${o.locale} (${o.n})`))}. Published extensions ship like this, but the store may cut the text off in those languages.`,
        file: others[0].loc.relPath,
        line: findLine(others[0].loc.content, `"${key}"`),
        fixHint,
      });
    }
  }
  return out;
}

interface TextSource {
  label: string;
  text: string;
  file?: string;
  line?: number;
  excludeOwnName: boolean;
}

export function meta004(model: ExtensionModel): Finding[] {
  const m = model.manifest as any;
  const loc = defaultLocale(model) ?? (model.locales.length === 1 ? model.locales[0] : undefined);
  const resolvedName = typeof m.name === "string" ? resolveIn(m.name, loc) : undefined;
  const sources: TextSource[] = [];
  const add = (field: "name" | "description") => {
    const raw = m[field];
    if (typeof raw !== "string") return;
    const text = resolveIn(raw, loc);
    if (!text) return;
    const fromLocale = raw.match(MSG_RE) && loc;
    const key = fromLocale ? [...raw.matchAll(MSG_RE)][0][1] : undefined;
    sources.push({
      label: `the manifest ${field}${fromLocale ? ` (${loc!.locale})` : ""}`,
      text,
      file: fromLocale ? loc!.relPath : "manifest.json",
      line: fromLocale ? findLine(loc!.content, `"${key}"`) : findLine(model.manifestRaw, `"${field}"`),
      excludeOwnName: field === "description",
    });
  };
  add("name");
  add("description");
  if (model.listing) sources.push({ label: `the store listing text (--listing ${model.listing.name})`, text: model.listing.text, excludeOwnName: true });

  const ownBrands = new Set(resolvedName ? brandFamilies(resolvedName).map((b) => BRAND_FAMILY[b]) : []);
  const out: Finding[] = [];
  for (const src of sources) {
    const reasons: string[] = [];
    if (hasTagsBlock(src.text)) reasons.push("it contains a Tags:/Keywords: block");
    const brands = brandFamilies(src.text, src.excludeOwnName ? ownBrands : new Set());
    if (brands.length >= BRAND_THRESHOLD) reasons.push(`it names ${brands.length} third-party products (${brands.slice(0, 8).join(", ")}${brands.length > 8 ? ", ..." : ""})`);
    const where = { ...(src.file ? { file: src.file } : {}), ...(src.line ? { line: src.line } : {}) };
    if (reasons.length) {
      out.push({
        ruleId: "META004",
        severity: "fix",
        confidence: "medium",
        title: "Listing text looks like keyword spam",
        message: `In ${src.label}, ${reasons.join(" and ")}. Lists of keywords or of other products' names are what the Chrome Web Store rejects as keyword spam (Yellow Argon), even when every name is accurate.`,
        chromeViolationId: "Yellow Argon",
        ...where,
        fixHint:
          "Describe what the extension does in sentences. Replace lists of product names with a category (\"your AI assistant or issue tracker\") and name a third-party product only where it is the extension's main subject. Remove Tags:/Keywords: lines entirely.",
      });
      continue;
    }
    const run = termRun(src.text);
    if (run.length) {
      out.push({
        ruleId: "META004",
        severity: "info",
        confidence: "low",
        title: "Listing text has a bare list of terms",
        message: `In ${src.label}, one line is a bare list of ${run.length} terms ("${run.slice(0, 4).join(", ")}, ..."). A Yellow Argon (keyword spam) removal was reported for a list like this; it is fine if the line reads as a sentence about a feature.`,
        chromeViolationId: "Yellow Argon",
        ...where,
        fixHint: "Turn the list into a sentence (\"Converts between metric and imperial units for length, weight and temperature\") or cut it to the few items that matter.",
      });
    }
  }
  return out;
}

export const listingRules = [meta002, meta004];
