import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { LocaleCatalog, LocaleEntry, LocaleMessages, LocaleTree } from "./model.js";
import { stripBom } from "./source-lines.js";
import { CHROME_LOCALES } from "../data/chrome-locales.js";

/** Strip line (//) and block comments outside JSON strings (Chrome tolerates them in messages.json). */
export function stripJsonComments(src: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      out += c;
      if (c === "\\") { out += src[++i] ?? ""; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && src[i + 1] === "*") { const end = src.indexOf("*/", i + 2); i = end < 0 ? src.length : end + 1; continue; }
    out += c;
  }
  return out;
}

/** Rewrite \xHH escapes inside JSON strings as \u00HH. Chrome's JSON reader
 *  accepts \xHH in messages.json (verified on Chrome 156); JSON.parse does not. */
export function rewriteHexEscapes(src: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (!inStr) { if (c === '"') inStr = true; out += c; continue; }
    if (c === '"') { inStr = false; out += c; continue; }
    if (c === "\\") {
      const n = src[i + 1];
      if (n === "x" && /^[0-9a-fA-F]{2}$/.test(src.slice(i + 2, i + 4))) {
        out += "\\u00" + src.slice(i + 2, i + 4);
        i += 3;
        continue;
      }
      out += c + (n ?? "");
      i++;
      continue;
    }
    out += c;
  }
  return out;
}

/** Parse a messages.json the way Chrome does: BOM and comments allowed, \xHH
 *  escapes allowed. Returns the value and whether it is an object. */
export function parseMessagesJson(content: string): { ok: true; value: unknown } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(rewriteHexEscapes(stripJsonComments(content))) };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

/** Read every _locales/<locale>/messages.json in the package. Missing or invalid
 *  files never throw; invalid JSON yields messages: null. */
export function loadLocales(rootDir: string): LocaleMessages[] {
  const dir = join(rootDir, "_locales");
  const out: LocaleMessages[] = [];
  try {
    if (!existsSync(dir) || !statSync(dir).isDirectory()) return out;
    for (const locale of readdirSync(dir).sort()) {
      const rel = `_locales/${locale}/messages.json`;
      const abs = join(rootDir, rel);
      try {
        if (!existsSync(abs) || !statSync(abs).isFile()) continue;
        const content = stripBom(readFileSync(abs, "utf8"));
        let messages: Record<string, string> | null = null;
        try {
          const parsed = JSON.parse(stripJsonComments(content));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            messages = Object.create(null) as Record<string, string>;
            for (const [k, v] of Object.entries(parsed)) {
              const msg = (v as any)?.message;
              if (typeof msg === "string") messages[k.toLowerCase()] = msg;
            }
          }
        } catch {
          messages = null;
        }
        out.push({ locale, relPath: rel, content, messages });
      } catch {
        continue;
      }
    }
  } catch {
    return out;
  }
  return out;
}

const isDir = (p: string) => { try { return statSync(p).isDirectory(); } catch { return false; } };
const isFile = (p: string) => { try { return statSync(p).isFile(); } catch { return false; } };

const NAME_RE = /^[A-Za-z0-9_@]+$/;
const RESERVED = new Set(["@@ui_locale", "@@bidi_dir", "@@bidi_reversed_dir", "@@bidi_start_edge", "@@bidi_end_edge"]);

/** Predefined messages Chrome always defines for manifest localization
 *  (@@extension_id is not available in manifest files). */
export const PREDEFINED_MANIFEST_MESSAGES = new Set(["@@ui_locale", "@@bidi_dir", "@@bidi_reversed_dir", "@@bidi_start_edge", "@@bidi_end_edge"]);

export type CatalogCheck =
  | { status: "ok"; entries: Record<string, LocaleEntry> }
  | { status: "invalid"; error: string; certain: boolean };

/** Validate a parsed messages.json the way Chrome's MessageBundle does.
 *  `certain: false` marks problems Chrome rejects in a way this check does not
 *  fully model (placeholder substitution), so callers report those softly. */
export function checkCatalog(value: unknown): CatalogCheck {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { status: "invalid", error: "the top level is not a JSON object", certain: true };
  }
  const entries: Record<string, LocaleEntry> = Object.create(null);
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    const lower = key.toLowerCase();
    if (!NAME_RE.test(key)) {
      return { status: "invalid", error: `the key "${key}" is invalid (only ASCII letters, digits, "_" and "@" are allowed)`, certain: true };
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) {
      return { status: "invalid", error: `"${key}" is not a valid tree (expected an object with a "message")`, certain: true };
    }
    const msg = (v as any).message;
    if (typeof msg !== "string") {
      return { status: "invalid", error: `there is no "message" string for key "${key}"`, certain: true };
    }
    if (RESERVED.has(lower)) {
      return { status: "invalid", error: `reserved key "${key}" found in message catalog`, certain: true };
    }
    const ph = (v as any).placeholders;
    if (ph !== undefined) {
      if (!ph || typeof ph !== "object" || Array.isArray(ph)) {
        return { status: "invalid", error: `"placeholders" for key "${key}" is not an object`, certain: true };
      }
      for (const [pk, pv] of Object.entries(ph as Record<string, unknown>)) {
        if (!NAME_RE.test(pk) || !pv || typeof pv !== "object" || Array.isArray(pv) || typeof (pv as any).content !== "string") {
          return { status: "invalid", error: `placeholder "${pk}" for key "${key}" is invalid`, certain: true };
        }
      }
    }
    entries[lower] = { message: msg };
  }
  return { status: "ok", entries };
}

export const CHROME_LOCALE_SET: ReadonlySet<string> = new Set(CHROME_LOCALES);

/** True when Chrome reads _locales/<name>/: the name is a supported locale in
 *  Chromium's legacy ICU form (e.g. "de", "pt_BR", "es_419"). Other names, such as
 *  "pt-BR", "DE" or "sh", are ignored by Chrome. Names starting with "." (".svn")
 *  are skipped too. */
export function isChromeLocaleDir(name: string): boolean {
  return !name.startsWith(".") && CHROME_LOCALE_SET.has(name);
}

/** Inventory of the _locales tree for FUNC003. Never throws. */
export function loadLocaleTree(rootDir: string): LocaleTree {
  const tree: LocaleTree = { localesDir: "absent", locales: [] };
  try {
    let top: import("node:fs").Dirent[] = [];
    try { top = readdirSync(rootDir, { withFileTypes: true }); } catch { return tree; }
    const loc = top.find((e) => e.name === "_locales");
    if (loc) {
      tree.localesDir = isDir(join(rootDir, "_locales")) ? "dir" : "other";
    } else {
      const ci = top.find((e) => e.name.toLowerCase() === "_locales");
      if (ci) { tree.localesDir = "other"; tree.localesDirCaseVariant = ci.name; }
    }
    if (tree.localesDir !== "dir") return tree;
    const dir = join(rootDir, "_locales");
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const p = join(dir, e.name);
      const entry: LocaleCatalog = {
        name: e.name,
        relPath: `_locales/${e.name}`,
        isDirectory: isDir(p),
        chromeReads: isChromeLocaleDir(e.name),
        messages: "missing",
      };
      if (entry.isDirectory) {
        const kids = readdirSync(p);
        if (kids.includes("messages.json")) {
          const mp = join(p, "messages.json");
          if (isFile(mp)) {
            entry.messages = "file";
            try {
              const buf = readFileSync(mp);
              entry.bom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
              entry.utf16 = buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff));
              entry.content = stripBom(buf.toString("utf8"));
            } catch {
              entry.messages = "unreadable";
            }
          } else {
            entry.messages = "not-file";
          }
        } else {
          const ci = kids.find((k) => k.toLowerCase() === "messages.json");
          if (ci) { entry.messages = "case-mismatch"; entry.messagesCaseVariant = ci; }
        }
      }
      tree.locales.push(entry);
    }
  } catch {
    // keep whatever was collected
  }
  return tree;
}
