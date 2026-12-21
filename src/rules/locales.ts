import type { ExtensionModel, Finding, LocaleCatalog } from "../engine/model.js";
import { findLine } from "../engine/source-lines.js";
import { checkCatalog, parseMessagesJson, PREDEFINED_MANIFEST_MESSAGES, CHROME_LOCALE_SET } from "../engine/locales.js";

// FUNC003 — _locales / default_locale / __MSG_ integrity.
//
// Chrome refuses to load an extension whose localization is broken. Every reject
// below was checked against Chrome 156 loading the extension unpacked
// (Extensions.loadUnpacked) and against Chromium's extension_l10n_util /
// message_bundle sources:
//   reject  _locales/ exists but manifest has no (string) default_locale
//   reject  default_locale is a string that is not a supported Chrome locale name written
//           exactly ("english", "EN", "pt-BR", "pt_br")
//   reject  default_locale is set but there is no _locales/ directory
//   reject  default_locale is set but _locales/<default_locale>/messages.json is missing
//   reject  a messages.json Chrome reads is not valid JSON (comments and a UTF-8 BOM are
//           accepted by Chrome, and so are \xHH escapes; trailing commas are not), is not
//           an object, or has an entry Chrome rejects (no "message" string, invalid key,
//           reserved @@ key, invalid placeholders)
//   reject  a localized manifest field uses __MSG_key__ that the default locale does not
//           define (keys are case-insensitive; @@ui_locale and the @@bidi_* messages are
//           predefined)
//   fix     _locales/<default_locale>/messages.json or the default locale folder differs
//           only by letter case, or messages.json differs only by case: Chrome on a
//           case-sensitive file system (Linux, the Chrome Web Store) does not find it,
//           but a case-insensitive one (macOS/Windows) does
//   info    a non-default locale lacks keys the default locale defines (Chrome falls
//           back to the default locale), a locale folder Chrome ignores (unsupported or
//           differently spelled names such as "pt-BR" or "DE") has no messages.json or a
//           broken one, and other problems that do not stop Chrome loading
//
// Chrome only reads _locales/<name>/ when <name> is a supported locale written exactly
// as Chromium's legacy ICU name; it ignores the others, so a broken messages.json there
// does not stop it loading. Those are reported as info, not reject.

/** Scan text the way Chrome's MessageBundle::ReplaceVariables does: find "__MSG_",
 *  then the next "__"; the name between them is a message reference only if it is
 *  non-empty and uses just [A-Za-z0-9_@]. Returns the names as written. */
export function messageRefs(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  for (;;) {
    const beg = text.indexOf("__MSG_", i);
    if (beg < 0) return out;
    const start = beg + 6;
    if (start >= text.length) return out;
    const end = text.indexOf("__", start);
    if (end < 0) return out;
    const name = text.slice(start, end);
    if (name.length > 0 && /^[A-Za-z0-9_@]+$/.test(name)) out.push(name);
    i = end + 2;
  }
}

interface Ref { field: string; value: string }

/** Manifest string fields Chrome localizes (extension_l10n_util::LocalizeManifest). */
function localizedFields(m: any): Ref[] {
  const out: Ref[] = [];
  const add = (field: string, v: unknown) => { if (typeof v === "string") out.push({ field, value: v }); };
  add("name", m.name);
  add("short_name", m.short_name);
  add("description", m.description);
  for (const a of ["action", "browser_action", "page_action"]) add(`${a}.default_title`, m[a]?.default_title);
  add("omnibox.keyword", m.omnibox?.keyword);
  if (Array.isArray(m.file_browser_handlers)) m.file_browser_handlers.forEach((h: any, i: number) => add(`file_browser_handlers[${i}].default_title`, h?.default_title));
  if (Array.isArray(m.input_components)) m.input_components.forEach((c: any, i: number) => { add(`input_components[${i}].name`, c?.name); add(`input_components[${i}].description`, c?.description); });
  add("app.launch.local_path", m.app?.launch?.local_path);
  add("app.launch.web_url", m.app?.launch?.web_url);
  if (m.commands && typeof m.commands === "object" && !Array.isArray(m.commands)) {
    for (const [k, v] of Object.entries<any>(m.commands)) add(`commands.${k}.description`, v?.description);
  }
  const sp = m.chrome_settings_overrides?.search_provider;
  if (sp && typeof sp === "object" && !Array.isArray(sp)) {
    for (const [k, v] of Object.entries<any>(sp)) {
      if (k === "alternate_urls" && Array.isArray(v)) v.forEach((u, i) => add(`chrome_settings_overrides.search_provider.alternate_urls[${i}]`, u));
      else add(`chrome_settings_overrides.search_provider.${k}`, v);
    }
  }
  add("chrome_settings_overrides.homepage", m.chrome_settings_overrides?.homepage);
  const st = m.chrome_settings_overrides?.startup_pages;
  if (Array.isArray(st)) st.forEach((u, i) => add(`chrome_settings_overrides.startup_pages[${i}]`, u));
  return out;
}

function finding(severity: Finding["severity"], title: string, message: string, extra: Partial<Finding> = {}): Finding {
  return {
    ruleId: "FUNC003",
    severity,
    confidence: severity === "info" ? "medium" : "high",
    title,
    message,
    chromeViolationId: "Yellow Magnesium",
    ...extra,
  };
}

const list = (xs: string[], max = 6) => (xs.length <= max ? xs.join(", ") : `${xs.slice(0, max).join(", ")} and ${xs.length - max} more`);

/** Parse + validate one messages.json. */
function inspect(c: LocaleCatalog): { ok: true; keys: Set<string> } | { ok: false; error: string; certain: boolean } {
  if (c.utf16) return { ok: false, error: "it is UTF-16 encoded; Chrome reads messages.json as UTF-8", certain: true };
  const p = parseMessagesJson(c.content ?? "");
  if (!p.ok) return { ok: false, error: `it is not valid JSON (${p.error.replace(/ in JSON at position \d+.*$/, "")})`, certain: true };
  const chk = checkCatalog(p.value);
  if (chk.status === "invalid") return { ok: false, error: chk.error, certain: chk.certain };
  return { ok: true, keys: new Set(Object.keys(chk.entries)) };
}

function localesIntegrity(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  const m = model.manifest as any;
  const tree = model.localeTree;
  const dlRaw = m.default_locale;
  const hasDefault = typeof dlRaw === "string" && dlRaw.length > 0;
  const dlLine = findLine(model.manifestRaw, '"default_locale"');

  if (tree.localesDir === "absent" && !hasDefault && dlRaw === undefined) return out;

  // _locales exists but is a file, or is named with different case ("_Locales").
  if (tree.localesDir === "other") {
    if (tree.localesDirCaseVariant) {
      out.push(finding("reject", `"${tree.localesDirCaseVariant}" is not the _locales directory`,
        `The package has "${tree.localesDirCaseVariant}". Chrome reserves names starting with "_" and refuses to load an extension with a "_Locales" entry.`,
        { file: tree.localesDirCaseVariant, fixHint: 'Name the folder "_locales" (lower case).' }));
    } else {
      out.push(finding("reject", "_locales is not a directory",
        `"_locales" exists but is not a directory.${hasDefault ? "" : " Chrome reports: Localization used, but default_locale wasn't specified in the manifest."}`,
        { file: "_locales", fixHint: 'Remove the "_locales" file, or replace it with a _locales/<locale>/messages.json tree and set "default_locale".' }));
    }
    return out;
  }

  const dirs = tree.locales.filter((c) => c.isDirectory);

  // default_locale set to a name that is not a Chrome locale written exactly as
  // Chromium's legacy ICU name ("english", "EN", "pt-BR", "pt_br"): Chrome treats it
  // as no default_locale and refuses to load the extension.
  if (hasDefault && !CHROME_LOCALE_SET.has(dlRaw as string)) {
    const dlBad = dlRaw as string;
    out.push(finding("reject", `default_locale "${dlBad}" is not a Chrome locale name`,
      `manifest.json sets "default_locale": "${dlBad}", which is not a locale name Chrome supports, written as Chrome writes it (e.g. "en" or "pt_BR", not "EN" or "pt-BR"). Chrome treats this as no default_locale and refuses to load the extension: "Localization used, but default_locale wasn't specified in the manifest."`,
      { file: "manifest.json", ...(dlLine ? { line: dlLine } : {}), fixHint: 'Use a Chrome locale name in its exact form, e.g. "en", "en_US" or "pt_BR", and name the _locales/ folder the same way.' }));
    return out;
  }

  // _locales/ present but no default_locale.
  if (tree.localesDir === "dir" && !hasDefault) {
    out.push(finding("reject", "_locales exists but default_locale is missing",
      `The package has a _locales directory${dlRaw !== undefined ? ` and "default_locale" is ${JSON.stringify(dlRaw)}, not a locale name` : ', but manifest.json has no "default_locale"'}. Chrome refuses to load it: "Localization used, but default_locale wasn't specified in the manifest."`,
      { file: "manifest.json", ...(dlLine ? { line: dlLine } : {}), fixHint: 'Add "default_locale" naming the _locales subfolder with your default language, e.g. "default_locale": "en".' }));
    return out;
  }

  if (!hasDefault) return out; // default_locale present but _locales absent is handled below
  const dl = dlRaw as string;

  if (tree.localesDir === "absent") {
    out.push(finding("reject", "default_locale is set but _locales is missing",
      `manifest.json sets "default_locale": "${dl}", but the package has no _locales directory. Chrome refuses to load it: "Default locale was specified, but _locales subtree is missing."`,
      { file: "manifest.json", ...(dlLine ? { line: dlLine } : {}), fixHint: `Add _locales/${dl}/messages.json, or remove "default_locale" if the extension is not localized.` }));
    return out;
  }

  // default locale folder
  let def = dirs.find((c) => c.name === dl);
  if (!def) {
    const ci = dirs.find((c) => c.name.toLowerCase() === dl.toLowerCase());
    if (ci) {
      out.push(finding("fix", `Default locale folder "${ci.name}" differs in case from default_locale "${dl}"`,
        `manifest.json sets "default_locale": "${dl}" but the folder is _locales/${ci.name}/. Chrome looks up the folder by the exact name on case-sensitive file systems (Linux, including the Chrome Web Store) and then refuses to load the extension.`,
        { file: ci.relPath, ...(dlLine ? { line: dlLine } : {}), fixHint: `Rename _locales/${ci.name}/ to _locales/${dl}/ (Chrome's locale names look like "en" or "pt_BR").` }));
      def = ci;
    } else {
      out.push(finding("reject", `Default locale folder _locales/${dl}/ is missing`,
        `manifest.json sets "default_locale": "${dl}", but there is no _locales/${dl}/ folder${dirs.length ? ` (found: ${list(dirs.map((d) => d.name))})` : ""}. Chrome refuses to load the extension.`,
        { file: "manifest.json", ...(dlLine ? { line: dlLine } : {}), fixHint: `Add _locales/${dl}/messages.json, or set "default_locale" to an existing locale folder.` }));
      return out;
    }
  }

  let defaultKeys: Set<string> | undefined;
  let defaultBroken = false;
  if (def.messages === "file") {
    const r = inspect(def);
    if (r.ok) defaultKeys = r.keys;
    else {
      defaultBroken = true;
      out.push(finding(r.certain ? "reject" : "fix", `Default locale file ${def.relPath}/messages.json is invalid`,
        `${def.relPath}/messages.json: ${r.error}. Chrome refuses to load an extension whose default messages.json it cannot read.`,
        { file: `${def.relPath}/messages.json`, fixHint: "Fix the JSON (strict JSON, // and /* */ comments allowed) and give every key an object with a \"message\" string." }));
    }
  } else if (def.messages === "case-mismatch") {
    defaultBroken = true;
    out.push(finding("fix", `Default locale messages file is named "${def.messagesCaseVariant}"`,
      `${def.relPath}/ has "${def.messagesCaseVariant}" instead of "messages.json". Chrome looks for exactly "messages.json"; on case-sensitive file systems (Linux, including the Chrome Web Store) it reports "Catalog file is missing for locale ${dl}."`,
      { file: def.relPath, fixHint: `Rename ${def.relPath}/${def.messagesCaseVariant} to messages.json.` }));
  } else {
    defaultBroken = true;
    out.push(finding("reject", `Default locale file _locales/${dl}/messages.json is missing`,
      `${def.relPath}/ has no messages.json${def.messages === "not-file" ? " file (messages.json is not a regular file)" : ""}. Chrome refuses to load the extension: "Catalog file is missing for locale ${dl}."`,
      { file: def.relPath, fixHint: `Add ${def.relPath}/messages.json with your default-language strings.` }));
  }

  // __MSG_ references in localized manifest fields
  if (defaultKeys && !defaultBroken) {
    const missing = new Map<string, string[]>();
    for (const ref of localizedFields(m)) {
      for (const name of messageRefs(ref.value)) {
        const key = name.toLowerCase();
        if (defaultKeys.has(key) || PREDEFINED_MANIFEST_MESSAGES.has(key)) continue;
        if (!missing.has(name)) missing.set(name, []);
        missing.get(name)!.push(ref.field);
      }
    }
    for (const [key, fields] of missing) {
      out.push(finding("reject", `__MSG_${key}__ is not defined in the default locale`,
        `${fields.map((f) => `"${f}"`).join(", ")} uses __MSG_${key}__, but ${def.relPath}/messages.json has no "${key}" message. Chrome refuses to load the extension: "Variable __MSG_${key}__ used but not defined."`,
        { file: "manifest.json", ...(findLine(model.manifestRaw, `__MSG_${key}__`) ? { line: findLine(model.manifestRaw, `__MSG_${key}__`) } : {}),
          fixHint: `Add "${key}": { "message": "..." } to ${def.relPath}/messages.json, or fix the placeholder name (keys are case-insensitive).` }));
    }
  }

  // non-default locales
  const missingKeys: { locale: string; keys: string[] }[] = [];
  for (const c of dirs) {
    if (c === def) continue;
    const file = `${c.relPath}/messages.json`;
    if (!c.chromeReads) {
      // Chrome ignores folders that are not supported locale names, so nothing here blocks loading.
      if (c.name.startsWith(".")) continue;
      if (c.messages !== "file") {
        out.push(finding("info", `Locale folder _locales/${c.name}/ has no messages.json`,
          `${c.relPath}/ has no messages.json. Chrome ignores locale folders that are not supported locale names (such as "${c.name}"), so this does not stop it loading, but the folder is unused.`,
          { file: c.relPath, fixHint: "Remove the folder, or name it as a Chrome locale (e.g. pt_BR instead of pt-BR)." }));
        continue;
      }
      const r = inspect(c);
      if (!r.ok) {
        out.push(finding("info", `${file} is invalid`,
          `${file}: ${r.error}. Chrome ignores locale folders that are not supported locale names (such as "${c.name}"), so this does not stop it loading, but that translation is never used.`,
          { file, fixHint: "If this translation should be used, name the folder as a Chrome locale (e.g. pt_BR instead of pt-BR) and fix the file." }));
      }
      continue;
    }
    if (c.messages !== "file") {
      if (c.messages === "case-mismatch") {
        out.push(finding("fix", `${c.relPath}/ has "${c.messagesCaseVariant}" instead of messages.json`,
          `${c.relPath}/ has "${c.messagesCaseVariant}". Chrome looks for exactly "messages.json"; on case-sensitive file systems it reports "Messages file is missing for locale".`,
          { file: c.relPath, fixHint: `Rename it to messages.json.` }));
      } else {
        out.push(finding("reject", `Locale file ${file} is missing`,
          `${c.relPath}/ has no messages.json${c.messages === "not-file" ? " file (messages.json is not a regular file)" : ""}. Chrome refuses to load the extension: "Messages file is missing for locale."`,
          { file: c.relPath, fixHint: `Add ${file}, or remove the empty _locales/${c.name}/ folder.` }));
      }
      continue;
    }
    const r = inspect(c);
    if (!r.ok) {
      out.push(finding(r.certain ? "reject" : "fix", `${file} is invalid`,
        `${file}: ${r.error}. Chrome checks every locale it supports when loading an unpacked extension or packing a CRX, and refuses the extension when one is broken.`,
        { file, fixHint: "Fix the JSON (strict JSON, // and /* */ comments allowed) and give every key an object with a \"message\" string." }));
      continue;
    }
    if (defaultKeys) {
      const miss = [...defaultKeys].filter((k) => !r.keys.has(k));
      if (miss.length) missingKeys.push({ locale: c.name, keys: miss });
    }
  }
  // files directly inside _locales/ are ignored by Chrome; nothing to report.

  if (missingKeys.length) {
    const total = missingKeys.reduce((n, x) => n + x.keys.length, 0);
    out.push(finding("info", "Some locales are missing messages from the default locale",
      `${missingKeys.length} non-default locale${missingKeys.length === 1 ? "" : "s"} lack${missingKeys.length === 1 ? "s" : ""} messages defined in _locales/${dl}/messages.json (${total} missing in total): ${list(missingKeys.map((x) => `${x.locale} (${x.keys.length}: ${list(x.keys, 3)})`), 5)}. Chrome falls back to the default locale for missing messages, so the extension loads, but those users see the default language for these strings.`,
      { file: `_locales/${missingKeys[0].locale}/messages.json`, fixHint: "Add the missing keys to those translations, or leave them if showing the default language there is acceptable." }));
  }
  return out;
}

// FUNC003 follow-up (v0.13.0): __MSG_ placeholders in manifest fields that Chrome
// does NOT localize. Chrome only substitutes placeholders in the fields listed in
// extension_l10n_util::LocalizeManifest (name, description, titles, ...). In
// content_scripts matches / exclude_matches, storage.managed_schema and
// theme.images the text "__MSG_key__" is used literally, so Chrome fails to load
// the extension whether or not the key is defined (checked with Chrome 156:
// "Invalid value for 'content_scripts[0].matches[0]': Missing scheme separator.",
// "File does not exist: .../__MSG_nope__.json", "Could not load '__MSG_nope__.png'
// for theme.", for both defined and undefined keys).
function unlocalizedPlaceholders(model: ExtensionModel): Finding[] {
  const m = model.manifest as any;
  const refs: Ref[] = [];
  const add = (field: string, v: unknown) => { if (typeof v === "string" && messageRefs(v).length) refs.push({ field, value: v }); };
  if (Array.isArray(m.content_scripts)) {
    m.content_scripts.forEach((cs: any, i: number) => {
      for (const k of ["matches", "exclude_matches"]) {
        if (Array.isArray(cs?.[k])) cs[k].forEach((p: unknown, j: number) => add(`content_scripts[${i}].${k}[${j}]`, p));
      }
    });
  }
  add("storage.managed_schema", m.storage?.managed_schema);
  if (m.theme?.images && typeof m.theme.images === "object" && !Array.isArray(m.theme.images)) {
    for (const [k, v] of Object.entries(m.theme.images)) add(`theme.images.${k}`, v);
  }
  const whereIs = (field: string) =>
    field.startsWith("content_scripts") ? "content script match patterns"
    : field === "storage.managed_schema" ? "the managed storage schema file path"
    : "theme image file paths";
  return refs.map(({ field, value }) => {
    const key = messageRefs(value)[0];
    const ln = findLine(model.manifestRaw, value);
    return finding("reject", `${field} uses the __MSG_${key}__ placeholder, which Chrome does not substitute there`,
      `"${field}" is "${value}". Chrome only replaces __MSG_ placeholders in localized text fields (name, description, titles, ...), not in ${whereIs(field)}, so it uses the literal text "__MSG_${key}__" there, whether or not "${key}" is defined, and refuses to load the extension.`,
      { file: "manifest.json", ...(ln ? { line: ln } : {}), fixHint: `Write the real value in "${field}" instead of a __MSG_ placeholder.` });
  });
}

const localesIntegrityBase = localesIntegrity;
export const localeRules = [(model: ExtensionModel) => [...localesIntegrityBase(model), ...unlocalizedPlaceholders(model)]];
