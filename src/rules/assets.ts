import { existsSync, readdirSync, statSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";
import type { ExtensionModel, Finding } from "../engine/model.js";
import { findLine } from "../engine/source-lines.js";
import { isWithinRoot, refToRelPath } from "../engine/file-discovery.js";
import { readImageInfo, type ImageInfo } from "../engine/image-size.js";

// Listing assets (the "META" family), added in v0.13.0. Every finding here is
// `info` or `fix`, never `reject`: listing assets do not make an extension fail to
// load, and 161 of the 312 corpus manifests declare no icons at all.
//  META001 — the 128x128 store icon. "You must provide a 128x128-pixel extension
//            icon image in the ZIP file of your extension", in PNG format
//            (https://developer.chrome.com/docs/webstore/images). `fix` when icons
//            are declared but there is no "128" entry, or the "128" image is not a
//            PNG or is not 128x128. `info` when no icons are declared at all.
//  META003 — other declared icon sizes: the image declared for a size should be
//            that many pixels square. `info`.
//  META005 — manifest `version`: 1 to 4 dot-separated integers, each 0-65535, no
//            leading zeros, not all zero. `fix` when invalid (Chrome refuses to
//            load it). With --previous-version <v[,v...]>, `fix` when the manifest
//            version is not strictly greater than every given version (the store
//            requires a higher version than the published one, and after a
//            rollback higher than every version it has seen).
//  META006 — only with --assets <dir>: screenshots must be 1280x800 or 640x400,
//            1 to 5 per locale group (each subfolder is one group); small promo
//            tile 440x280, marquee 1400x560. `fix` for a wrong size or count,
//            `fix` for a folder with no images, `info` for a screenshot with
//            transparency (the images page states no no-alpha rule), a missing
//            small promo tile, and a missing or wrongly sized marquee tile.

const line = (model: ExtensionModel, needle: string) => {
  const l = findLine(model.manifestRaw, needle);
  return l ? { line: l } : {};
};

function meta001and003(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  const m = model.manifest as any;
  const icons = m.icons;

  const iconFinding = (ruleId: string, severity: "fix" | "info", title: string, message: string, fixHint: string, needle = '"icons"'): Finding => ({
    ruleId, severity, confidence: "high", title, message, file: "manifest.json", ...line(model, needle), fixHint,
  });

  if (icons === undefined) {
    out.push(iconFinding("META001", "info", "No icons declared: the store needs a 128x128 icon",
      `manifest.json has no "icons". The Chrome Web Store requires a 128x128 PNG extension icon in the uploaded package. This is only a reminder: an icon can also be set in the Developer Dashboard.`,
      'Add "icons": { "16": "icon16.png", "48": "icon48.png", "128": "icon128.png" } with a 128x128 PNG.'));
    return out;
  }
  if (!icons || typeof icons !== "object" || Array.isArray(icons)) {
    out.push(iconFinding("META001", "fix", '"icons" is not an object of sizes',
      `manifest.json "icons" is ${JSON.stringify(icons)}, not an object mapping sizes to image paths such as { "128": "icon128.png" }.`,
      'Use "icons": { "128": "icon128.png" }.'));
    return out;
  }

  const entries = Object.entries(icons as Record<string, unknown>);
  if (!("128" in (icons as object))) {
    const sizes = entries.map(([k]) => k).filter((k) => /^\d+$/.test(k));
    out.push(iconFinding("META001", "fix", "No 128x128 icon declared",
      `"icons" declares ${sizes.length ? `only ${sizes.join(", ")}` : "no sizes"}. The Chrome Web Store requires a 128x128 PNG extension icon in the uploaded package.`,
      'Add a "128" entry pointing at a 128x128 PNG.'));
  }

  for (const [key, ref] of entries) {
    if (typeof ref !== "string" || !ref || !/^\d+$/.test(key)) continue;
    if (ref.includes("__MSG_")) continue;
    const rel = refToRelPath(ref);
    if (!isWithinRoot(model.rootDir, rel)) continue;
    const abs = join(model.rootDir, rel);
    if (!existsSync(abs)) continue; // FUNC001/FUNC002 report missing or wrong-case files
    let st; try { st = statSync(abs); } catch { continue; }
    if (!st.isFile()) continue;
    if (st.size === 0 && model.package) continue; // archive image left as a placeholder (over the size cap)
    const img = readImageInfo(abs);
    if (!img) continue;
    const is128 = key === "128";
    const ruleId = is128 ? "META001" : "META003";
    const sev: "fix" | "info" = is128 ? "fix" : "info";
    const size = Number(key);

    if (img.format === "unknown" || img.width === undefined || img.height === undefined) {
      if (is128) {
        out.push(iconFinding("META001", "fix", `The 128x128 store icon "${ref}" is not a readable PNG`,
          `"icons"."128" is "${ref}", which is not a PNG image that could be read. The store icon must be a 128x128 PNG.`,
          "Export the store icon as a 128x128 PNG.", `"${ref}"`));
      }
      continue;
    }
    if (is128 && img.format !== "png") {
      out.push(iconFinding("META001", "fix", `The 128x128 store icon "${ref}" is a ${img.format.toUpperCase()}, not a PNG`,
        `"icons"."128" is "${ref}" (${img.format.toUpperCase()}, ${img.width}x${img.height}). The Chrome Web Store requires the store icon to be in PNG format.`,
        "Export the store icon as a 128x128 PNG.", `"${ref}"`));
    }
    if (img.width !== size || img.height !== size) {
      out.push(iconFinding(ruleId, sev, `Icon "${ref}" is ${img.width}x${img.height}, not ${key}x${key}`,
        `"icons"."${key}" is "${ref}", but the image is ${img.width}x${img.height}. ${is128 ? "The store icon must be 128x128 pixels (a 96x96 artwork with 16 pixels of transparent padding on each side)." : `Chrome scales it to ${key}x${key}, which can look blurry.`}`,
        `Use a ${key}x${key} image for "icons"."${key}".`, `"${ref}"`));
    }
  }
  return out;
}

// ---- META005 -------------------------------------------------------------

/** Chrome's version grammar: 1-4 dot-separated integers 0-65535, no leading zeros. */
export function parseChromeVersion(v: unknown): number[] | null {
  if (typeof v !== "string") return null;
  const parts = v.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,4})$/.test(p)) return null;
    const n = Number(p);
    if (n > 65535) return null;
    nums.push(n);
  }
  if (nums.every((n) => n === 0)) return null;
  return nums;
}

export function compareVersions(a: number[], b: number[]): number {
  for (let i = 0; i < 4; i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

function meta005(model: ExtensionModel): Finding[] {
  const out: Finding[] = [];
  const m = model.manifest as any;
  const v = m.version;
  const parsed = parseChromeVersion(v);
  const base = { ruleId: "META005", severity: "fix" as const, confidence: "high" as const, file: "manifest.json", ...line(model, '"version"') };
  if (!parsed) {
    out.push({
      ...base,
      title: `Invalid manifest version ${JSON.stringify(v)}`,
      message: `manifest.json "version" is ${v === undefined ? "missing" : JSON.stringify(v)}. Chrome requires 1 to 4 dot-separated integers, each 0 to 65535, without leading zeros and not all zero, and refuses to load an extension whose version is invalid.`,
      fixHint: 'Use a version such as "1.0.0" (a string of 1 to 4 dot-separated integers).',
    });
    return out;
  }
  const prev = model.previousVersions ?? [];
  const notGreater = prev.filter((p) => compareVersions(parsed, parseChromeVersion(p)!) <= 0);
  if (notGreater.length) {
    out.push({
      ...base,
      title: `Version ${v} is not higher than ${notGreater.join(", ")}`,
      message: `manifest.json "version" is "${v}", which is not strictly greater than ${notGreater.map((p) => `"${p}"`).join(", ")} (--previous-version). The Chrome Web Store rejects an upload whose version is not higher than the published version, and after a rollback it must be higher than every version the store has seen.`,
      fixHint: "Increase the manifest version above every previously published version.",
    });
  }
  return out;
}

// ---- META006 -------------------------------------------------------------

const IMAGE_FILE = /\.(png|jpe?g|gif|webp)$/i;
const isShot = (i: ImageInfo) => (i.width === 1280 && i.height === 800) || (i.width === 640 && i.height === 400);
const isSmallPromo = (i: ImageInfo) => i.width === 440 && i.height === 280;
const isMarquee = (i: ImageInfo) => i.width === 1400 && i.height === 560;

interface AssetImage { rel: string; group: string; info: ImageInfo }

function collectAssets(dir: string): AssetImage[] {
  const out: AssetImage[] = [];
  const walk = (d: string, depth: number) => {
    let entries: import("node:fs").Dirent[];
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (e.name.startsWith(".")) continue;
      const p = join(d, e.name);
      if (e.isDirectory()) { if (depth < 3) walk(p, depth + 1); }
      else if (e.isFile() && IMAGE_FILE.test(e.name)) {
        const info = readImageInfo(p);
        if (!info) continue;
        const rel = relative(dir, p).split(sep).join("/");
        const group = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
        out.push({ rel, group, info });
      }
    }
  };
  walk(dir, 0);
  return out;
}

function meta006(model: ExtensionModel): Finding[] {
  const assets = model.assets;
  if (!assets) return [];
  const out: Finding[] = [];
  const label = basename(assets.dir);
  const imgs = collectAssets(assets.dir);
  const add = (severity: "fix" | "info", title: string, message: string, fixHint: string, file?: string) =>
    out.push({ ruleId: "META006", severity, confidence: "high", title, message, ...(file ? { file } : {}), fixHint });
  const dims = (i: ImageInfo) => (i.width !== undefined ? `${i.width}x${i.height}` : `${i.format === "unknown" ? "unreadable" : i.format}, size unreadable`);

  if (!imgs.length) {
    add("fix", `No images found in --assets ${label}`,
      `The --assets folder "${label}" has no PNG, JPEG, GIF or WebP images, so screenshots and promo tiles were not checked. The Chrome Web Store requires at least 1 screenshot (1280x800 or 640x400).`,
      "Put the store screenshots (and promo tiles) in the folder, with one subfolder per locale if you have localized screenshots.");
    return out;
  }

  const groups = new Map<string, AssetImage[]>();
  let smallPromo = false;
  let marquee = false;
  let wrongMarquee = false;
  for (const im of imgs) {
    const name = `${label}/${im.rel}`;
    if (isSmallPromo(im.info)) { smallPromo = true; continue; }
    if (isMarquee(im.info)) { marquee = true; continue; }
    if (im.info.width === 128 && im.info.height === 128) continue; // a store icon copy
    // A wrongly sized marquee is recognizable by its file name. Images that are
    // valid screenshots keep their existing treatment.
    if (!isShot(im.info) && basename(im.rel).toLowerCase().includes("marquee")) {
      wrongMarquee = true;
      add("info", "Marquee tile " + JSON.stringify(im.rel) + " is " + dims(im.info) + ", not 1400x560",
        JSON.stringify(name) + " is " + dims(im.info) + ". The Chrome Web Store marquee promotional image must be 1400x560 pixels. It is optional.",
        "Resize or re-export the marquee image at 1400x560, or remove the optional image.", name);
      continue;
    }
    if (!groups.has(im.group)) groups.set(im.group, []);
    groups.get(im.group)!.push(im);
    if (!isShot(im.info)) {
      add("fix", `Screenshot "${im.rel}" is ${dims(im.info)}`,
        `"${name}" is ${dims(im.info)}. Chrome Web Store screenshots must be 1280x800 or 640x400 pixels (promo tiles are 440x280 or 1400x560).`,
        "Resize or re-export the screenshot at 1280x800 (preferred) or 640x400.", name);
    } else if (im.info.alpha) {
      add("info", `Screenshot "${im.rel}" has transparency`,
        `"${name}" is a PNG with an alpha channel or transparency. The store shows screenshots on its own background, so transparent areas can look wrong; fill the whole image (full bleed).`,
        "Flatten the screenshot onto an opaque background.", name);
    }
  }

  for (const [group, list] of groups) {
    const where = group ? `in "${label}/${group}/"` : `in "${label}/"`;
    if (list.length > 5) {
      add("fix", `${list.length} screenshots ${where}`,
        `There are ${list.length} screenshot images ${where}. The Chrome Web Store allows at most 5 screenshots per listing (per locale).`,
        "Keep at most 5 screenshots per locale.");
    }
  }

  if (!groups.size) {
    add("fix", `No screenshots in --assets ${label}`,
      `The --assets folder "${label}" has images but no screenshots. The Chrome Web Store requires at least 1 screenshot (1280x800 or 640x400, at most 5).`,
      "Add at least one 1280x800 or 640x400 screenshot.");
  }

  if (!smallPromo) {
    add("info", "No 440x280 small promo tile in --assets",
      `The --assets folder "${label}" has no 440x280 small promotional image. It is optional, but extensions without one are shown after extensions that have one.`,
      "Add a 440x280 small promotional image.");
  }

  if (!marquee && !wrongMarquee) {
    add("info", "No 1400x560 marquee promo tile in --assets",
      "The --assets folder " + JSON.stringify(label) + " has no 1400x560 marquee promotional image. It is optional, but the extension cannot appear in the Chrome Web Store marquee without one.",
      "Optionally add a 1400x560 marquee promotional image.");
  }
  return out;
}

export const assetRules = [meta001and003, meta005, meta006];
