import { closeSync, openSync, readSync, statSync } from "node:fs";

// Minimal image-header reader (no dependencies): PNG, JPEG, GIF and WebP
// dimensions, plus whether a PNG can carry transparency. Used by the listing
// asset rules (META001/META003 icons, META006 --assets screenshots/promo tiles).

export interface ImageInfo {
  format: "png" | "jpeg" | "gif" | "webp" | "unknown";
  width?: number;
  height?: number;
  /** PNG only: true when the image has an alpha channel or a tRNS chunk. */
  alpha?: boolean;
}

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
/** Bytes read from the start of a file; enough for PNG/GIF/WebP headers and the
 *  chunk list of ordinary PNGs. */
const HEAD_BYTES = 64 * 1024;

function png(b: Buffer): ImageInfo {
  if (b.length < 33 || b.toString("latin1", 12, 16) !== "IHDR") return { format: "png" };
  const width = b.readUInt32BE(16);
  const height = b.readUInt32BE(20);
  const colorType = b[25];
  let alpha = colorType === 4 || colorType === 6;
  if (!alpha) {
    // walk chunks looking for tRNS (palette/gray/truecolor transparency)
    let p = 8;
    while (p + 8 <= b.length) {
      const len = b.readUInt32BE(p);
      const type = b.toString("latin1", p + 4, p + 8);
      if (type === "tRNS") { alpha = true; break; }
      if (type === "IDAT" || type === "IEND") break;
      p += 12 + len;
    }
  }
  return { format: "png", width, height, alpha };
}

function gif(b: Buffer): ImageInfo {
  if (b.length < 10) return { format: "gif" };
  return { format: "gif", width: b.readUInt16LE(6), height: b.readUInt16LE(8) };
}

function webp(b: Buffer): ImageInfo {
  if (b.length < 30) return { format: "webp" };
  const chunk = b.toString("latin1", 12, 16);
  if (chunk === "VP8X") return { format: "webp", width: 1 + b.readUIntLE(24, 3), height: 1 + b.readUIntLE(27, 3) };
  if (chunk === "VP8L") {
    if (b[20] !== 0x2f) return { format: "webp" };
    const bits = b.readUInt32LE(21);
    return { format: "webp", width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
  }
  if (chunk === "VP8 ") {
    if (!(b[23] === 0x9d && b[24] === 0x01 && b[25] === 0x2a)) return { format: "webp" };
    return { format: "webp", width: b.readUInt16LE(26) & 0x3fff, height: b.readUInt16LE(28) & 0x3fff };
  }
  return { format: "webp" };
}

function jpeg(b: Buffer): ImageInfo {
  let p = 2;
  while (p + 4 <= b.length) {
    if (b[p] !== 0xff) { p++; continue; }
    const marker = b[p + 1];
    if (marker === 0xff) { p++; continue; }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { p += 2; continue; }
    if (marker === 0xda || marker === 0xd9) break; // start of scan / end: no frame header found
    const len = b.readUInt16BE(p + 2);
    const sof = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
    if (sof) {
      if (p + 9 > b.length) break;
      return { format: "jpeg", height: b.readUInt16BE(p + 5), width: b.readUInt16BE(p + 7) };
    }
    if (len < 2) break;
    p += 2 + len;
  }
  return { format: "jpeg" };
}

export function imageInfoFromBuffer(b: Buffer): ImageInfo {
  if (b.length >= 8 && b.subarray(0, 8).equals(PNG_SIG)) return png(b);
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return jpeg(b);
  if (b.length >= 6 && /^GIF8[79]a$/.test(b.toString("latin1", 0, 6))) return gif(b);
  if (b.length >= 12 && b.toString("latin1", 0, 4) === "RIFF" && b.toString("latin1", 8, 12) === "WEBP") return webp(b);
  return { format: "unknown" };
}

/** Read the header of an image file. Returns null when it cannot be read. */
export function readImageInfo(absPath: string): ImageInfo | null {
  let fd: number | undefined;
  try {
    if (!statSync(absPath).isFile()) return null;
    fd = openSync(absPath, "r");
    // JPEGs can carry large EXIF/ICC segments before the frame header.
    const buf = Buffer.alloc(Math.max(HEAD_BYTES, 4 * 1024 * 1024));
    const n = readSync(fd, buf, 0, buf.length, 0);
    return imageInfoFromBuffer(buf.subarray(0, n));
  } catch {
    return null;
  } finally {
    if (fd !== undefined) try { closeSync(fd); } catch { /* ignore */ }
  }
}
