import type { ExtensionModel, Finding } from "../engine/model.js";

// PKG004 — info only, directory input: a file references the legacy Chrome Web
// Store API v1.1, which requires acknowledgeDeprecation from Apr 6, 2027 and
// shuts down on Jun 30, 2027. Plain substring match; the matching line itself is
// never echoed, because an upload command can carry credentials.
const LEGACY_API = "/chromewebstore/v1.1/";

export function webStoreApi(model: ExtensionModel): Finding[] {
  if (model.package) return [];
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const f of [...model.files, ...(model.releaseFiles ?? [])]) {
    if (seen.has(f.relPath)) continue;
    seen.add(f.relPath);
    if (!f.content.includes(LEGACY_API)) continue;
    const lines: number[] = [];
    f.content.split("\n").forEach((l, i) => { if (l.includes(LEGACY_API)) lines.push(i + 1); });
    const more = lines.length > 1 ? " It appears on " + lines.length + " lines in this file." : "";
    out.push({
      ruleId: "PKG004",
      severity: "info",
      confidence: "high",
      title: "Chrome Web Store API v1 is being sunset",
      message: f.relPath + " references the legacy Chrome Web Store API (" + LEGACY_API + "). From April 6, 2027, v1 requests are blocked unless they include the acknowledgeDeprecation parameter, and v1 endpoints shut down on June 30, 2027." + more,
      file: f.relPath,
      line: lines[0],
      fixHint: "Migrate publishing scripts to Chrome Web Store API v2: https://developer.chrome.com/docs/webstore/api/migration",
    });
  }
  return out;
}
