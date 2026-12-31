/** Every rule ID the linter can emit (plus the engine's PARSE note). Used to
 *  validate --ignore so a typo fails loudly instead of silently ignoring nothing.
 *  test/ci-options.test.ts checks this list against the rule sources. */
export const KNOWN_RULE_IDS: readonly string[] = [
  "COMPAT001", "COMPAT002", "COMPAT003", "COMPAT004", "COMPAT005",
  "DNR001",
  "FUNC001", "FUNC002", "FUNC003",
  "META001", "META002", "META003", "META004", "META005", "META006",
  "MV3001", "MV3002", "MV3003", "MV3004", "MV3005",
  "OBF001",
  "PARSE",
  "PERM001", "PERM002", "PERM003", "PERM004", "PERM005", "PERM006", "PRIV001",
  "PKG001", "PKG002", "PKG003", "PKG004",
  "SEC001",
];

export interface RuleInfo {
  /** short PascalCase name (SARIF reportingDescriptor.name) */
  name: string;
  /** one-line description of what the rule flags */
  shortDescription: string;
  /** Chrome Web Store violation family, when the rule maps to one */
  chromeViolation?: string;
}

/** Rule registry metadata for machine-readable output (SARIF `tool.driver.rules`).
 *  test/sarif.test.ts checks it has exactly the KNOWN_RULE_IDS and that the README
 *  carries a `rule-<id>` anchor for each, which is what helpUri points at. */
export const RULE_INFO: Readonly<Record<string, RuleInfo>> = {
  COMPAT002: { name: "DnrResponseHeaderValueHostAccess", shortDescription: "A declarativeNetRequest rule matches on response header values of a header other than the CORS-safelisted response headers or Content-Encoding, for requests the extension may not have host access to (skipped since Chrome 158)." },
  COMPAT001: { name: "BlobPopupUrl", shortDescription: "The action popup is a blob: or filesystem: URL, which Chrome 158+ rejects." },
  COMPAT003: { name: "FaviconNotWebAccessible", shortDescription: 'web_accessible_resources uses a blanket "*" while a content script loads /_favicon/, without declaring "_favicon/*" (Chrome 158+).' },
  COMPAT004: { name: "DnrHiddenResponseHeader", shortDescription: "A declarativeNetRequest modifyHeaders rule targets a response header Chrome hides on accounts.google.com, which Chrome 156+ drops silently." },
  COMPAT005: { name: "WithheldHostExtensionInitiator", shortDescription: "optional_host_permissions is used with declarativeNetRequest header/redirect rules or webRequest listeners, which stop matching extension-initiated requests to withheld hosts from Chrome 160 (stable Jan 5, 2027)." },
  DNR001: { name: "DnrTopLevelRedirect", shortDescription: "A declarativeNetRequest rule redirects top-level page loads (main_frame) to a different site.", chromeViolation: "Misleading or Unexpected Behavior" },
  FUNC001: { name: "MissingManifestFile", shortDescription: "A file referenced by manifest.json is missing or points outside the package.", chromeViolation: "Yellow Magnesium" },
  FUNC002: { name: "CaseMismatch", shortDescription: "A manifest file reference differs only by letter case from the file on disk (breaks on case-sensitive systems).", chromeViolation: "Yellow Magnesium" },
  FUNC003: { name: "LocalesIntegrity", shortDescription: "Broken localization that stops Chrome loading the extension: invalid _locales messages.json, _locales without default_locale, missing default locale messages, or undefined __MSG_ keys (missing translations in other locales as info).", chromeViolation: "Yellow Magnesium" },
  META001: { name: "StoreIcon128", shortDescription: "The 128x128 PNG store icon is not declared, is not a PNG, or is not 128x128 (info when no icons are declared)." },
  META002: { name: "ListingFieldTooLong", shortDescription: "The manifest name is longer than 75 characters or the description longer than 132 (literal or default locale; other locales as info)." },
  META003: { name: "IconSizeMismatch", shortDescription: "An icon declared for another size (16, 32, 48, ...) is not that many pixels square." },
  META004: { name: "KeywordSpam", shortDescription: "The name, description or listing text has a Tags:/Keywords: block or names 3+ third-party products (keyword spam).", chromeViolation: "Yellow Argon" },
  META005: { name: "ManifestVersion", shortDescription: "The manifest version is not 1-4 dot-separated integers 0-65535, or is not higher than --previous-version." },
  META006: { name: "StoreListingAssets", shortDescription: "With --assets: screenshots that are not 1280x800 or 640x400, not 1-5 per locale group, or transparent, a missing 440x280 small promo tile, a missing or wrongly sized 1400x560 marquee tile, and an assets folder with no images." },
  MV3001: { name: "RemotelyHostedCode", shortDescription: "Remotely hosted code is loaded (remote <script src>, import, importScripts, injected script, or chrome.scripting files).", chromeViolation: "Blue Argon" },
  MV3002: { name: "StringExecution", shortDescription: "Strings are executed as code (eval, new Function, string timers).", chromeViolation: "Blue Argon" },
  MV3003: { name: "ManifestV2", shortDescription: "The manifest is Manifest V2, which the Chrome Web Store no longer accepts." },
  MV3004: { name: "ForbiddenCsp", shortDescription: "The extension_pages content security policy is looser than Manifest V3 allows, or not in the MV3 object form.", chromeViolation: "Blue Argon" },
  MV3005: { name: "LatentRemoteLoader", shortDescription: "Bundled code could load a remote script (computed script src built on a remote prefix, or a remote .js URL).", chromeViolation: "Blue Argon" },
  OBF001: { name: "ObfuscatedCode", shortDescription: "Obfuscated code (javascript-obfuscator output, packers, eval of decoded strings); minification is fine.", chromeViolation: "Red Titanium" },
  PARSE: { name: "ParseError", shortDescription: "A script could not be parsed, so its API usage was not analyzed." },
  PERM001: { name: "UnusedPermission", shortDescription: "A declared permission appears unused by the extension's code.", chromeViolation: "Purple Potassium" },
  PERM002: { name: "MissingPermission", shortDescription: "A chrome.* / browser.* API is used without the permission it requires." },
  PERM003: { name: "RedundantActiveTab", shortDescription: "\"activeTab\" is redundant with broad host permissions.", chromeViolation: "Purple Potassium" },
  PERM004: { name: "RedundantTabs", shortDescription: "\"tabs\" is redundant with broad host permissions.", chromeViolation: "Purple Potassium" },
  PERM005: { name: "BroadHostAccess", shortDescription: "Broad host access (<all_urls>, *://*/*) is requested.", chromeViolation: "Purple Potassium" },
  PRIV001: { name: "PrivacyDisclosureHints", shortDescription: "Info-only privacy checklist: analytics/telemetry, page URLs or content read alongside network requests, bundled analytics libraries, plain http:// or data in request URLs, Web Push, and a --listing text without a privacy policy.", chromeViolation: "Purple Argon" },
  PERM006: { name: "MimeTypesHandlerWarning", shortDescription: "The manifest sets mime_types_handler (or mime_types), for which Chrome shows a PDF permission warning (info)." },
  PKG001: { name: "FilesThatShouldNotShip", shortDescription: "The upload contains files that should not ship (.env, private keys, .git, node_modules, source maps, tests, OS junk, unsafe paths)." },
  PKG002: { name: "ManifestKey", shortDescription: "manifest.json sets \"key\", a development-only field." },
  PKG003: { name: "PackageSizeLimit", shortDescription: "The package exceeds, or is close to, the Chrome Web Store 2 GB limit." },
  PKG004: { name: "LegacyWebStoreApi", shortDescription: "A directory contains a reference to the legacy Chrome Web Store API v1, which shuts down on June 30, 2027 (info)." },
  SEC001: { name: "DnrStripsSecurityHeaders", shortDescription: "A declarativeNetRequest rule removes or overrides sites' security headers (CSP, X-Frame-Options, COOP/COEP/CORP, HSTS)." },
};
