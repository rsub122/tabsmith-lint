# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.15.0] - 2026-12-31

### Added
- **New rule PKG004: legacy Chrome Web Store API v1, `info` only.** On directory input,
  flags scripts, HTML pages, `package.json` files, shell scripts and GitHub workflows that
  contain `/chromewebstore/v1.1/`. From April 6, 2027, v1 requests require
  `acknowledgeDeprecation`, and v1 shuts down on June 30, 2027. The finding links to the
  API v2 migration guide. Archives (.zip/.crx) are not checked by this rule.
- **META006 marquee tile notes, `info` only.** With `--assets`, reports an optional 1400x560
  marquee promo tile that is missing, or an image whose file name contains "marquee" and
  that is not 1400x560. A wrongly sized marquee was previously reported as a `fix` for a
  wrong screenshot size; it is now `info` and is not counted as a screenshot.

### Fixed
- **Empty `--previous-version` is an error.** An explicitly given `--previous-version` with
  no version (empty, whitespace, only commas, or no value) now exits with code 3 instead of
  silently skipping the version comparison. Empty GitHub Action inputs are still omitted
  by the Action and remain unaffected.
- **Empty `--assets` folder is a fix.** An `--assets` folder with no images now gives a
  META006 `fix` instead of `info`, because the Chrome Web Store requires at least one
  screenshot. An empty `--assets` value remains a tool error.

## [0.14.1] - 2026-12-28

### Fixed
- **COMPAT002 consistency for unscoped rules.** A declarativeNetRequest rule that matches
  on response header values and whose host scope cannot be read (`requestDomains` or an
  anchored `urlFilter` absent) is now quiet whenever the extension has some granted host
  access, whether or not the manifest also declares `optional_host_permissions` (or MV2
  `optional_permissions` hosts). Before, the same unscoped rule was flagged when optional
  hosts were declared and quiet when they were not. Rules limited to hosts outside the
  granted host permissions are still flagged, and extensions with no granted host access
  are unchanged.
- **COMPAT002 names the MV2 key.** When the only optional hosts come from MV2
  `optional_permissions`, the message now says "relies on `optional_permissions`" instead of
  "relies on `optional_host_permissions`".
- **COMPAT003 short description** now says a content script loads `/_favicon/`, matching
  the implementation (which only checks content scripts) and the README.

## [0.14.0] - 2026-12-24

### Added
- **COMPAT001-005 Chrome compatibility checks, `fix` or `info`, never `reject`.** These flag
  silent breaks and behavior changes in recent Chrome versions, not Chrome Web Store policy
  violations. COMPAT001 (`fix`): the action popup (`default_popup`, or a literal `popup` in
  `action.setPopup()`) is a `blob:` or `filesystem:` URL, which Chrome 158+ rejects.
  COMPAT002 (`fix`): a declarativeNetRequest rule matches on response header values of a
  header other than the CORS-safelisted response headers or Content-Encoding, for requests
  the extension may not have host access to; since Chrome 158 such rules are skipped for
  requests without host access. COMPAT003 (`fix`): `web_accessible_resources` uses a
  blanket `*` while a content script loads the extension's `/_favicon/` URL, without
  declaring `_favicon/*` (Chrome 158+). COMPAT004 (`fix`): a declarativeNetRequest
  `modifyHeaders` rule targets `X-Chrome-ID-Consistency-Response` or
  `X-Chrome-Manage-Accounts`, which Chrome hides on accounts.google.com and drops silently
  (Chrome 156+ / 157+). COMPAT005 (`info`): `optional_host_permissions` is used together
  with a declarativeNetRequest `modifyHeaders` or `redirect` rule or a webRequest listener;
  from Chrome 160 (stable Jan 5, 2027) these stop matching requests the extension itself
  initiates wherever the user withheld the target host.
- **PERM006 `mime_types_handler` PDF permission warning, `info` only.** Flags a manifest
  that sets `mime_types_handler` (or the older `mime_types`). Chrome shows a "Read and
  display PDF files" permission warning for these extensions and disabled existing installs
  until users accepted it; Google confirmed on Dec 22, 2026 that this is intentional.
- Corpus (312 manifests, 303 analyzed): 0 new findings from COMPAT001-005 or PERM006, no
  verdict changes.
- 32 rules (was 26).

## [0.13.0] - 2026-12-21

### Added
- **META001, META003, META005 listing-asset checks, `info` or `fix`, never `reject`.**
  META001 checks the 128x128 PNG store icon: `fix` when `icons` is declared without a
  `"128"` entry, or the `"128"` image is not a PNG or not 128x128; `info` when no icons
  are declared. META003 (`info`) flags an icon declared for another size (16, 32, 48, ...)
  that is not that many pixels square. META005 (`fix`) flags a manifest `version` that is
  not 1-4 dot-separated integers 0-65535, and, with the new `--previous-version <v[,v...]>`,
  a version that is not strictly higher than every version given. Icon dimensions are read
  from the image header, including in `.zip`/`.crx` input (images are now extracted from
  archives; other binaries stay placeholders).
- **META006 store listing images, only with the new `--assets <dir>`:** screenshots that
  are not 1280x800 or 640x400, more than 5 screenshots in one locale group, or no
  screenshots (`fix`); screenshots with transparency, a missing 440x280 small promo tile,
  or a folder without images (`info`). Never `reject`.
- **FUNC003 gaps closed.** A `__MSG_key__` placeholder in `content_scripts` `matches` or
  `exclude_matches`, in `storage.managed_schema` or in a `theme.images` path is now
  `reject`, whether or not the key is defined. Chrome 156 does not substitute placeholders
  in those fields, uses the literal text and refuses to load the extension (checked by
  loading each case unpacked, defined and undefined). A normal localized `name` and
  `description` is unaffected.
- Corpus (312 manifests, 303 analyzed): 188 new findings in 182 extensions (META001 161
  `info` and 11 `fix`, META003 16 `info`, META005 0, FUNC003 0 new). No new `reject`. One
  verdict changed: `api-samples/tabs/zoom` (icons declared for 16 and 48 only, no 128)
  from pass to needs fixes.
- 26 rules (was 22). The composite action gains optional `assets` and
  `previous-version` inputs.

## [0.12.0] - 2026-12-17

### Added
- **PRIV001 privacy disclosure hints (Purple Argon), `info` only.** Lists what the package does
  that a privacy declaration should cover: analytics/telemetry SDKs and endpoints (User activity);
  tab URLs or titles read while the extension makes network requests (Web history); page content
  read in a file that also makes network requests (Website content); bundled third-party analytics
  libraries, named by file; plain `http://` request URLs and data put in a request URL; and Web
  Push (`PushManager`, push events, the `gcm` permission). With `--listing`, it hints when the
  listing text does not mention a privacy policy. Every message repeats the reminder that from
  January 2027 every submission and update must select "I do not collect any user data" or at
  least one data-collection category, and give a valid Privacy Policy URL; those are Dashboard
  fields, which are not in the package. Never changes the verdict or the exit code. On the corpus
  (312 manifests): 24 `info` findings in 20 extensions, 0 verdict changes.

### Changed
- **META004 calibration.** The bare-list `info` (a run of 6+ short comma-separated terms) is
  skipped when the list follows a functional heading, such as "Supported languages:", "Supported
  formats:", "Export columns:", "Integrations:", "templates (…)" or "recognized in …".
  `Tags:`/`Keywords:`/`Search terms:` blocks and lists of 3+ third-party product names stay `fix`,
  even under such a heading. META004 corpus findings: 0 before, 0 after.
- 22 rules (was 21). SARIF `rules` and the README rule table include PRIV001.

## [0.11.0] - 2026-12-16

### Added
- **FUNC003 `_locales` integrity.** Flags localization setups that stop Chrome loading the
  extension (`reject`): a `_locales/*/messages.json` that Chrome reads and cannot parse or
  that is not in Chrome's messages format; `_locales/` present without `default_locale`;
  `default_locale` set but `_locales/` or `_locales/<default_locale>/messages.json` missing;
  `default_locale` set to a name that is not a Chrome locale written exactly (e.g. `english`,
  `EN`, `pt-BR`, `pt_br`);
  and a localized manifest field using `__MSG_key__` that the default locale does not define.
  A default locale folder or `messages.json` that differs only by letter case is `fix`
  (fails on case-sensitive systems). Keys missing from non-default locales, and problems in
  locale folders Chrome ignores (e.g. `pt-BR`, `DE`), are `info`. Chrome accepts comments, a
  UTF-8 BOM and `\xHH` escapes in messages.json, so those are not flagged. Checked against
  Chrome 156 loading extensions unpacked; 0 `reject`/`fix` findings on the corpus.

### Changed
- The `_locales` loader moved to `src/engine/locales.ts`; META002 behaviour is unchanged.
- 21 rules (was 20). SARIF `rules` and the README rule table include FUNC003.

## [0.10.0] - 2026-12-10

### Added
- **META004 keyword spam (Yellow Argon).** Checks the manifest `name`, the `description`
  (resolved in the default locale) and, with the new `--listing <file>` option, the store
  listing's detailed description. `fix` when the text has a `Tags:`/`Keywords:`/`Search
  terms:` line or names 3+ distinct third-party products from a curated list
  (case-sensitive; Google and Microsoft products count once each; browsers and ambiguous
  words are not counted; brands in the extension's own name are not counted in its
  description). A bare line of 6+ short comma-separated terms is `info`.
- **META002 listing length.** Manifest `name` over 75 or `description` over 132 characters
  is `fix` (literal value or default locale). `__MSG_key__` values are resolved from
  `_locales/*/messages.json` (comments allowed, keys case-insensitive); other locales over
  the limit are `info`, since published extensions ship translations over it.
- **DNR001 top-level redirect to another site.** Static rulesets and literal
  `updateDynamicRules`/`updateSessionRules` rules whose `redirect` covers `main_frame` and
  sends the page to a different registrable domain (`url`, `transform.host`, literal
  `regexSubstitution`). Same-site rewrites and `extensionPath` redirects are skipped. `fix`,
  or `info` when the target is named in the name/description/listing; runtime rules with
  priority >= 1000 get an extra note.
- `--listing FILE` CLI option and a matching optional `listing` input on `action.yml`.

### Changed
- SEC001 and DNR001 share one DNR rule reader (`collectDnrRuleSources`); SEC001 behaviour
  is unchanged.
- 20 rules (was 17). SARIF `rules` and the README rule table include the new IDs.

## [0.9.0] - 2026-12-07

### Added
- `--format sarif` writes a SARIF 2.1.0 log for GitHub code scanning and other SARIF
  viewers: one run, `tool.driver` `tabsmith-lint` with its version, a `rules` array built
  from the rule registry (ID, name, short description, `helpUri` to the README rule
  table), and one result per finding with `ruleId`, a level mapped from severity
  (`reject` → `error`, `fix` → `warning`, `info` → `note`), the message and fix hint, and a
  physical location. Paths are relative to the current directory with forward slashes
  (`%SRCROOT%`); for archives or directories outside it they are relative to the
  extension root (`EXTENSION_ROOT`). Absolute local paths are never emitted. `--ignore`,
  `--min-severity` and `--fail-on` behave exactly as for the other formats.
- `action.yml`: a composite GitHub Action (`uses: rsub122/tabsmith-lint@v0.9.0`) that runs
  `npx tabsmith-lint@<version>` with inputs `path`, `format`, `fail-on`, `output` and
  `version`. Inputs are passed through the environment (no script injection) and
  telemetry is off.
- README: a CI section with a `github/codeql-action/upload-sarif` example, and a
  rule table listing every rule ID.

### Changed
- `CHANGELOG.md` now ships in the npm package.
- The built-CLI "no endpoint" telemetry test is renamed for the built-in default endpoint
  and now sets `TABSMITH_TELEMETRY_URL=""` so it is fully inert.
- Dev dependency `yaml` (tests only, to parse `action.yml`).

## [0.8.0] - 2026-12-03

### Added
- `--ignore RULE[,RULE...]` (repeatable, case-insensitive) drops findings from the named
  rules. Ignored findings affect neither the output nor the verdict. An unknown rule ID
  is a usage error (exit 3) so a typo cannot silently ignore nothing.
- `--fail-on reject|fix|none` sets the lowest verdict that makes the exit code non-zero
  (default `fix`, the previous behaviour). `reject` exits 0 when only fix/info findings
  remain; `none` always exits 0 for a lint (tool errors still exit 3). Output is unchanged;
  unlike `--min-severity`, the findings are still shown.

### Changed
- **Telemetry now has a built-in endpoint** (a Cloudflare Worker + D1 database,
  `https://tabsmith-lint-telemetry.tabsmith-lint.workers.dev/v1/events`). It is still
  strictly opt-in: the first interactive run asks `(y/N)` with No as the default; CI and
  non-TTY runs never prompt and never send unless `TABSMITH_TELEMETRY=1` is set;
  `TABSMITH_TELEMETRY=0` always disables it; `TABSMITH_TELEMETRY_URL=""` makes it inert.
  The payload is unchanged (no paths, code, manifest contents or PII). Tests never reach
  the real endpoint.

## [0.7.0] - 2026-11-30

### Added
- **Opt-in anonymous telemetry, shipped inert.** No endpoint is configured in this
  release, so tabsmith-lint makes no network requests and never prompts. When an
  endpoint is set (`TABSMITH_TELEMETRY_URL` or `"endpoint"` in
  `~/.tabsmith/config.json`; `https://` only, or `http://localhost`):
  - the first interactive run asks once, `Send anonymous usage stats to help improve
    tabsmith-lint? (y/N)`, default No, and saves the answer;
  - `--telemetry on|off` changes it; `TABSMITH_TELEMETRY=0` always disables it;
  - in CI or a non-TTY it is off and never prompts (`TABSMITH_TELEMETRY=1` is the only
    explicit opt-in there);
  - the payload is a random install ID (`~/.tabsmith/id`, created on the first ping),
    tool version, timestamp, OS platform, Node version, a CI flag and per-rule finding
    counts. Never file names, paths, code, manifest contents, usernames or emails. The
    README lists the exact payload;
  - one fire-and-forget `POST` after output, 1.5 s timeout, silent on failure, never
    changes the output or the exit code. `TABSMITH_HOME` relocates `~/.tabsmith`.
- An unobtrusive "Using tabsmith-lint? Star the repo or tell us at …/issues" line at the
  end of human output in an interactive terminal. Never in `--format json`, in CI, or
  when output is piped. The unused v0.1 waitlist-line constant is removed.

### Changed
- **Zip bomb with a lying declared size:** instead of Node's raw "Cannot create a
  Buffer larger than N bytes", the error now says the entry decompresses to more than
  the size its zip header declares, that the archive is corrupt or deliberately
  malformed (a possible zip bomb), and to re-create it with a standard zip tool. Exit
  code 3 and temp-dir cleanup are unchanged. Other inflate failures say the compressed
  data is corrupt.

## [0.6.0] - 2026-11-26

### Added
- **`.zip` / `.crx` input: lint exactly what you upload.**
  `npx tabsmith-lint my-extension.zip` (or a CRX2/CRX3 file: header, then zip). Every
  existing rule runs on the archive's contents. The reader uses only Node built-ins (no
  new dependency) and reads the zip central directory through a file descriptor. It
  supports stored and deflate entries, never writes outside a private temp directory
  (it skips `../` and absolute entry names), never creates or follows symlinks, refuses
  ZIP64, encrypted and multi-disk archives with a clear error, refuses entries that
  inflate past their declared size, and caps extracted code/JSON at 512 MiB. Images and
  other binaries are not extracted (empty placeholders keep FUNC001/FUNC002 accurate).
  The temp directory is removed after every run, including runs that fail.
  Inside an archive, `build/` and `dist/` folders are scanned like any other code
  because they ship. `node_modules/` and `.git/` are still not code-scanned; PKG001
  reports them instead.
- If `manifest.json` is not at the zip root but inside a folder (zipping the folder
  instead of its contents), the run exits 3 and says so, naming the nested path. The
  Chrome Web Store requires the manifest at the root.
- **New rule PKG001: files that should not ship** (archive input only):
  - `fix`: `.env*` files, private keys (`*.pem`), `.git`/`.svn`/`.hg` metadata,
    `node_modules/`, entries with unsafe paths. A `node_modules` file that the
    manifest (or a manifest page's `<script>`) actually loads drops that finding to
    `info` and is named, so the advice never breaks the extension.
  - `info`: source maps (allowed, but they publish your source), test folders and
    `*.test.*`/`*.spec.*` files, OS junk (`.DS_Store`, `__MACOSX/`, `Thumbs.db`).
  One finding per category, listing up to 5 paths and a count.
- **New rule PKG002: `"key"` in manifest.json** (`info`, any input). It is a
  development-time stable-ID field; the store assigns the published item its own ID.
- **New rule PKG003: 2 GB package limit** (archive input): `reject` above 2 GiB
  ("Zip files larger than 2GB will be rejected"), `info` within 10% of it.
- Human output shows "N files in package" for archive input; JSON adds
  `stats.packageFiles` and reports the archive path as `inputPath`.
- `--help`, the usage line and the README (rule table, archive section) cover archive
  input and the PKG rules.
- 46 new tests (261 → 307), including a test-only zip writer (stored/deflate, CRX2/3,
  unix modes) and zip-slip, symlink, zip-bomb, bad-CRX and temp-cleanup cases.

### Precision
- Archive vs. directory parity: the 295 Google sample directories with a valid
  manifest (zipped with Python's zipfile), 6 real release zips (Dark Reader,
  SponsorBlock, Stylus, Return YouTube Dislike, FastForward, Violentmonkey) and 2
  CRX3 files downloaded from the Chrome Web Store (uBlock Origin Lite, 933 files;
  Dark Reader) all gave the same verdict and the same non-PKG findings as the
  unpacked directory. uBlock's release zip nests `manifest.json` in a folder and is
  correctly refused. The 9 sample manifests that are invalid JSON fail the same way in
  both modes.
- PKG001 on that corpus: 5 findings, all `info`, all real test folders. A first draft
  also treated `spec/` folders as tests. That flagged CodeMirror's runtime RPM `spec`
  language mode, so `spec/` was dropped (only `*.spec.*` file names count).
- PKG002: 17 findings (16 samples + Stylus's `-id` build), every one a literal
  top-level `"key"`.
- Existing gates unchanged: 0 crashes on the samples and releases, PERM001 0% false
  positives, 28/28 verdicts.

## [0.5.0] - 2026-11-23

### Added
- **New rule OBF001: obfuscated code** (Chrome Web Store "Red Titanium", `fix`).
  Minification is allowed; obfuscation is not. OBF001 only fires on fingerprints that
  minifiers never produce:
  - `_0x`-style hexadecimal identifiers in quantity (10 or more distinct names);
  - javascript-obfuscator's string-array rotator (`arr.push(arr.shift())` in a
    function that also runs the `parseInt` checksum or a `while (--n)` countdown);
  - string-array lookups: one function called 25+ times with small hex indices
    (`_0x1a2b(0x1f4)`, 15+ distinct values). Colour and hash constants don't count;
  - Dean Edwards' packer, `eval(function(p,a,c,k,e,d){…}(…))`;
  - `eval` / `Function` / `new Function` run on a decoded string (`atob`, `unescape`,
    `decodeURIComponent`, `String.fromCharCode`);
  - 20+ plain-ASCII strings spelled entirely with `\x`/`\u` escapes.
  One finding per file, at the first signal's line. It names the bundled package from
  the license banner, a `node_modules/` or `vendor/` path, or the nearest bundler
  module comment (esbuild `// node_modules/x/…`, webpack `./node_modules/x/…`). If
  the nearest module comment is first-party code, no package is blamed.
- **MV3005 now follows a remote prefix held in a variable**:
  `var base = "https://cdn/"; s.src = base + "x.js"` (also template literals,
  `setAttribute("src")`, `importScripts(base + …)`, and a variable that holds a full
  remote URL) → `fix`. This only applies when every binding of that name in the file
  is that one string literal; parameters, reassignments, `+=`, conflicting literals,
  local or `getURL` prefixes are not followed. A URL that is already reported this way
  is not repeated as an `info` finding.
- Fixture `obfuscated-vendor`, and 66 new tests (195 → 261).

### Precision
- OBF001: 0 findings on 43 popular npm browser packages bundled into test extensions
  (12,041 script files: lodash, react-dom, vue, chart.js, three, pdf.js,
  @babel/standalone, firebase, crypto-js, node-forge, openpgp, libsodium, sql.js,
  highlight.js, katex, moment, d3, jszip, core-js and more), 0 on the 7 minified
  release extensions (457 files), and 0 on the Google samples. On 38 obfuscated
  samples (javascript-obfuscator 5.10.1 in 11 configurations over 3 inputs, plus
  packer, `eval(atob)`, `new Function(String.fromCharCode)`, bundle and vendor-path
  cases) it flagged 37. The miss is a 30-line script obfuscated with mangled names and
  without rotation.
- MV3005 change: corpus findings are unchanged (full cache scan identical). On the 13
  packages from v0.4.0 nothing changed. Of the 30 new packages, one finding changed:
  three.js `examples/jsm/physics/AmmoPhysics.js` (`script.src = AMMO_PATH`, a real
  jsDelivr loader) was already `fix`, and its message now names the variable.

### Changed
- `--help` and the README list OBF001; the README rule count is now 14 and the
  violation table has a Red Titanium row.

## [0.4.0] - 2026-11-19

### Added
- **MV3001 now covers `chrome.scripting` with remote files** (Blue Argon, `reject`):
  a literal `https://`, `http://` or protocol-relative entry in
  `scripting.executeScript({ files })`, `registerContentScripts([{ js }])` or
  `updateContentScripts([{ js }])` (`chrome.*` or `browser.*`). Local paths, computed
  entries, `func` injections and CSS files are not flagged.
- **New rule MV3005: latent remote-code loader** (Blue Argon). Bundled code that
  *could* load a remote script, which reviewers judge even if it never runs:
  - `fix`: a `document.createElement("script")` element (or `importScripts`) given a
    computed `src` that is built on a remote prefix (`"https://cdn/" + v`,
    `` `https://cdn/${v}.js` ``), or whose file also contains a remote `.js`/`.mjs`
    URL literal. One finding per file, listing the other loader lines; it names the
    URL and the bundled package when a banner or `vendor/` path identifies it.
  - `info`: remote `.js`/`.mjs` URL literals in shipped code that no other finding
    explains (never changes the verdict).
  Only `.js`/`.mjs` URLs count, so remote JSON/data fetches are never flagged;
  `chrome.runtime.getURL(...)` sources and GitHub/GitLab source-page links are ignored.
- **New rule SEC001: declarativeNetRequest rules that strip security headers.**
  `modifyHeaders` rules (static rulesets and literal `updateDynamicRules` /
  `updateSessionRules` rules) that `remove` or `set` `Content-Security-Policy`
  (and `-Report-Only`), `X-Frame-Options`, `Cross-Origin-Opener/Embedder/Resource-Policy`
  or `Strict-Transport-Security`. `fix` when the condition is not scoped to specific
  domains and the extension has broad host access; `info` when scoped or host access
  is narrow. `append` and request headers are not judged.
- Fixtures `remote-scripting-files`, `latent-loader` and `dnr-strip-headers`, and
  67 new tests (128 → 195).

### Precision
- On the corpus (106 Chrome samples + 7 built/minified releases, plus the full
  312-extension cache including `_archive`), findings are unchanged: 0 MV3005 and
  0 SEC001 findings, MV3001 still 13, and the PERM001 scores are the same.
- On 13 popular npm browser packages bundled into a test extension (jQuery, lodash,
  axios, React DOM, Vue, Chart.js, DOMPurify, Sentry, PostHog, rrweb,
  webextension-polyfill, Mixpanel, Amplitude), only the Mixpanel and Amplitude CDN
  snippet loaders are reported, and both really do load a remote script.

### Changed
- `--help` and the README list the new detections; the README rule count is now 13.

## [0.3.0] - 2026-11-16

### Added
- **MV3001 now detects remote code injected from JavaScript** (Blue Argon, `reject`):
  a `<script>` element created with `document.createElement("script")` whose `src`
  is set to a literal `https://`, `http://` or protocol-relative URL via `.src =`,
  `["src"] =`, `setAttribute("src", …)` or `Object.assign(…, { src })`, including
  the chained `document.createElement("script").src = …` form. Remote `fetch`/XHR of
  JSON or data, `img`/`iframe`/`link` sources, non-script elements, local paths,
  `chrome.runtime.getURL(...)` and computed URLs are never flagged, and a variable
  name that is ever bound to anything else in the file is not tracked. The fix hint
  notes that fetching remote data is allowed.
- Fixture `remote-injected-script` and 29 MV3001 tests (7 positive, 21 negative, 1 e2e),
  plus tests for the new `--help` text and the PERM005 hint (97 → 128 tests).

### Changed
- PERM005's fix hint now suggests moving broad access to `optional_host_permissions`
  and requesting it at runtime with `chrome.permissions.request()`.
- `--help` no longer says "only chrome in v0.1"; the `--browser` error message is
  version-neutral too.
- README: corrected the rule count (11 rules, not 12) and documented MV3001's scope.
- `package.json` `bin` path is now `dist/cli.js` (npm normalized `./dist/cli.js` at
  publish time).

### Security
- Resolved all 7 `npm audit` findings (1 moderate, 4 high, 2 critical; all in
  dev/test tooling, none in the published runtime): `npm audit fix` plus vitest
  3.2.6 → 4.1.12 (which drops `tinypool` and pulls in patched `vite`, `postcss`,
  `nanoid` and `source-map-js`). `npm audit` now reports 0 vulnerabilities.

### Validation
- 0 MV3001 findings and 0 crashes, unchanged, on the 106-extension sample corpus and the 7 real
  minified release extensions; PERM001 is still at 0% false positives with all 28 labeled
  verdicts matched. Several release extensions (uBlock Origin, Stylus, SponsorBlock,
  FastForward, Return YouTube Dislike) create local `<script>` elements and are correctly
  not flagged. Across the whole fetched sample tree, including the archived MV2/Apps
  samples, the new check adds 2 findings, both real remote loaders (`ga.js`, Google API `client.js`).

## [0.2.0] - 2026-11-12

### Added
- **MV3001 now detects remote `importScripts()`**: `importScripts("https://…")`,
  `importScripts("//…")`, and the `self.` / `globalThis.` forms (including
  expression-free template literals) are reported as remotely hosted code
  (Blue Argon, `reject`). Local paths and computed URLs are never flagged.
- **New rule MV3004: forbidden extension-page CSP** (Blue Argon, `reject`). Flags a
  string-form `content_security_policy` in a Manifest V3 manifest, and
  `content_security_policy.extension_pages` whose `script-src`, `object-src` or
  `worker-src` contain `'unsafe-eval'`, `'unsafe-inline'`, or remote/wildcard/scheme
  sources. `'self'`, `'none'`, `'wasm-unsafe-eval'` and localhost sources are
  allowed, the `sandbox` policy is never inspected, and nonces/hashes are not judged.
- Fixtures `remote-importscripts` and `bad-csp` plus unit and end-to-end tests for both.
- This changelog.

### Changed
- README and `--help` list the new checks (12 rules).
- Synced `package-lock.json` to the package version.

### Validation
- 0 new findings and 0 crashes across the 106-extension sample corpus and the 7 real
  minified release extensions.
