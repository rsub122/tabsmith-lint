# tabsmith-lint

<p>
<a href="https://www.npmjs.com/package/tabsmith-lint"><img alt="npm version" height="28" src="https://img.shields.io/npm/v/tabsmith-lint?logo=npm&color=cb3837"></a>
<a href="https://www.npmjs.com/package/tabsmith-lint"><img alt="npm downloads" height="28" src="https://img.shields.io/npm/dt/tabsmith-lint?logo=npm&color=cb3837"></a>
<a href="https://github.com/rsub122/tabsmith-lint/actions/workflows/ci.yml"><img alt="CI" height="28" src="https://img.shields.io/github/actions/workflow/status/rsub122/tabsmith-lint/ci.yml?branch=main&logo=github&label=CI"></a>
<a href="https://github.com/rsub122/tabsmith-lint/blob/main/package.json"><img alt="node" height="28" src="https://img.shields.io/node/v/tabsmith-lint?logo=node.js"></a>
<a href="LICENSE"><img alt="license" height="28" src="https://img.shields.io/npm/l/tabsmith-lint?color=blue"></a>
<a href="https://www.npmjs.com/package/tabsmith-lint"><img alt="install size" height="28" src="https://img.shields.io/npm/unpacked-size/tabsmith-lint?label=install%20size"></a>
<a href="https://github.com/rsub122/tabsmith-lint/stargazers"><img alt="GitHub stars" height="28" src="https://img.shields.io/github/stars/rsub122/tabsmith-lint?style=flat&logo=github"></a>
</p>

A pre-submission compliance linter for browser extensions. It analyzes an unpacked
Manifest V3 Chrome extension (an unpacked directory, or the `.zip`/`.crx` you upload)
and reports likely Chrome Web Store rejection risks **before** you submit — unused/excessive permissions, missing permissions, MV3
violations, and broken file references — with a clear verdict and actionable fixes.

**Catch the "Purple Potassium" permission rejection before you submit.** The most
common Chrome Web Store rejection is excessive/unused permissions — declaring `tabs`,
`bookmarks`, `cookies`, or `<all_urls>` your code never actually uses. tabsmith-lint
statically checks your manifest against your code and maps findings to the violations
Chrome reviewers flag:

| Violation ID | What it means | tabsmith rules |
|---|---|---|
| Purple Potassium | Excessive / unused permissions | PERM001, PERM003, PERM004, PERM005 |
| Blue Argon | Remotely hosted code / latent remote loaders / string execution / forbidden CSP | MV3001, MV3005, MV3002, MV3004 |
| Yellow Magnesium | Functionality / broken packaging / broken localization | FUNC001, FUNC002, FUNC003 |
| Red Titanium | Obfuscated code (minification is fine) | OBF001 |
| Harmful / unexpected behavior | DNR rules that strip sites' security headers | SEC001 |
| Misleading or unexpected behavior | DNR rules that redirect top-level page loads to a different site | DNR001 |
| Yellow Argon | Keyword spam: `Tags:`/`Keywords:` blocks or lists of 3+ product names in the name, description or listing | META004 |
| Listing metadata / listing assets | Manifest `name` over 75 / `description` over 132 characters; store icon, icon sizes, version format, screenshots and promo tiles (info or fix, never reject) | META002, META001, META003, META005, META006 |
| Upload / package hygiene | Secrets, `.git`, `node_modules` etc. in the zip; 2 GB limit; leftover `"key"` | PKG001, PKG003, PKG002, PKG004 |
| Purple Argon | Inaccurate privacy declarations (info-only checklist of what the package does) | PRIV001 |
| Chrome compatibility | Silent breaks and behavior changes in recent Chrome versions: blob:/filesystem: popups, DNR response-header value matching without host access, `_favicon` under a `"*"` web-accessible resource, hidden Gaia response headers, withheld hosts for extension-initiated requests; `mime_types_handler` PDF permission warning (fix or info, never reject) | COMPAT001-005, PERM006 |

```bash
npx tabsmith-lint ./my-extension
npx tabsmith-lint ./my-extension --format json
npx tabsmith-lint ./my-extension --min-severity reject
npx tabsmith-lint ./my-extension --ignore PERM001,PKG001   # drop findings from these rules
npx tabsmith-lint ./my-extension --fail-on reject          # only reject-level findings fail the build
npx tabsmith-lint ./my-extension.zip       # lint exactly what you upload (.zip or .crx)
npx tabsmith-lint ./my-extension --format sarif > tabsmith.sarif   # SARIF 2.1.0 for code scanning
npx tabsmith-lint ./my-extension --listing store-description.md     # also check the store listing text for keyword spam
npx tabsmith-lint ./my-extension --assets ./store-assets            # also check screenshots and promo tiles
npx tabsmith-lint ./my-extension --previous-version 1.2.0,1.3.0     # flag a version not higher than those published
```

Exit codes: `0` pass · `1` needs fixes · `2` high rejection risk · `3` tool error.

Optional, opt-in, anonymous usage stats: **off unless you say yes** (the prompt defaults
to No; never in CI or non-interactive runs). See [Telemetry](#telemetry-opt-in-off-by-default)
for exactly what is sent.

No install needed — `npx` runs the latest published version. Or install it: `npm i -g tabsmith-lint`.

## CI: SARIF and GitHub code scanning

`--format sarif` writes a [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
log with one run: `tool.driver` is `tabsmith-lint` with its version, `rules` lists every
rule (ID, short description, and a link to its row in the [rule table](#rules)), and each
finding becomes a result whose level follows its severity (`reject` → `error`, `fix` →
`warning`, `info` → `note`). File paths are relative to the current directory with forward
slashes (run it from the repository root and GitHub maps them to your files); they are
never absolute local paths. For a `.zip`/`.crx`, or a directory outside the current
directory, paths are relative to the extension root (`uriBaseId: EXTENSION_ROOT`).
`--ignore`, `--min-severity` and `--fail-on` work exactly as with the other formats.

Upload to GitHub code scanning (the upload step runs even when the lint fails the job):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: npx --yes tabsmith-lint@0.15.0 ./extension --format sarif > tabsmith.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: tabsmith.sarif
      category: tabsmith-lint
```

Or use the composite action in this repository (inputs: `path`, `format`, `fail-on`,
`output`, `version`, and from v0.10.0 `listing` (plus `assets` and `previous-version` from v0.13.0); it runs `npx tabsmith-lint@<version>`
with telemetry off):

```yaml
  - uses: rsub122/tabsmith-lint@v0.15.0
    with:
      path: ./extension
      format: sarif
      output: tabsmith.sarif
      fail-on: reject
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: tabsmith.sarif
```

Put either step in front of your Chrome Web Store upload action so a likely rejection
stops the release before it is submitted.

## Develop

```bash
npm install
npm test      # vitest: unit + e2e (one fixture per rule)
npm run build # tsc → dist/
node dist/cli.js ./my-extension
```

## Validate against real extensions

Beyond the unit/e2e fixtures, the linter is validated on **real** extensions —
both Google's clean MV3 samples and real published, **built/minified** OSS
extensions (uBlock Origin, Dark Reader, Stylus, ...). All fetched on demand — see
`corpus/`:

```bash
npm run build               # required first — the scripts use dist/
npm run validate            # robustness: ~100 clean extensions, gate on 0 crashes
npm run score               # accuracy: PERM001 false-positive rate vs ground truth
npm run validate:releases   # robustness on real minified extensions
npm run score:releases      # accuracy on the messy corpus
npm run demo                # print reports for recognizable real extensions
```

`npm run score` gates promoting PERM001 to `reject`: under 5% false positives.
Across **28 hand-labeled extensions (22 samples + 6 minified releases): 0% false
positives, 0 false negatives, all verdicts matched** — independently audited.
Building this corpus caught and fixed **six** real false positives (plus a
prototype-safety crash) the synthetic fixtures missed — see `corpus/README.md`. CI
runs the suite and all validation gates on every push (`.github/workflows/ci.yml`).

## PERM001 accuracy gate

PERM001 (declared-but-unused permission) is the flagship rule, and its
false-positive rate is make-or-break — a wrong "remove this permission" suggestion
destroys trust. In v0.1 it ships at **`fix` severity, never `reject`** (the single
constant `PERM001_SEVERITY` in `src/rules/permissions.ts`). Promoting it to `reject`
is gated on validating under 5% false positives against a hand-labeled corpus of
20–30 real extensions, where the label is "permission actually used by
implementation" — not "extension passed review". That corpus is deferred; until it
exists, leave the severity at `fix`.

## Status

Chrome-only, directory or `.zip`/`.crx` input, 33 rules (PERM001-006, PRIV001, MV3001-005, FUNC001-003,
SEC001, DNR001, OBF001, PKG001-004, META001-006, COMPAT001-005).

MV3001 (remotely hosted code, `reject`) covers HTML `<script src="https://…">`, remote
`import`/`import()`, remote `importScripts()`, a remote `src` set on a
`document.createElement("script")` element (`.src =`, `setAttribute("src", …)`,
`Object.assign(…, { src })`), and remote entries in
`chrome.scripting.executeScript({ files })` / `registerContentScripts([{ js }])` /
`updateContentScripts`. Fetching remote JSON/data with `fetch`/XHR is not
remotely hosted code and is never flagged; neither are `img`/`iframe` sources or
computed URLs.

MV3005 (latent remote-code loader) covers what MV3001 deliberately leaves out: bundled
code that *could* load a remote script. A `<script>` element (or `importScripts`) given
a computed `src` is `fix` when the URL is built on a remote prefix
(`"https://cdn/" + v`, including a prefix held in a variable bound only to that string,
`var base = "https://cdn/"; s.src = base + "x.js"`) or the same file also contains a
remote `.js`/`.mjs` URL literal;
the finding names the URL and, when a banner or `vendor/` path identifies it, the
bundled package. Other remote `.js` URL literals in shipped code are `info` (they never
change the verdict). Only `.js`/`.mjs` URLs count, so remote JSON/data endpoints are
never flagged.

SEC001 (DNR security-header stripping) reads static `declarative_net_request` rulesets
and literal `updateDynamicRules`/`updateSessionRules` rules, and flags `modifyHeaders`
that `remove`/`set` `Content-Security-Policy`(-Report-Only), `X-Frame-Options`,
`Cross-Origin-Opener/Embedder/Resource-Policy` or `Strict-Transport-Security`. It is
`fix` when the condition isn't scoped to specific domains and the extension has broad
host access, otherwise `info`.

DNR001 (top-level redirect to another site) uses the same rule reader and flags
`redirect` rules that cover `main_frame` (explicit `resourceTypes`, or
`excludedResourceTypes` that leave it in; Chrome's default never matches top-level loads)
and send the page to a different site: `redirect.url`, `transform.host`, or a literal host
in `regexSubstitution`, compared by registrable domain with the matched `requestDomains`,
anchored `urlFilter` or `regexFilter` domain. Same-site rewrites (https, `www.`,
subdomains, paths) and `extensionPath` redirects are not flagged. It is `fix`, or `info`
when the target site is named in the manifest name/description or the `--listing` text.
Runtime rules added with priority 1000 or more get an extra note, since that is the
publicly reported abuse pattern (Misleading or Unexpected Behavior). Measured: 0 findings
on the Google samples and the 7 release extensions (the samples' same-site `url-redirect`
rule is correctly left alone).

META002 (listing length) flags a manifest `name` over 75 or `description` over 132
characters (counted as characters, not bytes), at `fix`. `__MSG_key__` values are resolved
from `_locales`; the default locale is `fix`, other locales are `info`, because published
extensions in the corpus (SponsorBlock, Stylus, Dark Reader) ship translated descriptions
over 132 characters. META004 (keyword spam, Yellow Argon) checks the name, the description
(default locale) and the store listing's detailed description if you pass it with
`--listing <file>`: a `Tags:`/`Keywords:` line, or 3+ distinct third-party product names
from a curated list (case-sensitive; Google and Microsoft products count once each;
browsers and ambiguous words like Zoom or Edge are not counted; brands in your own
extension name are not counted in its description) is `fix`. A bare run of 6+ short
comma-separated terms is `info`. Measured on the corpus manifests: META004 0 findings,
META002 `fix` only on one archived MV2 sample with an 86-character name. Since v0.12.0 the
bare-list `info` is skipped when the list follows a functional heading, such as
"Supported languages:", "Supported formats:", "Export columns:", "Integrations:",
"templates (…)" or "recognized in …". `Tags:`/`Keywords:`/`Search terms:` blocks and lists
of 3+ third-party product names stay `fix`, even under such a heading.

META001, META003, META005 and META006 (listing assets, since v0.13.0) are `info` or `fix`, never `reject`: listing assets do not stop an extension loading, and 161 of the 312 corpus manifests declare no icons. META001 checks the 128x128 PNG store icon: `fix` when `icons` is declared but has no `"128"` entry, or the `"128"` image is not a PNG or is not 128x128; `info` when no `icons` are declared at all (an icon can also be set in the Developer Dashboard). META003 is `info` when an icon declared for another size (16, 32, 48, ...) is not that many pixels square. META005 is `fix` when the manifest `version` is not 1 to 4 dot-separated integers, each 0 to 65535, without leading zeros and not all zero, and, with `--previous-version <v[,v...]>` (repeatable), when it is not strictly greater than every version given (the store requires a higher version than the published one, and after a rollback higher than every version it has seen). META006 runs only with `--assets <dir>`, a folder of store listing images (one subfolder per locale for localized screenshots): `fix` for a screenshot that is not 1280x800 or 640x400, more than 5 screenshots in one locale group, no screenshots at all, or a folder with no images (since v0.15.0); `info` for a screenshot with transparency, a missing 440x280 small promo tile, a missing 1400x560 marquee promo tile, or a wrongly sized marquee tile (since v0.15.0; a wrongly sized image is recognized as a marquee when its file name contains "marquee", ignoring case, and it is then not counted as a screenshot). An explicitly given but empty `--previous-version` or `--assets` value is a tool error (exit 3). Icon dimensions are read from the image header, including inside `.zip`/`.crx` input. Measured on the corpus (312 manifests, 303 analyzed): META001 161 `info` (no icons declared) and 11 `fix`, META003 16 `info`, META005 0; one verdict changed, `api-samples/tabs/zoom` (icons declared for 16 and 48 only, no 128) from pass to needs fixes.

PRIV001 (privacy disclosure hints, Purple Argon) is `info` only and never changes the verdict
or the exit code. From January 2027 every Chrome Web Store submission and update must select
either "I do not collect any user data" or at least one data-collection category, and give a
valid Privacy Policy URL. Those are Dashboard fields, which are not in the package, so
tabsmith-lint cannot check them. Instead PRIV001 lists what the package itself does that a
declaration should cover: analytics/telemetry SDKs and endpoints ("User activity"); tab URLs
or titles read while the extension makes network requests ("Web history"); page content read
in a file that also makes network requests ("Website content"); bundled third-party analytics
libraries, named by file; plain `http://` request URLs and data put in a request URL; and Web
Push (`PushManager`, push events, the `gcm` permission). With `--listing`, it also hints when
the listing text does not mention a privacy policy. Every PRIV001 message repeats the January
reminder. Measured on the corpus (312 manifests): 24 `info` findings in 20 extensions, 0 verdict
changes.

FUNC003 (`_locales` integrity) flags localization problems that make Chrome refuse to load
the extension, checked against Chrome 156 loading extensions unpacked and against
Chromium's locale-loading source. `reject`: a `_locales/*/messages.json` that Chrome
reads is not valid JSON or not in the format Chrome expects (Chrome accepts `//` and
`/* */` comments, a UTF-8 BOM and `\xHH` escapes, but not trailing commas; every key
needs an object with a `"message"` string); `_locales/` exists but `default_locale` is
missing, or is not a Chrome locale name written exactly (e.g. `english`, `EN`, `pt-BR` or
`pt_br`); `default_locale` is set but `_locales/` or `_locales/<default_locale>/messages.json`
is missing; a manifest field Chrome localizes (`name`, `short_name`, `description`,
`action`/`browser_action`/`page_action` `default_title`, `omnibox.keyword`, command
descriptions, ...) uses `__MSG_key__` that the default locale does not define (keys are
case-insensitive; `@@ui_locale` and the `@@bidi_*` messages are predefined). `fix`: the
default locale folder or a `messages.json` differs only by letter case, which fails on
case-sensitive systems such as Linux and the Chrome Web Store but works on macOS and
Windows. `info`: a non-default locale lacks keys the default locale defines (Chrome falls
back to the default locale), and problems in locale folders Chrome ignores, such as
`pt-BR`, `DE` or `sh` (Chrome only reads supported locale names written as `pt_BR`).
Measured: 0 `reject`/`fix` findings on the 26 localized extensions in the Google samples
(including `_archive`) and the 7 release extensions; 5 `info` findings for incomplete
translations (SponsorBlock, Stylus, FastForward and two archived samples). The archived
`news_i18n` sample's Spanish file uses `\xHH` escapes, which Chrome accepts, so it is not
flagged. Since v0.13.0 FUNC003 also reports, at `reject`, a `__MSG_key__` placeholder in `content_scripts` `matches` or `exclude_matches`, in `storage.managed_schema` or in a `theme.images` path, whether or not the key is defined: Chrome 156 does not substitute placeholders in those fields (checked by loading each case unpacked, defined and undefined), uses the literal text, and refuses to load the extension. A normal localized `name` and `description` is not affected. Measured: 0 new FUNC003 findings on the corpus.

OBF001 (obfuscated code, Red Titanium, `fix`) looks for fingerprints that minifiers
never produce: `_0x`-style hexadecimal identifiers in quantity, javascript-obfuscator's
string-array rotator and hex-index lookups, Dean Edwards' `eval(function(p,a,c,k,e,d)…)`
packer, `eval`/`Function` run on a decoded string (`eval(atob(…))`,
`new Function(String.fromCharCode(…))`), and plain-text strings spelled with `\x`/`\u`
escapes. One finding per file, naming the bundled package from its license banner,
`node_modules/` or `vendor/` path, or the bundler's module comment. Measured precision:
0 findings on 43 popular npm browser packages (lodash, react-dom, vue, chart.js, three,
pdf.js, @babel/standalone, crypto libraries, ... — 12,041 script files), the 7 minified
release extensions and the Google samples; 37 of 38 obfuscated samples flagged.

**Archive input (`.zip`/`.crx`).** Pass the zip you upload to the Chrome Web Store (or a
CRX2/CRX3 file: header, then zip) and every rule runs on exactly what ships. The reader
uses only Node built-ins (no new dependency); it never writes outside a private temp
directory, never follows symlinks, refuses ZIP64/encrypted entries, and caps extracted
code at 512 MiB. An entry that decompresses to more than its zip header declares (a
zip bomb with a lying size, or a corrupt archive) is refused with exit 3 and a message
saying exactly that. Inside an archive, `build/`/`dist/` folders are scanned like any other
code because they ship. If `manifest.json` sits inside a folder in the zip (the classic
"zipped the folder, not its contents" mistake) you get exit 3 with that explanation.
The package rules:

| Rule | Severity | What it flags |
|---|---|---|
| PKG001 | `fix` | `.env*` files, private keys (`*.pem`), `.git`/`.svn`/`.hg`, `node_modules/`, or entries with unsafe (`../`, absolute) paths inside the archive. `node_modules` files the manifest actually loads drop it to `info` |
| PKG001 | `info` | source maps (allowed, but they publish your source), test folders/`*.test.js`/`*.spec.js`, OS junk (`.DS_Store`, `__MACOSX/`, `Thumbs.db`) |
| PKG002 | `info` | `"key"` in manifest.json (a development-only stable-ID field), for directories too |
| PKG003 | `reject` / `info` | archive over the 2 GB package limit / within 10% of it |
| PKG004 | `info` | directory input only: a file references the legacy Chrome Web Store API v1 (`/chromewebstore/v1.1/`, including `/upload/chromewebstore/v1.1/`) |

PKG004 (since v0.15.0) runs on directory input only and reports one `info` finding per file, at the first line containing the exact text `/chromewebstore/v1.1/`. It checks the scripts and HTML pages the linter already scans, plus every `package.json`, `.sh` and `.bash` file and the `.yml`/`.yaml` files in the root `.github/workflows/` folder, within the same directory (parent folders, symbolic links and the usual excluded folders are not searched for these publishing files). From April 6, 2027, v1 requests are blocked unless they include `acknowledgeDeprecation`, and API v1 shuts down on June 30, 2027; see Google's [migration guide](https://developer.chrome.com/docs/webstore/api/migration) for moving to API v2.

PKG001 and PKG003 run on archive input only: a source directory normally contains
`node_modules`, `.git` and tests that never get zipped. Measured: the 295 Google sample
directories with a valid manifest (zipped), 6 real release zips and 2 Chrome Web Store
CRX downloads all gave the same verdict and the same non-PKG findings as the unpacked
directory (a 7th release zip, uBlock's, nests `manifest.json` in a folder and is
correctly refused). The only PKG001 hits were real test folders (`info`).

Firefox/Edge support is on the roadmap. SARIF output and a GitHub Action shipped in v0.9.0 (see [CI](#ci-sarif-and-github-code-scanning)).

Two rules are intentionally conservative in v0.1 (trust is the product): **PERM001**
(unused permission) and **MV3002** (string execution: `eval`/`new Function`) both ship
at `fix` severity, not `reject` — a static linter can't always tell a real problem from
a sandboxed or unreachable one, so they surface for you to verify rather than condemn.
Each is gated behind a single severity constant for later promotion.

COMPAT001-005 (Chrome compatibility, since v0.14.0) flag silent breaks and behavior changes in recent Chrome versions. None of them is a Chrome Web Store policy violation, so they are `fix` or `info`, never `reject`. COMPAT001 (`fix`): `action.default_popup` (and MV2 `browser_action`/`page_action`) or a literal `popup` passed to `action.setPopup()` is a `blob:` or `filesystem:` URL. Since Chrome 158 (stable Nov 17, 2026) popup URLs must use the chrome-extension scheme, so these popups are rejected and a manifest popup makes the extension fail to load. COMPAT002 (`fix`): a declarativeNetRequest rule (static rulesets, or literal rules in `updateDynamicRules`/`updateSessionRules`) matches on the values of a response header (`values`/`excludedValues` in `condition.responseHeaders` or `excludedResponseHeaders`) other than the CORS-safelisted response headers (Cache-Control, Content-Language, Content-Length, Content-Type, Expires, Last-Modified, Pragma) or Content-Encoding, and the extension may not have host access to the requests the rule matches. Since Chrome 158 such rules are skipped for requests the extension has no host access to. It stays quiet when the extension has broad host access (`<all_urls>`, `*://*/*`), when the rule is limited by `requestDomains` or an anchored `urlFilter` to hosts the granted host permissions cover, when the rule only checks whether a header is present, and when the extension has some host access but the rule's host scope cannot be read (whether or not optional hosts are also declared, since v0.14.1). COMPAT003 (`fix`): `web_accessible_resources` has a blanket wildcard (`*`, `/*`, `/**`) and a content script (manifest, dynamically registered, or injected with `executeScript`, plus the modules and CSS they load) uses the extension's `/_favicon/` URL, without `_favicon` being declared explicitly. Since Chrome 158 blanket wildcards no longer expose generated paths such as `_favicon`; extension pages can still load it. COMPAT004 (`fix`): a declarativeNetRequest `modifyHeaders` rule targets the response header `X-Chrome-ID-Consistency-Response` (or `X-Chrome-Manage-Accounts`, unless the rule is limited to hosts other than `accounts.google.com`). Since Chrome 156 (157 for `X-Chrome-Manage-Accounts`) Chrome hides these headers on accounts.google.com and drops such modifications silently. COMPAT005 (`info`): the manifest uses `optional_host_permissions` together with a declarativeNetRequest `modifyHeaders` or `redirect` rule or a webRequest listener. From Chrome 160 (stable Jan 5, 2027) these stop matching requests the extension itself initiates wherever the user withheld the target host, with no error. PERM006 (`info`, since v0.14.0): the manifest sets `mime_types_handler` (or the older `mime_types`). Chrome shows a "Read and display PDF files" permission warning for these extensions and disabled existing installs until users accepted it; Google confirmed on Dec 22, 2026 that this is intentional. Measured on the corpus (312 manifests, 303 analyzed): 0 new findings from COMPAT001-005 or PERM006, no verdict changes.

## Rules

Every rule ID (use them with `--ignore`; SARIF `helpUri` links here).

| Rule | What it flags |
|---|---|
| <a id="rule-compat001"></a>COMPAT001 | The action popup is a `blob:` or `filesystem:` URL, which Chrome 158+ rejects (fix). |
| <a id="rule-compat002"></a>COMPAT002 | A declarativeNetRequest rule matches on response header values of a header other than the CORS-safelisted response headers or Content-Encoding, for requests the extension may not have host access to (skipped since Chrome 158; fix). |
| <a id="rule-compat003"></a>COMPAT003 | `web_accessible_resources` uses a blanket `*` while a content script loads `/_favicon/`, without declaring `_favicon/*` (Chrome 158+; fix). |
| <a id="rule-compat004"></a>COMPAT004 | A declarativeNetRequest `modifyHeaders` rule targets a response header Chrome hides on accounts.google.com, which Chrome 156+ drops silently (fix). |
| <a id="rule-compat005"></a>COMPAT005 | `optional_host_permissions` is used with declarativeNetRequest header/redirect rules or webRequest listeners, which stop matching extension-initiated requests to withheld hosts from Chrome 160 (stable Jan 5, 2027; info). |
| <a id="rule-dnr001"></a>DNR001 | A declarativeNetRequest rule redirects top-level page loads (`main_frame`) to a different site. |
| <a id="rule-func001"></a>FUNC001 | A file referenced by manifest.json is missing or points outside the package. |
| <a id="rule-func002"></a>FUNC002 | A manifest file reference differs only by letter case from the file on disk (breaks on case-sensitive systems). |
| <a id="rule-func003"></a>FUNC003 | Broken `_locales` / `default_locale` / `__MSG_` setup that stops Chrome loading the extension (missing translations in other locales as info), including `__MSG_` placeholders in content script match patterns, `storage.managed_schema` and theme images. |
| <a id="rule-meta001"></a>META001 | The 128x128 PNG store icon is not declared, is not a PNG, or is not 128x128 (info when no icons are declared; never reject). |
| <a id="rule-meta002"></a>META002 | The manifest name is longer than 75 characters or the description longer than 132 (literal or default locale; other locales as info). |
| <a id="rule-meta003"></a>META003 | An icon declared for another size (16, 32, 48, ...) is not that many pixels square (info). |
| <a id="rule-meta004"></a>META004 | The name, description or `--listing` text has a Tags:/Keywords: block or names 3+ third-party products (keyword spam, Yellow Argon). |
| <a id="rule-meta005"></a>META005 | The manifest version is not 1-4 dot-separated integers 0-65535, or is not higher than `--previous-version` (fix). |
| <a id="rule-meta006"></a>META006 | With `--assets`: screenshots that are not 1280x800 or 640x400, not 1-5 per locale group, or transparent, a missing 440x280 small promo tile, a missing or wrongly sized 1400x560 marquee tile, and an assets folder with no images (fix or info). |
| <a id="rule-mv3001"></a>MV3001 | Remotely hosted code is loaded (remote `<script src>`, import, importScripts, injected script, or chrome.scripting files). |
| <a id="rule-mv3002"></a>MV3002 | Strings are executed as code (eval, new Function, string timers). |
| <a id="rule-mv3003"></a>MV3003 | The manifest is Manifest V2, which the Chrome Web Store no longer accepts. |
| <a id="rule-mv3004"></a>MV3004 | The extension_pages content security policy is looser than Manifest V3 allows, or not in the MV3 object form. |
| <a id="rule-mv3005"></a>MV3005 | Bundled code could load a remote script (computed script src built on a remote prefix, or a remote .js URL). |
| <a id="rule-obf001"></a>OBF001 | Obfuscated code (javascript-obfuscator output, packers, eval of decoded strings); minification is fine. |
| <a id="rule-parse"></a>PARSE | A script could not be parsed, so its API usage was not analyzed. |
| <a id="rule-perm001"></a>PERM001 | A declared permission appears unused by the extension's code. |
| <a id="rule-perm002"></a>PERM002 | A chrome.* / browser.* API is used without the permission it requires. |
| <a id="rule-perm003"></a>PERM003 | "activeTab" is redundant with broad host permissions. |
| <a id="rule-perm004"></a>PERM004 | "tabs" is redundant with broad host permissions. |
| <a id="rule-perm005"></a>PERM005 | Broad host access (`<all_urls>`, `*://*/*`) is requested. |
| <a id="rule-perm006"></a>PERM006 | The manifest sets `mime_types_handler` (or `mime_types`), for which Chrome shows a "Read and display PDF files" permission warning (info). |
| <a id="rule-priv001"></a>PRIV001 | Info-only privacy checklist: analytics/telemetry, page URLs or content read alongside network requests, bundled analytics libraries, plain `http://` or data in request URLs, Web Push, and a `--listing` text without a privacy policy. |
| <a id="rule-pkg001"></a>PKG001 | The upload contains files that should not ship (.env, private keys, .git, node_modules, source maps, tests, OS junk, unsafe paths). |
| <a id="rule-pkg002"></a>PKG002 | manifest.json sets "key", a development-only field. |
| <a id="rule-pkg003"></a>PKG003 | The package exceeds, or is close to, the Chrome Web Store 2 GB limit. |
| <a id="rule-pkg004"></a>PKG004 | A directory contains a reference to the legacy Chrome Web Store API v1, which shuts down on June 30, 2027 (info). |
| <a id="rule-sec001"></a>SEC001 | A declarativeNetRequest rule removes or overrides sites' security headers (CSP, X-Frame-Options, COOP/COEP/CORP, HSTS). |

## Telemetry (opt-in, off by default)

tabsmith-lint can send anonymous usage stats, **only if you say yes**. Since v0.8.0 a
built-in endpoint exists (a small Cloudflare Worker with a D1 database,
`https://tabsmith-lint-telemetry.tabsmith-lint.workers.dev/v1/events`), but nothing is
sent until you opt in. Until you answer, a run makes no network request.
Override the endpoint with `TABSMITH_TELEMETRY_URL` or `"endpoint"` in
`~/.tabsmith/config.json` (only `https://`, or `http://localhost` for testing);
`TABSMITH_TELEMETRY_URL=""` makes the tool fully inert.

How it behaves:

- The first **interactive** run asks once: `Send anonymous usage stats to help improve
  tabsmith-lint? (y/N)`. The default is **No**. Your answer is saved in
  `~/.tabsmith/config.json` and you are not asked again.
- `tabsmith-lint --telemetry on` / `--telemetry off` changes the saved answer (also
  accepted alongside a normal lint run).
- `TABSMITH_TELEMETRY=0` (or `false`/`off`) turns it off, whatever was saved.
- In CI (`CI`, `GITHUB_ACTIONS`, etc.) or when stdin/stdout is not a terminal it is
  **off and never prompts**, even if you said yes on your own machine. The only way to
  opt in there is to set `TABSMITH_TELEMETRY=1` explicitly.
- The ping is one HTTPS `POST` after the output is printed, with a 1.5-second timeout.
  It never changes the output or the exit code, and failures are silent.
- `TABSMITH_HOME` moves `~/.tabsmith` elsewhere.

**Exactly what is sent** (the complete payload; see `buildPayload()` in
`src/telemetry/index.ts`):

```json
{
  "schema": 1,
  "id": "3f0c6a5e-6a51-4c1e-9a43-2a3b1d0f9e77",
  "tool": "tabsmith-lint",
  "version": "0.8.0",
  "timestamp": "2026-11-30T15:00:00.000Z",
  "os": "linux",
  "node": "20.11.1",
  "ci": false,
  "rules": { "PERM001": 2, "MV3002": 1 }
}
```

- `id`: a random UUID created the first time a ping is sent, stored in
  `~/.tabsmith/id`. It is not derived from anything about you or your machine; delete
  the file to reset it.
- `os`: Node's `process.platform` (`linux`, `darwin`, `win32`). `node`: the Node.js version.
- `rules`: how many findings each rule ID produced. Only IDs shaped like `PERM001` are
  kept, so no free text can be included.

**Never sent:** file names or paths, code, manifest contents (name, permissions, URLs),
finding messages, usernames, emails or hostnames. The tool does not send your IP on
purpose; any server necessarily sees the connection's IP, and the backend does not
store it.

## License

MIT — see [LICENSE](LICENSE).
