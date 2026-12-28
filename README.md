# Aegis Lens 🔍🛡️

A browser extension (Manifest V3) that turns the page you're on into a security test target — powered by the detection engine ideas from [aegis](https://github.com/sourabhbeni/aegis).

Click the icon on any page and it will:

- **Map attack surface** — extracts every form and URL parameter on the page as test points
- **Probe for SQL injection** — error-based detection across 26 DBMS/XPath/LDAP signatures, boolean-blind differentials, and UNION-based canary confirmation
- **Bypass filters** — 3 evasion levels; levels 2–3 retry blocked probes through 9 WAF-evasion transforms (case games, `/**/` smuggling, char/double encoding, versioned comments, keyword splitting…). Findings name the bypass that worked
- **Probe for reflected XSS** — the full 22-vector catalogue (HTML, attribute-breakout, JS-context, and filter-evasion variants) with canary-based context classification
- **Probe for SSTI** — distinctive-math probes (`{{1337*7331}}`) for template injection
- **Match known CVEs** — banner/body fingerprinting against a curated DB (Heartbleed, CVE-2021-41773, CVE-2021-23017, EOL PHP/Apache/IIS/OpenSSL, vulnerable jQuery, outdated WordPress…)
- **Audit security headers** — missing CSP, clickjacking protection, HSTS, nosniff, referrer policy, version disclosure
- **Find exposed paths** — `/.git/HEAD`, `/.env`, `/phpinfo.php`, `/server-status`, `/.DS_Store`

All probes are **non-destructive detection only** — no exploitation, no data extraction. Findings are graded HIGH / MEDIUM / LOW / INFO with the exact payload and evidence, and export to JSON.

> ⚠️ **Only scan targets you own or have explicit permission to test.** The popup requires a consent checkbox before every scan.

## Install (Chrome / Edge / Brave)

1. Clone or download this repo
2. Open `chrome://extensions`, enable **Developer mode**
3. **Load unpacked** → select this folder
4. Click the Aegis Lens icon on any `http(s)` page

No build step, no dependencies.

## How it works

- `popup.js` injects a self-contained page extractor via `chrome.scripting` (forms, inputs, query params)
- `background.js` (service worker) fires the probes with `fetch` — host permissions let it bypass page CORS — with a 120 ms delay, 12 s timeout, and a 250-request cap per scan
- Responses are matched against DBMS error signatures and canary reflection, findings stream back over a long-lived port

## Project layout

```
manifest.json      MV3 manifest (activeTab, scripting, host_permissions)
popup.html/css/js  UI: target summary, consent gate, evasion level, progress, findings, JSON export
background.js      scan engine: SQLi / XSS / SSTI / headers / CVE / exposures
payloads.js        payload & transform library (ported from aegis)
cves.js            curated known-CVE banner DB + exposed-path probes
icons/             extension icons
```

## Evasion levels

- **1 — Standard**: base payloads only, fastest
- **2 — Filter bypass**: + case/encoding/comment transforms and the first evasion XSS wave
- **3 — Full WAF-evasion**: all 11 transforms and the complete 27-vector XSS catalogue

Transforms run as a second pass only when standard probes are blocked — no wasted requests.

## Limits

- GET/POST form-encoded only; no JSON APIs, no auth flows, no JavaScript-rendered multi-step flows
- Boolean-blind and UNION findings are heuristic — verify MEDIUM/HIGH findings manually
- Time-based SQLi probes intentionally omitted (too noisy for in-browser use)
- The CVE DB is a curated starter set of famous fingerprintable issues, not a full scanner feed

MIT — built for learning and authorized testing.

## Changelog

- **1.2.11** — Community feed update (2026-12-28): 2 new XSS vectors
  (tagged-template `javascript:prompt\`...\`` URI with no call parentheses,
  Synack DOM-XSS filter-bypass writeup Nov 10 2026; parenthesis-free
  `Event.prototype.toString` swap + `onpageshow=alert` SVG vector,
  PortSwigger Research "XSS golfing with AI" Dec 22 2026), 1 new SQLi
  boolean-blind pair (SQL hex-literal oracle `0x61=0x61`/`0x61=0x62`,
  UBIKA WAAP Gateway CVE-2026-149359 hex-literal decoding gap). No new
  SSTI fingerprints, WAF transforms, or CVE entries this week: the WAAP
  issue is a WAF-product decoding gap with no target banner fingerprint,
  and recent WordPress plugin CVEs lacked a reliable version range +
  fingerprint.
- **1.2.10** — Added CVE-2026-151070 banner check (2026-12-21): PHP
  mysqlnd gb18030 SQLi escaping bypass (GHSA-2pc2-jj6q-5rph, CVSS 9.3),
  fingerprinted from X-Powered-By PHP version; affected before
  8.2.37/8.3.38/8.4.29/8.5.14/8.6.1, exploitable only on a gb18030
  mysqlnd connection (caveat noted in the finding).
- **1.2.9** — Community feed update (2026-12-21): 1 new SQLi error probe,
  gb18030 lead-byte quote (`%81%27`, PHP CVE-2026-151070 writeup) for
  multibyte-charset sanitizers. PHP CVE banner entry skipped (version
  range/fingerprint not verified enough to add safely).
- **1.2.8** — Community feed update (2026-12-14): 3 new XSS vectors, all
  from PortSwigger Research "HyperText Mischief Language" (Dec 2 2026,
  HTML-sanitizer bypasses): marker processing-instruction mXSS
  (`<template for>` streaming into a `<?marker?>` inside MathML, where
  `<style>` stops being raw text), AntiSamy conditional-comment close
  (`[if IE]` stripping glues dashes into the browser-recognized `--!>`
  comment end), and dangling-textarea breakout (`</textarea>` hidden in an
  img title, freed when a sanitizer serializes `<textarea/>`). No new SQLi
  base probes, SSTI fingerprints, WAF transforms, or CVE entries this week:
  Ghost Bits and the SunEditor namespaced-tag vector are already in the
  library; the Dec 11 Content-Type/JSON WAF trick is request-level (the
  value-level `jsonwrap` transform already covers this engine's surface);
  SQLSnoop is credential interception, beyond detection; Craft CMS
  CVE-2026-149920, HAXcms CVE-2026-145575 and e107 CVE-2026-97382 have no
  reliable unauthenticated banner/body fingerprint.
- **1.2.7** — Community feed update (2026-11-30): 3 new XSS vectors + 1 new
  WAF-evasion transform (PortSwigger tag-name research, Aug 25 2026 — three
  more retrieval/sink rotations of the tag-name carrier: `location=localName`
  javascript: navigation, `getAttributeNode('onfocus')` retrieval, and the
  `part`-attribute array → `Function`/`eval` sink; Ghost Bits / Cast Attack
  transform — Java char-to-byte narrowing rebuilds U+0127/U+0122/U+01xx
  Unicode into `'`/`"`/ASCII keywords past WAFs, Black Hat Asia 2026). No new
  SQLi base probes, SSTI fingerprints, or CVE entries this week: SeqSQLi /
  WAFFLED are academic with no concrete param-level payloads; Thymeleaf
  CVE-2026-40478, Odoo CVE-2026-130028/130029, UWAS CVE-2026-136241 and
  mssql-mcp CVE-2026-63129 have no reliable unauthenticated banner/body
  fingerprint; the PortSwigger `selectedcontent` clone vector is patched in
  Chrome 153 so it cannot execute in the extension's browser.
- **1.2.6** — Community feed update (2026-11-23): 4 new XSS vectors
  ("context-switching machine gun" mXSS parser-state chain, frankhacks Sep
  2026; `<video onloadstart>` self-firing media handler and ES6 module
  `import('data:...')` script execution, 2026 XSS cheatsheet roundup;
  minus-operator JS-string breakout `'-...-'` for semicolon-blocking
  filters, Root-Me writeup Nov 18 2026), 1 new SQLi boolean-blind pair
  (column-existence oracle — real vs nonsense column, mll.sh), 1 new CVE
  entry (DOMPurify CVE-2026-41238, 3.0.1–3.3.3, fingerprinted from the CDN
  version string in the page body). No new SSTI fingerprints or WAF
  transforms this week: XML-entity WAF bypasses are already covered by the
  xmlentities transforms; blob: URL iframe/object payloads can't be authored
  as literal URLs; ModSecurity CVE-2026-104269, ERPNext CVE-2026-134372,
  Solidres CVE-2026-129424 and the SuiteCRM batch have no reliable
  unauthenticated banner/body fingerprint.
- **1.2.5** — Community feed update (2026-11-16): 2 new XSS vectors + 1 new
  WAF-evasion transform (PortSwigger tag-name JS reconstruction — `localName`
  pulls the payload out of the tag name into `onfocus`, Aug 25 2026 research;
  `oncontentvisibilityautostatechange` self-firing handler from the PortSwigger
  XSS cheat sheet's no-interaction list; Unicode-normalization quote encoding
  — fullwidth `'`/`"` that NFKC backends normalize back, AppCheck/BWAFSQLi).
  No new SQLi base probes, SSTI fingerprints, or CVE entries this week: Craft
  CMS CVE-2026-123488 and the SuiteCRM batch still have no reliable
  banner/body fingerprint, and Revive Adserver CVE-2026-107662 is
  authenticated blind SQLi with no verified unauthenticated version
  disclosure.
- **1.2.4** — Community feed update (2026-10-19): 3 new XSS vectors
  (`<details>` ontoggle with `atob` bracket-notation payload — no quotes,
  parens, commas or banned keywords, Intigriti May 2026 SCA challenge;
  obscure-event-handler vector `<!--><h2 onpointermove>` that slips past
  filters stripping only onload/onerror/onclick, Synack SAP Concur writeup;
  CSS backslash-escape `@\69mport` keyword obfuscation, Wiz CVE-2026-28348
  bleach writeup). No new SQLi probes, SSTI fingerprints, or WAF transforms
  this week: Claroty JSON-bypass and PortSwigger XML-encoding techniques are
  already covered by existing transforms, edge-vs-origin normalization tricks
  are path-level (not param probes), and no new CVE met the version-range +
  reliable-fingerprint bar (skipped PeopleSoft CVE-2026-35273, Tactical RMM
  CVE-2025-69516 — no verified banner fingerprints).
- **1.2.3** — Community feed update (2026-10-12): 3 new XSS vectors (missing
  `javascript:` URI classics: anchor `href`, iframe `src`, form `action`),
  3 new SSTI engine fingerprints (FreeMarker `[=]` alt delimiter, Razor
  `@(...)` expression, Thymeleaf `[[...]]` inline — all yield SSTI_EXPECTED),
  1 new SQLi error probe (double-URL-encoded quote `%2527` for double-decode
  paths), 1 new SQLi boolean-blind pair (scientific-notation `1e0`/`1e1`
  oracle, @ptswarm/GoSecure 2026). No new level-3 WAF transforms this week:
  candidate whitespace/keyword transforms are no-ops against EVADE_BASE, and
  no new CVE met the version-range + reliable-fingerprint bar (skipped
  Guardium CVE-2026-80381, PHPNuxBill CVE-2026-108107, WP Data Access
  CVE-2026-95605).
- **1.2.2** — Community feed update (2026-10-05): 3 new XSS vectors (SVG
  `<animatetransform onbegin>` animation-event vector, HTML-entity `&apos;`
  quote breakout for backslash-escaped JS strings, namespaced `<a:b>`
  sanitizer-bypass tag from the SunEditor CVE-2026-59167 writeup), 2 new SSTI
  engine fingerprints (Apache Velocity `#set`, Smarty3 `{if}`), 1 new level-3
  WAF transform (form-feed whitespace), 1 new SQLi error probe (lone
  backslash escape, Roundcube CVE-2026-48842 pattern).
- **1.2.1** — Community feed update (2026-09-28): 2 new XSS vectors (SVG `<animate>`
  href hijack bypassing event-handler + href filters, `<noscript>` mutation-XSS breakout),
  1 new SSTI `{% if %}` tag probe (Django-family incl. Pongo2/Go templates, Nullcon 2026
  research), 1 new level-3 WAF transform (XML decimal-entity keyword encoding, PortSwigger
  XML-encoding lab), 1 new SQLi boolean-blind pair (strcmp synonym-function oracle).
- **1.2.0** — Community feed update (2026-09-26): 5 new XSS vectors (marquee, video/audio
  onerror, input autofocus, nested math-namespace breakout), 4 new SSTI engine fingerprints
  (ERB/EJS, Mako/Pebble, Thymeleaf, Jinja2-vs-Twig distinguisher), 2 new level-3 WAF transforms
  (JSON-wrap blind from Claroty research, XML hex-entity keyword encoding), auth-bypass
  tautology probe. Request cap math updated automatically via `planCounts`.
- **1.1.0** — Full payload arsenal: 9 evasion transforms, UNION/SSTI probes, curated CVE DB.
