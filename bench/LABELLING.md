# How the findings were labelled

First pass by Claude (2026-11-28), to be reviewed. Labels live in
`truth/<app>.json` under `labels`, keyed by finding fingerprint.

**tp** means the rule's claim is true for that evidence: the URL really is an
endpoint, the component really is exported without a permission. It does
not mean "exploitable". **fp** means the evidence does not show what the rule
says. When the evidence cannot settle it, the finding stays unlabelled
rather than guessed.

| Rule | tp when | fp when |
|---|---|---|
| NET-010 | a backend, OAuth or tile-server URL the app calls | OAuth scope IDs (`googleapis.com/auth/…`), doc links in bundled `.md` |
| NET-001 | the app plausibly fetches it over http (tile server, mail autoconfig) | namespaces, DTDs, scheme IDs, license/homepage links, library metadata |
| CFG-001, CFG-002, CFG-006, CFG-007, NET-002, PERM-001, PERM-004, SCP-001, SCP-004, BIN-004, BIN-005 | the manifest/binary says so (spot-checked against the raw XML) | — |
| CFG-005 | a staging/dev host the app contacts (`staging.tasks.org`, `auth-stage.tb.pro`) | dev hosts inside a URL-pattern list (FairEmail `debounce.json`) |
| PRI-001 | the app declares `READ_PHONE_STATE`, without which `getDeviceId` fails | no such permission (compat-library reference only) |
| STO-003 | the app stores downloads/exports/attachments on external storage | UnCrackable apps (library reference only) |
| BIN-002 | the app's own classes keep their names (InsecureBankv2, UnCrackable L3) | UnCrackable L1/L2, renamed by R8 |
| BIN-003 | the app lacks root detection | UnCrackable apps, which have it |
| CRY-001, CRY-004, CRY-005, CRY-011 | an exact transformation string (`AES/ECB/PKCS5Padding`, `RC4`) | catalog entries (`Alg.Alias.*`), error messages, the JDK disabled list, a regex that *blocks* RC4 |
| IPC-004 | — | bare `checkCallingOrSelf…Permission` references, no IPC gate in sight |
| PERM-003 | the permission combination exists | Tasks' "location tracking without need": it needs location for reminders |
| PERM-002 | — | WRITE_EXTERNAL_STORAGE that the app does use |
| NAT-009 | `libsqliteJni.so`: full of stack buffers, so no canary import means no canaries | — |
| INP-002, NET-006, NET-008 | — | an error message; an ExoPlayer codec option; loopback `127.0.0.1` |
| SCP-002, SCP-003, STO-004, PRI-002, SEC-002, CRY-003 | the library/API/key is really there | — |

Left unlabelled (20): PRI-005 (FLAG_SECURE is an inlined int, so its absence
from strings proves nothing), NAT-009 on `libdatastore_shared_counter.so` (too
small to know whether any function needed a canary), PERM-002 for
InsecureBankv2's contacts and storage read (use not verifiable without
decompiling), BIN-002 on the UnCrackable iOS app.

Second pass (2026-11-29, 20 more F-Droid apps), same criteria, plus:

| Rule | tp when | fp when |
|---|---|---|
| NET-001 | OCSP/CRL/AIA certificate URLs, WPAD, `.onion` mirrors over Tor, image-host templates | XML/XMPP namespaces, WebRTC `rtp-hdrext` IDs, slf4j/logback doc links, homepages, Brotli dictionary fragments |
| NET-010 | backends, store APIs read from Dart code (`libapp.so`), OAuth token endpoints | OAuth scope IDs, XSD/schema namespaces, Flutter API docs |
| PRI-001 | exact `getDeviceId`/`getImei`/`getSubscriberId…` in an app with `READ_PHONE_STATE` | substring hits: `sGetDeviceIdMethod`, `…WidgetDeviceIdPref`, `getDeviceIdleController`, a server's `getMacAddress` |
| BIN-003 | no root detection | Amaze and Material Files, which detect root to offer root features |
| NAT-009 | — | Obtainium's `libapp.so`: a Dart snapshot, not C code |
| SCP-002 | `AndroidHttpClient` or `org/apache/http/client|impl|conn` classes referenced | Aurora's own `…gplayapi.network.DefaultHttpClient`, a jar path string |
| SCP-003 | — | bare `PathClassLoader`/`BaseDexClassLoader` type references |
| CRY-002, CRY-003 | App Manager's "MD5 (unreliable)" checksum | Guava's `Hashing.md5()`/`Hashing.sha1()` messages |
| NET-004 | KDE Connect's `trustAllCerts` (self-signed device certs by design) | — |

Unlabelled: STO-003 for DAVx⁵ and Gotify (whether they store data externally
is not visible), NAT-009 on Amaze's small `librootoperations.so`, PERM-002 for
ConnectBot.

Bytecode findings (2026-11-29, `evidence_type: "bytecode"`),
same criterion, checked against a dump of each method's calls (69 labels:
68 tp, 1 fp):

| Rule | tp when | fp when |
|---|---|---|
| NET-018 | a literal `true` reaches `setJavaScriptEnabled` | — |
| STO-004 | the app (or an SDK in it) opens framework SQLite | — |
| STO-001 | the key or value is a password, token, API key, or password hash | App Manager's `PROCESS_TOKEN`, a per-process session tag |
| CRY-006 | a literal or zero array reaches the IV, including spec-mandated zero IVs (PuTTY v2 keys, BouncyCastle key wrap, FairEmail Send's single-use key) | — |

Taint findings (IPC-001, INP-001, INP-002, INP-004 with
`evidence_type: "bytecode"`) are tp when the traced Intent value really
reaches the sink in an exported component: Fossify Notes' `S()` opens
`getStringExtra("real_file_path_2")` as a `File`. A path that goes through
the app's own sanitizer (Amaze's `Utils.sanitizeInput`) is not reported.

Generous edge: library code counts (BouncyCastle's zero IVs, a GMS token in
prefs), and code R8 merged into library classes is labelled by what it does
(Amaze's fixed GCM IV turns up in `org.slf4j.helpers.Util`). LOG-001 and
CRY-008 fire on no clean app.

React Native apps (2026-11-30): Jitsi Meet (plain JS bundle) and Standard
Notes (Hermes bundle, plus a bundled web app), same criteria, plus:

| Rule | tp when | fp when |
|---|---|---|
| NET-010 | the app's backend (`api.standardnotes.com`, also read from the Hermes string table), analytics and YouTube APIs | doc links (Telerik) |
| NET-001 | certificate URLs embedded in WebRTC's root store (CRL, OCSP, AIA, CPS), as with Obtainium's GoDaddy repository | XMPP and PDF/A namespaces, WebRTC `rtp-hdrext` IDs, React Native dev-server templates (`http://%s/status`, debug builds only), doc links, an example URL in help text and its translations |
| NET-008 | — | the same example Tailscale IP in help text |
| CRY-002, CRY-003 | an MD5 or SHA-1 implementation or call in bundled JS (js-md5, SCRAM-SHA-1, XEP-0115 caps, SJCL HMAC-SHA1, `unsafeSha1` for legacy salts) | — |
| PRI-001 | `WifiInfo.getMacAddress` (react-native-device-info) in an app with `ACCESS_WIFI_STATE` | — |
| INP-002 | — | JavaScript's `new File([blob], name)`, a Blob constructor |
| LOG-001, LOG-002 | — | lodash's template `print()`, a parser's "Stuck with token", a Prism grammar, an SDP fingerprint |
| SEC-006, SEC-009, NET-006, CFG-005 | — | an `apiKey=` parameter name, a match across two strings (`'a=ice-pwd:'`), a "pin" in a debug message, MySQL docs and a public suffix list comment |

Unlabelled: STO-003 in both (external storage use not visible), NAT-009 on
`libc++_shared.so`, `http://www.android.com/` (source unknown) and Standard
Notes' crypto-js `random(8)` (secure or not depending on the version).

Training apps (2026-12-01): AndroGoat 2.0.1, OVAA 1.0.0, Damn Vulnerable
Bank 1.1.0 and InsecureShop 1.0, the APKs their authors publish. Their recall
is scored per published weakness (`documented` in each truth file), not per
rule:

1. Every weakness in the app's README list was mapped to a masa rule using
   only the README and the rule catalogue, before looking at masa's output.
   A weakness gets a rule when that rule's claim covers it (a WebView setting
   that allows file-URL access belongs to NET-013 even though NET-013 only
   checks `setAllowUniversalAccessFromFileURLs` today); otherwise it gets no
   rule and the reason.
2. Each weakness was confirmed in that APK independently of masa's rules, from
   a dump of each method's calls and strings, the decoded manifest and XML
   resources, and `resources.arsc`.
3. `where` names the class, string or file a finding must mention. A rule
   firing somewhere else in the app does not count: AndroGoat's LOG-001 on
   `CloudServicesActivity` does not find the logging exercise in
   `InsecureLoggingActivity`.

Protections the apps ask you to bypass (root, emulator and debugger
detection, certificate pinning, obfuscation) are not weaknesses and are left
out. One README item, OVAA's log access, was split in two (the exported
service; credentials in `Log.d`). Findings follow the criteria above; the
only fp is InsecureShop's stackoverflow link in an error message. OVAA's
INP-004 in `WebViewActivity` (a non-exported activity reading the URL its
exported deep-link activity forwards) and LOG-001 on `LoginData` (logged
whole; its `toString()` prints the password) are tp. Unlabelled:
PRI-005, NAT-009 on the apps' small native helpers, and Damn Vulnerable
Bank's STO-003.

New rules (2026-12-02): CFG-010, IPC-007, IPC-008, SEC-012 and bytecode
STO-002 are tp when the code or resource does what the rule says: a
`<root-path>` in a paths file, a broadcast on the app's own action with
extras and no target, the caller's Intent passed to `setResult()`, a pool id,
`setReadable(true, false)`. NET-003/NET-017 newly found in shrunk resources
(`res/8G.xml`) are tp: each is the app's own config, checked by decoding it.

Cordova app (2026-12-02): Acode 1.13.5, the F-Droid build of a Cordova code
editor, same criteria (now 50 tp, 16 fp, 3 unlabelled: NET-004 is no
longer reported, INP-005 was added), plus:

| Rule | tp when | fp when |
|---|---|---|
| CFG-011, CFG-012 | the compiled `config.xml` (here `res/ZW.xml`, renamed by resource shrinking) has `<allow-navigation href="http(s)://*/*">` / `<access origin="*">` | — |
| NET-001 | the in-app preview of the user's local server (`http://${host}:${port}`) | SVG namespaces (Inkscape, Creative Commons), JSON-schema ids, an attribution link in an SVG comment, CLDR doc links |
| NET-004 | — | Cordova's `SystemWebViewClient.onReceivedSslError`: `proceed()` only when `ApplicationInfo.flags & FLAG_DEBUGGABLE` (checked in the bytecode), and the build is not debuggable. Since 2026-12-03 masa recognises that guard and no longer reports it |
| CRY-006 | — | a minified JS variable named `iv` holding "Canceled" |
| NET-007, NET-014 | — | doc comments in `cordova.js` |
| SCP-003 | the exec plugin's `Executor.loadLibrary(path)`, which loads a native library from any path | — |

Unlabelled: PRI-005, and two URL normalisations that prefix `http://` to a
user-entered link (whether a fetch follows is not visible).

Capacitor app (2026-12-03): Logseq 0.10.15, the F-Droid build, same
criteria (now 51 tp, 18 fp, 5 unlabelled over 74 findings, 70 distinct
fingerprints: some evidence repeats in one file), plus:

| Rule | tp when | fp when |
|---|---|---|
| CFG-005 | the `api-dev.logseq.com` sync backend compiled into `librsapi.so` next to production | `logseq-connectivity-testing-prod`, a production connectivity-check bucket |
| CFG-012 | the compiled Cordova config Capacitor ships (`res/ZW.xml`) has `<access origin="*">` (Capacitor enforces no network allow-list either) | — |
| INP-005 | PixiJS's generated uniform-sync functions; `eval` of the user's `custom.js` | — |
| INP-006 | Excalidraw's and reveal.js's messages to embedded iframes | — |
| NET-004 | — | Cordova's `onReceivedSslError`, debuggable builds only (as in Acode; no longer reported since 2026-12-03) |
| LOG-001, CRY-007 | — | Mixpanel logging its public project token; a "decrypt-pwd failed, salt:" error message |
| SEC-009, SEC-010, PRI-002 | — | German UI strings ("Passwort"), "Your username:", a Mixpanel icon name |

Unlabelled: NAT-009 on the Rust `librsapi.so` (Rust does not use C stack
protectors; whether any linked C needed one is not visible), PRI-005.

JavaScript rules (2026-12-02), INP-005 and INP-006, first fired only in
Standard Notes' bundled web app (6 findings, all tp), then in Logseq (5), and
after the review fixes also in Acode (its console's `window.eval(t)` of what
the user types) and Jitsi Meet (`eval` of the config text it fetches from
its server): 13, all tp. INP-005 is tp when the code
really is built from data: i18n plural rules compiled with `new Function`,
kendo's `new Function("return "+t)`, d3's row parser, a `setImmediate`
polyfill that turns a string into a function. INP-006 is tp when a message
goes to another window with `"*"`: the editor iframe (`this.window`) and the
parent window. Constant code (`new Function("return this")`) and posting to
the app's own window are excluded by the patterns, not labelled fp.

Review fixes (2026-12-03): CFG-013 now reads the bytecode and fires once,
on Standard Notes' `MainApplication.onCreate`. It is fp: the call runs only
when the package name equals `com.standardnotes.dev`, a development flavour,
and this build is `com.standardnotes`. Since 2026-12-06 masa recognises
that guard (a comparison with another package's name) and no longer reports
it. Logseq's CFG-012 is no longer
reported (Capacitor's generated `config.xml`), nor Obtainium's NAT-007 (a
Dart snapshot has no relocations for RELRO to protect).

More hybrid checks (2026-12-04): CFG-014 fires on Acode and Logseq, both tp:
neither entry page (`assets/www/index.html`, `assets/public/index.html`)
sets a Content-Security-Policy, by `<meta>` or otherwise. CFG-015, CFG-016,
CFG-017 and LOG-003 fire on no benchmark app (Acode's `<allow-intent>`
entries are Cordova's per-scheme template; neither Capacitor config sets
`server.url` or `loggingBehavior: "production"`).

## Review (2026-11-29)

The labels above were all judged by one labeller (Claude). To estimate their
error, 60 labelled findings were drawn at random (seed 2026, from 1,040) and
re-checked against evidence independent of masa and of the first pass:
MobSF's jadx decompilation, its manifest parser and its binary analysis.

| Result | Findings |
|---|---:|
| Confirmed | 56 |
| Inconclusive | 4 |
| Contradicted | 0 |

The four inconclusive ones are tp labels where the string is real but the
app's own use is not shown: KeePassDX's exact `"DES"` and `"rc4"` (MobSF
finds no weak-cipher code; likely library algorithm names), F-Droid's
STO-003 (external storage only inside logback/ACRA) and NetGuard's PRI-001
`getDeviceId` (no device-ID code). They point at the generous edge of the
criteria: an exact transformation string, or an API reference in an app that
holds the permission, is counted as use.

The ground truth (`expected`) for InsecureBankv2 and UnCrackable L1 was
verified against decompiled code too: all 14 entries hold (see `_note` in
each truth file).

MobSF's binary analysis also settled six NAT-009 findings that had been left
unlabelled (`libdatastore_shared_counter.so` in Tasks and K-9): MobSF reports
no stack canary on exactly the ABIs masa flagged.

Corrections after the first pass: UnCrackable L3's BIN-002 is tp (its Java
classes are not renamed; its protection is native), and the exact `RC4`/`rc4`
strings are tp, as the CRY criterion says.

The unlabelled findings (2026-12-06): 71 of the 77 left unlabelled above
were settled from the APKs themselves, with a script over each method's
bytecode and `readelf` on the native libraries, not from masa's evidence.

| Rule | tp when | fp when |
|---|---|---|
| PRI-005 (28 tp, 6 fp) | no class of the app's own sets `FLAG_SECURE` (`addFlags`/`setFlags` with `0x2000`, or `LayoutParams.flags`); Compose's `PopupLayout` copying a popup's own policy does not count | the app's own code calls `addFlags(0x2000)`: Aegis, Aurora Store, FairEmail, Conversations, F-Droid, RedReader. masa looked for the string `FLAG_SECURE`, which compiles to an int; it now reads the call from the bytecode and no longer flags these six |
| STO-003 (8 fp) | — | only libraries call the API: androidx `FileProvider` (DAVx⁵, Gotify), React Native disk-space and WebView camera helpers (Jitsi), Bluestacks emulator detection that checks a shared folder (Damn Vulnerable Bank) |
| NAT-009 (12 tp, 8 fp) | C or C++ with no `__stack_chk_fail` import: `libc++_shared.so` (Standard Notes, Jitsi), RootBeer's `libtool-checker.so`, `libovaa.so`, `libdatastore_shared_counter.so` (Obtainium), as with Tasks and K-9 | Rust libraries, which rustc builds without stack protectors and which hold no C code: Logseq's `librsapi.so`, Amaze's `librootoperations.so` (as with Obtainium's Dart `libapp.so`) |
| NET-001 (4 fp) | — | `http://www.android.com/` is SoLoader comparing `java.vendor.url` to detect Android (Standard Notes, Jitsi); Acode's two are link normalisers that prefix `http://` to schemeless link text |
| PERM-002 (2 tp) | InsecureBankv2's `READ_CONTACTS` (only Play services strings mention contacts); ConnectBot's `WRITE_EXTERNAL_STORAGE`, with no `maxSdkVersion` and no external storage API in its code | — |
| CRY-010 (2 tp) | Standard Notes' FileSafe bundles crypto-js 3.x, whose `WordArray.random` is `Math.random`, for the passphrase KDF's salt | — |
| BIN-002 (1 tp) | UnCrackable iOS L1 keeps `AppDelegate`, `ViewController`, `buttonClick:`; only its secret functions are renamed | — |

Still unlabelled (6): Standard Notes' STO-003. react-native-fs and
react-native-share call the external storage APIs, but whether the app's
Hermes bytecode uses those paths is not visible.

Known bias: findings of a rule listed in an app's `expected` count as tp
without a label (see `run.py`), which flatters NET-001 on InsecureBankv2.

## iOS training apps (2026-12-06)

iGoat-Swift (OWASP, the IPA in its repository), DVIA-v2 (the IPA in its
repository) and UnCrackable iOS Level 2 join the corpus. Their `documented`
lists follow "Training apps" above, with two differences:

- The READMEs list categories only, so the lists come from the exercises
  each app ships: iGoat's in-app catalogue (`Assets.plist`, 26 weaknesses
  after leaving out the exercises marked TBD, one with no class in this
  build, a safe example, a utility and the protections), and DVIA-v2's
  README categories split into the screens it has for each (26).
- `where` is the exercise's view controller (`SQLInjectionExerciseVC`), or
  the URL, table or URL scheme that identifies it (`localhost:8081/checkout`,
  `creds`, `iGoat`). A string-level hit somewhere else in the binary does not
  count.

Each weakness was checked in the Mach-O (strings, Objective-C classes and
selectors, imports, symbols), never by running the app.

Labels follow the criteria above. iOS specifics:

| Rule | tp | fp |
|---|---|---|
| NET-001 | Google Analytics' `http://…/collect` endpoints, Couchbase Lite's URL template | tutorial and donation links (DVIA's highaltitudehacks.com posts, damnvulnerableiosapp.com, a `http://google.com?` link), and Apple's OCSP/CRL/CA URLs from each binary's code-signature certificates, which the app never fetches |
| NET-004 | — | `kCFStreamSSLAllowsAnyRoot`: CocoaAsyncSocket references the key to refuse it ("Security option unavailable") |
| NET-010 | Flurry, Yahoo login, Parse and Mixpanel endpoints | Realm's property-type error messages |
| SCP-004 | the app's own `Info.plist` | an embedded framework's `Info.plist`: its `MinimumOSVersion` is not the app's |
| BIN-003 | — | UnCrackable L2 detects jailbreaks (`/Applications/Cydia.app`, `/etc/apt`), like L1 |
| CRY-002, CRY-003, PRI-002, PRI-001, BIN-004 | the import, SDK or flag is really there | — |

Baseline before any code analysis (strings, plists and Mach-O headers only):

| App | Documented, with a rule | Found | Findings | Precision |
|---|---:|---:|---:|---:|
| iGoat-Swift | 14 | 1 (URL scheme) | 8 | 7/8 |
| DVIA-v2 | 13 | 2 (URL scheme, Flurry) | 100 | 52/100 |
| UnCrackable-iOS-L2 | 0 | — | 4 | 3/4 |

iOS precision with L1: 56% (65/116). Missed, by rule: STO-004 (Core Data,
SQLite, YapDatabase, Couchbase Lite in both apps), STO-006 and STO-007
(NSUserDefaults and plist exercises in both), LOG-001 (device logs in both),
NET-018 (both web-view injection screens), NET-001 (iGoat's remote
authentication and server communication, DVIA's network screen), INP-001,
CRY-008 and NAT-004 (iGoat), and ATH-003, SEC-009 and CRY-003 (DVIA).

Two causes stand out. The strings of a fat binary (iGoat-Swift and L2
carry armv7 and arm64) were never scanned: `native.macho_info` keeps them
per slice and leaves the top-level list empty. And a string match cannot
name the screen it belongs to. Stages 1 and 2 of
`docs/superpowers/specs/2026-12-06-ios-code-analysis-design.md` are judged
against these numbers.

## iOS code analysis (2026-12-07)

After stages 1 and 2 (Mach-O reading, call checks for CRY-002, CRY-003,
STO-008, STO-009 and NET-020, fat-binary strings, code signature left out):

| App | Documented found | Findings | Precision | Before |
|---|---:|---:|---:|---|
| iGoat-Swift | 1 of 14 | 30 | 27/30 | 1 of 14, 7/8 |
| DVIA-v2 | 2 of 13 | 78 | 50/78 | 2 of 13, 52/100 |
| UnCrackable-iOS-L2 | — | 6 | 6/6 | 3/4 |
| UnCrackable-iOS-L1 | — | 4 | 3/4 | 3/4 |

iOS precision is 73% (86/118), up from 56% (65/116). DVIA-v2's 22 fewer
findings are the string matches of `CC_MD5`/`CC_SHA1` symbol names, now one
finding per calling method (streaming `_Init/_Update/_Final` calls included). The precision rise has three causes, not one:
the call checks, the code signature's certificate URLs leaving the string
scan, and STO-009 needing a write; DVIA-v2's true positives went from 52 to
50 as symbol-name matches gave way to calling methods. Documented recall did not move. The list
for stages 3 and 4:

- STO-004: Core Data, SQLite, YapDatabase and Couchbase Lite in clear (both
  apps): needs the store's open call and the absence of a key.
- STO-006, STO-007: NSUserDefaults and plist writes of credentials (both):
  needs the value passed to `setObject:forKey:` / `writeToFile:`.
- LOG-001: device logs (both): needs the argument of `NSLog`/`print`.
- NET-018: web-view injection (both): needs `loadHTMLString:` fed by input.
- NET-001: iGoat's two `localhost` endpoints (the rule leaves localhost
  out) and DVIA's `http://example.com/` (found as a string, but the finding
  names no screen).
- INP-001, CRY-008, NAT-004 (iGoat), ATH-003, SEC-009, CRY-003 (DVIA): the
  SQL concatenation, the literal key, `random()`, `evaluatePolicy` without a
  keychain item, and the literal password. DVIA's PIN is not hashed with
  `CC_SHA1` but derived with `CCKeyDerivationPBKDF` (SHA-1 PRF) in
  `BrokenCryptographyPinDetailsViewController`: CRY-003 has no check for a
  PBKDF2 PRF yet.

New criteria:

| Rule | tp | fp |
|---|---|---|
| CRY-002, CRY-003 | a method that calls `CC_MD5`/`CC_SHA1` (Flurry, Google Analytics, CocoaLumberjack, RNCryptor's OpenSSL key derivation, a WebSocket handshake) | — |
| NET-020 | iGoat's UIWebView screens | — |
| STO-009 | — | CocoaLumberjack comparing a level to `NSFileProtectionNone`, Couchbase Lite mapping an option to one of four classes (no longer reported: the rule now needs None as the only class and a file-attribute write) |
| NET-001 | iGoat's `http://s3…amazonaws.com/…/catty.gif` | the project's GitHub link |

## iOS code analysis, stages 3 and 4 (2026-12-07)

Stages 3 and 4 follow values inside each function (`masa/iosflow.py`):
literals (C strings, CFStrings, Swift small and large strings), constants,
call results, a text field's `text` and a URL handler's parameters, through
registers, frame slots and object fields. The checks in `masa/ioschecks.py`
judge what a call receives: STO-004, STO-006, STO-007, PRI-004, CRY-001,
CRY-003 (PBKDF2 PRF), CRY-004, CRY-005, CRY-006, CRY-008, SEC-009, LOG-001,
NET-018, INP-001, NET-001, ATH-003 and NET-004.

| App | Documented found | Findings | Precision | Before |
|---|---:|---:|---:|---|
| iGoat-Swift | 7 of 13 | 43 | 40/43 | 1 of 14, 27/30 |
| DVIA-v2 | 8 of 13 | 83 | 58/83 | 2 of 13, 50/78 |
| UnCrackable-iOS-L2 | — | 6 | 6/6 | 6/6 |
| UnCrackable-iOS-L1 | — | 4 | 3/4 | 3/4 |

iOS precision is 79% (107/136), up from 73% (86/118); Android stays at 87%.
A URL found by both the code and the string scan is reported once.
DVIA-v2 is scanned in 11 s, its 16 MB Realm framework included.

Truth corrections from binary evidence, made before reading the new findings
for those rules:

- iGoat-Swift "Random key generation with random()" (NAT-004): the
  `RandomKeyGenerationExerciseVC` code derives its key from
  `identifierForVendor`, and no app function calls `random`, `rand` or
  `arc4random`. The entry now has no rule, with that reason, and NAT-004 is
  no longer an expected rule for the app.
- DVIA-v2 "Touch ID / Face ID bypass" (ATH-003): `evaluatePolicy` is called
  in `TouchIDDetailsViewController` and `TouchIDAuthentication`;
  `TouchIDBypassViewController` is the menu screen. `where` is now
  `TouchIDDetail`.

Documented weaknesses still missed, and why:

- iGoat NET-001 (`localhost:8080/igoat/token`): the URL text is assembled by
  string interpolation in one function and turned into a `URL` in another;
  flow across functions is a non-goal.
- iGoat STO-007 (`Credentials.plist`): the plist ships in the bundle and is
  copied, never written with credentials.
- iGoat CRY-008: the key literal and `CCCrypt` sit in different methods.
- iGoat INP-001, NET-018 and LOG-001, DVIA NET-018: the input does not reach
  the call within one function as the pass sees it (it crosses a closure or
  a helper); not traced.
- DVIA LOG-001: the logged object crosses into a completion closure.
- DVIA STO-006: the text-field value is lost through Swift's bridging calls
  before `setObject:forKey:`.
- DVIA STO-004 (Core Data): the managed object reaches `setPassword:` through
  Swift dynamic casts the pass does not follow.
- DVIA CRY-003: the PBKDF2 PRF is not a constant at the call.

New criteria:

| Rule | tp | fp |
|---|---|---|
| STO-004 | a store opened with no key: SQLite with no `sqlite3_key` import, YapDatabase with no cipher key block, Couchbase Lite with no encryption key, a Core Data object given a password | — |
| STO-006 | a defaults setter whose key is one literal naming a secret ("PIN"), or whose value is text-field input | — |
| STO-007 | a file write of a credential (DVIA's plist "password") | a write whose bytes are encrypted input and whose quoted literal is an alert text ("Please enter a password") |
| SEC-009 | a literal passed as a `password:` argument (RNCryptor's `encryptData:withSettings:password:error:`) or to a password setter (`coredbpassword`) | — |
| ATH-003 | a method calling `evaluatePolicy:localizedReason:reply:` in an app with no `SecAccessControlCreateWithFlags` | — |
| LOG-001 | `print` of a text field's input (iGoat's SSN); an SDK logging a request body that holds the app's API key | — |
| NET-001 | an `http://` literal reaching `URL(string:)` / `URLWithString:` in app code (localhost endpoints included) | the project's GitHub link; Couchbase Lite's `http://%@…` template |

## iOS branch joins and local writes (2026-12-09)

The causes noted above for the iOS misses were wrong for five of them. The
pass read each function top to bottom, so Swift's "field is empty" and nil
branches overwrote the field's text before the sink (iGoat device logs,
DVIA NSUserDefaults and Core Data); and Swift string interpolation writes
its buffer through the address of a local, which the pass did not follow
(iGoat SQL injection and XSS). The pass now joins the saved state at branch
targets (slots and callee-saved registers), restarts from it after `b` and
`ret`, and adds a call's labels to a local whose address it receives (sp or
fp relative). LOG-001 no longer counts an error message that names a secret
("Error reading password from keychain - ") as logging it.

| App | Documented found | Findings | Precision | Before |
|---|---:|---:|---:|---|
| iGoat-Swift | 10 of 13 | 47 | 43/47 | 7 of 13, 40/43 |
| DVIA-v2 | 10 of 13 | 88 | 61/88 | 8 of 13, 58/83 |

This first cut added four false positives (LOG-001 69%, STO-007 33%),
each traced and removed in the same change:

- iGoat `RemoteAuthenticationExerciseVC`, `print("Error: cannot create
  URL")`: the field text sat in x20, and LOG-001 counted x20 as logged; it
  also reached the print's argument array through the type metadata call
  and `swift_allocObject`, which inherited x20. LOG-001 now reads the
  arguments and stack only (print, NSLog and os_log are global functions),
  C and Objective-C calls no longer inherit x20, and a type metadata
  accessor's result carries no labels.
- DVIA `TransportLayerProtectionViewController.sendRequestOverUrl`, prints
  of `response = ` and `error=` in the request's completion closure: the
  closure inherited every stack slot of its creator. A closure now inherits
  what its creator's registers hold (captures and the context travel
  there).
- DVIA `BrokenCryptographyPinDetailsViewController`, a print and a file
  write of the key derived from the PIN: `pbkdf2(password:...)` reaches
  `CCKeyDerivationPBKDF` through a closure thunk, a helper and a second
  closure. A call to a function that hashes, derives a key or encrypts
  (directly, or through its closures, tail jumps and the calls its closures
  make) now returns derived data, not input.

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 10 of 13 | 46 | 43/46 |
| DVIA-v2 | 10 of 13 | 85 | 61/85 |

iOS precision is 80% (113/141), from 79% (107/136) before this change;
LOG-001 is at 90% (9/10) and STO-007 at 50% (1/2). Android is unchanged.
The four findings keep their fp labels in the truth files.

Reworded, same label: DVIA's plist write is now "of text-field input" (tp),
its encrypted-data write likewise (fp), and NET-001 `http://google.com?`
now names `FlurryLeakDetailsViewController` (tp).

Documented weaknesses still missed, and why:

- iGoat CRY-008: the key literal reaches `CCCrypt` through a helper's
  parameter; calls into the app's own functions are not followed.
- DVIA CRY-003: `CCKeyDerivationPBKDF` sits in a helper function.
- DVIA LOG-001: the logged `user` object is built in a helper.
- DVIA NET-018: the field text is lost before `loadHTMLString:baseURL:`;
  not yet traced.

## iOS values passed by address (2026-12-14)

Two documented DVIA weaknesses were missed because Swift's string
interpolation takes the value by address: `appendInterpolation(_:)` gets a
pointer to a local in x0 and the buffer's address in x20, and the -Onone
code spills that address to the stack and reloads it before each call. A
call now reads the locals whose addresses its arguments hold, and a local's
address survives a register copy and a spill. Both new findings are tp:

- NET-018 `ClientSideInjectionDetailViewController.textFieldShouldReturn`:
  `"Hello \(name), I am inside a WebView!"` built from the field and loaded
  with `loadHTMLString:baseURL:`.
- LOG-001 `DeviceLogsViewController.signupTapped`: prints the sign-up
  fields.

The change brought back the `TransportLayerProtectionViewController`
completion-closure print (fp). Its cause was the closure's entry state:
every register carried its creator's labels, so the handler's own
parameters (data, response, error) looked like text-field input, and x20,
which the closure only saved, leaked into each Swift call's result. A
closure now gets its creator's labels where its captures arrive (x20 for a
Swift closure, x0 for a block; all of x0-x7 and x20 when the function has
no name), and the context in x20 counts only when the closure copies or
loads from it.

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 10 of 13 | 46 | 43/46 |
| DVIA-v2 | 12 of 13 | 87 | 63/87 |

iOS precision is 80% (115/143); documented recall on the training apps is
81 of 85. LOG-001 is at 91% (10/11) and NET-018 at 100%. Android is
unchanged. The earlier note on DVIA LOG-001 (a `user` built in a helper)
was wrong: the field text reached the print by address. Still missed:
iGoat CRY-008 and DVIA CRY-003 (values handed to a helper function), and
iGoat NET-001 (the token URL) and STO-007 (the plist write), which were
missed before these changes too.

## iOS values returned by a helper (2026-12-17)

iGoat NET-001 (`localhost:8080/igoat/token`) was lost at a call into the
app's own code. `RemoteAuthenticationExerciseVC` builds
`"http://localhost:8080/igoat/token?username=\(u)&password=\(p)"` in a
helper (`sub_1000dee34`) and calls `URL(string:)` on its result; the pass
gave that result the helper's name and arguments but not the literal it
returns. A call to one of the binary's own functions now also gets the
string literals that function returns in x0/x1 (one level deep; x1 only
when it is the other half of a Swift pair, not a stale call result). The
one new finding is tp:

- NET-001 `RemoteAuthenticationExerciseVC`: `URL(string:)` with
  `http://localhost:8080/igoat/token?username=`.

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 11 of 13 | 47 | 44/47 |
| DVIA-v2 | 12 of 13 | 87 | 63/87 |

No other finding changed on the four iOS apps. iOS precision is 81%
(116/144); overall precision 87% (1492/1721); documented recall on the
training apps is 82 of 85. Android is unchanged.

iGoat STO-007 (`Credentials.plist`) was traced and the earlier cause
holds: the plist ships in the bundle with `User` and `Password` keys, and
the code only copies it to Documents (`copyItemAtPath:toPath:error:`) and
reads it back (`initWithContentsOfFile:`). No write ever receives the
credentials, so a code-flow rule cannot see it.

Still missed: iGoat CRY-008 and DVIA CRY-003 (values handed into a
helper's parameters), and iGoat STO-007 (above).

## iOS 32-bit locals and integer conversions (2026-12-17)

The note above on DVIA CRY-003 was wrong: `kCCPRFHmacAlgSHA1` is a
constant inside the function that calls `CCKeyDerivationPBKDF`
(`BrokenCryptographyPinDetailsViewController.pbkdf2`), not a helper's
parameter. Two steps lost it: `UInt32(_:)` (a generic
`FixedWidthInteger.init`) reads the 1 by address and writes its result
through x8, and the -Onone code then keeps it in 32-bit locals
(`stur w8` / `ldur w5`), which the pass did not model. Both are now
followed. The one new finding is tp:

- CRY-003 `BrokenCryptographyPinDetailsViewController.pbkdf2`:
  `CCKeyDerivationPBKDF` with HMAC-SHA1.

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 11 of 13 | 47 | 44/47 |
| DVIA-v2 | 13 of 13 | 88 | 64/88 |

No other finding changed on the four iOS apps. iOS precision is 81%
(117/145); overall precision 87% (1493/1722); documented recall on the
training apps is 83 of 85. Android is unchanged.

iGoat CRY-008 traced: the key literal reaches the helper `sub_1000ec6f4`
in x3/x4, and `CCCrypt` sits four closures down (`withUnsafeMutableBytes`
and three `withUnsafeBytes`), one past the closure depth. Passing the
caller's literals into the helper and one more closure level finds it, but
only through the closures' contexts, which the pass holds as one label
set: every `CCCrypt` argument then carries both literals, and a CRY-006
("IV from a literal") false positive comes with it. Not shipped; it needs
closure contexts tracked per field.

## iOS closure contexts read per field (2026-12-18)

Swift closures passed to `withUnsafeBytes` and the like get their context
on the creator's stack: the creator stores the captures in consecutive
slots and makes the closure value as the pair (function, address of the
first slot minus the 16-byte header), stored with `stp` or passed in two
argument registers; the closure loads `[x20+16]`, `[x20+24]`, ... The
pass held a closure's whole context as one label set, so every value it
loaded carried every capture. It now links a closure to its context when
the pair is stored or passed, reads each load from x20 as that field (an
unknown field is empty), gives a closure passed to
`Data.withUnsafe(Mutable)Bytes` the `Data`'s labels in x0, follows the
literals a caller passes into a wanted app function (one level), and
follows closures four levels deep (iGoat's crypto helper nests four).
A closure with no linked context is tracked as before.

Traced on iGoat `BrokenCryptographyExerciseVC`: the view controller makes
three `Data` values and calls the helper `sub_1000ec6f4` with x1/x2 = the
`key` property's bytes, x3/x4 = `"abcdefghijklmnop"`, x5/x6 =
`"b@nkP@ssword123"`. Field by field, these reach `CCCrypt` as the key,
the IV and the input. The one new finding is tp:

- CRY-006 `BrokenCryptographyExerciseVC sub_1000ed040`: `CCCrypt` IV
  from the literal `"abcdefghijklmnop"`.

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 11 of 13 | 48 | 45/48 |
| DVIA-v2 | 13 of 13 | 88 | 64/88 |

No other finding changed on any app. iOS precision is 81% (118/146);
overall precision 87% (1494/1723); CRY-006 95% (19/20). Scans take
12.1 s (iGoat) and 21.2 s (DVIA), from 10.0 s and 18.3 s.

The cause of iGoat CRY-008 noted in the previous section was wrong. The
key is not the `"abcdefghijklmnop"` literal (that is the IV) but the
view controller's `key` property, which `init` sets to the small string
`"myencrytionkey"` (stored through `self` + the ivar offset); the method
that encrypts reads the property. Finding it needs a literal stored into
an instance variable by one method to be followed into another.


## iOS literals through instance variables (2026-12-18)

iGoat CRY-008 was lost between two methods: `init` stores the small
string `"myencrytionkey"` into the view controller's `encryptionKey`
property, and the method that encrypts reads it back. Both reach the field
through the class's Objective-C ivar offset variable (`ldr x8, [var]`;
`add x8, self, x8`). masa now reads each class's ivar list (offset
variable -> `Class.ivar`); the pass treats `self + offset` as that field,
records the literals a function stores there, and gives a load from the
field the literals any function of the binary stores in it (only
literals: input stored in a property is not carried). The three new
findings are tp:

- CRY-008 `BrokenCryptographyExerciseVC sub_1000ed040`: `CCCrypt` key from
  the literal `"myencrytionkey"`.
- NET-001 `ServerCommunicationExerciseVC`: `URL(string:)` with
  `http://localhost:8080/igoat/user` (the `serverCommunicationUserUrl`
  property).
- NET-001 `WebkitCacheExerciseVC`: `URL(string:)` with
  `http://localhost:8081/webkit.php` (the `demoEndpoint` property).

| App | Documented found | Findings | Precision |
|---|---:|---:|---:|
| iGoat-Swift | 12 of 13 | 51 | 48/51 |
| DVIA-v2 | 13 of 13 | 88 | 64/88 |

No other finding changed on any app. Recall is 99% (81/82); iOS
precision 81% (121/149); overall precision 87% (1497/1726); documented
recall on the training apps 84 of 85. CRY-008 is at 100% (4/4).

Still missed: iGoat STO-007 (`Credentials.plist`), which no code-flow rule
can see: the plist ships in the bundle and is only copied and read.

.NET app (2026-12-22): Keepass2Android 1.16-r2, the arm64 build its author
publishes on GitHub, same criteria (55 tp, 18 fp, 5 unlabelled), plus:

| Rule | tp when | fp when |
|---|---|---|
| NET-004 | `Kp2aApp.get_CertificateValidationCallback` returns a lambda that is only `return true` (one branch of a `switch` on the app's certificate setting; the other two check) | — |
| CRY-001, CRY-004, CRY-005, CRY-011 | the string is in the class that runs the cipher (JSch's `TripleDESCBC`, `AndroidFinalKey`) | the C# BouncyCastle's lookup tables (`CipherUtilities`, `KeyWrapperUtil`): names it can parse, not a cipher in use |
| SEC-007, SEC-008 | — | the keys and the signed `{"foo":"bar"}` token of `com.google.api.client.testing...TestCertificates`: published test data |
| NET-001, NET-008 | the cloud metadata address (`169.254.169.254`) Google's OAuth library calls over http | homepages, `HttpTesting.SIMPLE_URL` (`http://google.com/`) |
| PRI-001 | — | `getMacAddress` of a Dropbox log record, not of `WifiInfo` |

Who uses each string was read from the bytecode and the IL. Unlabelled:
STO-003 (whether the app writes there is not visible).

## iOS false positives (2026-12-23)

Each of the 28 iOS fp at v2.10.1 was traced to its cause:

| Findings | Cause | Fix |
|---|---|---|
| SCP-004 x6 (Realm, RealmSwift, Parse, Bolts) | an embedded framework's `Info.plist` has its own `MinimumOSVersion` | read it from the app's `Info.plist` only |
| NET-001 x14 (DVIA tutorial links) | blog articles under a dated path (`highaltitudehacks.com/2013/11/08/...`) | skip `/YYYY/MM/` paths; all 15 such findings in the corpus were fp |
| NET-010 x3 (Realm error messages) | `realm.io/docs/.../api/...` documentation links | skip a `/docs/` path; the 5 others in the corpus (MDN, Google Cloud docs) were fp too |
| NET-001 (Couchbase Lite) | `http://%@.couchbase./`, a template whose host is filled in | the `%s` placeholder exclusion now covers `%@` |
| STO-007 (DVIA BrokenCryptography) | the file gets `RNEncryptor encryptData:...` output, which keeps the input's labels in a may-analysis | an encryption call's result is ciphertext, not plaintext |
| BIN-003 (UnCrackable L1) | wrong label: L1 imports no file, process or `sysctl` API and names no jailbreak path, so it has no jailbreak detection (L2 does) | relabelled tp |

| App | Findings | Precision |
|---|---:|---:|
| iGoat-Swift | 49 | 48/49 |
| DVIA-v2 | 66 | 64/66 |
| UnCrackable-iOS-L1 | 4 | 4/4 |
| UnCrackable-iOS-L2 | 6 | 6/6 |

iOS precision 98% (122/125, was 81%); overall precision 89% (1529/1718);
recall 99% (81/82); documented recall 84 of 85, all unchanged. The overall
counts also take in 188bc9e (SCP-002 once per dex, Google OAuth scopes no
longer NET-010), whose effect on the Android apps had not been rescanned.

Still fp: iGoat's `URL(string: "http://www.github.com/OWASP/iGoat")`, built
only to ask `cookiesForURL:`, and DVIA's two site roots handed to a segue.
Telling them apart needs where the URL goes, not where it is made.

## .NET weak crypto from the IL (2026-12-23)

The IL now shows `DES`/`TripleDES` and `MD5` objects being made (their
`Create` factories or `...CryptoServiceProvider` constructors) and a cipher's
`Mode` set to `CipherMode.ECB`. On Keepass2Android this adds 9 findings, all
tp (each is the class that runs the algorithm):

| Rule | Where |
|---|---|
| CRY-001 | SMBLibrary's NTLM `CreateWeakDesEncryptor` (NTLMv1 needs DES) |
| CRY-002 | SMBLibrary's NTLM signing, sealing and v1 session keys; FluentFTP's `FtpHash.Verify` |
| CRY-005 | KeePassLib's AES-KDF (`TransformKeyManaged`, `GetBestParameters`), its Rijndael self-test, the Twofish wrapper's constructor |

The AES-KDF rounds encrypt one block at a time, so ECB leaks nothing there;
the finding is still true as the rule words it (ECB in use).

Keepass2Android: 87 findings, 64 tp, 18 fp, 5 unlabelled (STO-003). Overall
precision 89% (1538/1727); no other app changed.

## .NET secrets in preferences (2026-12-23)

The IL now shows a string kept with `Preferences.Set` or
`ISharedPreferencesEditor.PutString` under a key naming a secret (the
first literal after the previous call; a flag or number stored last is
skipped). On Keepass2Android it adds 2 findings, both tp by the STO-001
criterion: `PluginDatabase.StorePlugin` and `GetInternalToken` keep a
plugin's `accessToken` in SharedPreferences, like the Java side's
`AccessManager.storeAccessToken`. Only Keepass2Android has .NET
assemblies, so only it was rescanned. Overall precision 89% (1540/1729).

## Android and .NET false positives (2026-12-23)

Each cause was traced from the labelled false positives, then excluded only
where no true positive matched:

| Rule | Cause | fp before | fp after |
|---|---|---|---|
| NET-001 | XML namespace and schema identifiers; one-word hosts in `libcronet.so` text fragments; links in parentheses or after "Read"; `LICENSE_OFL`, `LICENSE_UNICODE` | 101 | 59 |
| CRY-005 | `Alg.Alias.Cipher.AES/ECB/...`: BouncyCastle's catalog; `BouncyCastle.Cryptography.dll` | 6 | 0 |
| CRY-011 | `Alg.Alias.Cipher.RSA/None/...`: the same catalog; the same assembly | 11 | 1 |
| CRY-001, CRY-004 | `BouncyCastle.Cryptography.dll` | 2 each | 0 |

Precision 89% (1540/1729) to 92% (1540/1667); recall 81/82 and documented
84/85 unchanged; no rule scores worse. The exclusions were chosen on this same
corpus, so expect a smaller gain on other apps. Two more would have removed
two more fp but were left out, as they hide real endpoints: `url=http://...`
(a config file) and `(http://...` without a space before it (CSS `url(...)`).

Left in NET-001: homepages and help links in code (`http://logback.qos.ch/`,
`http://www.openkeychain.org/`). As strings they look like any endpoint; only
following where they are used would tell.

## .NET SQL built from input (2026-12-23)

INP-001 now follows input through the IL (`masa/ilflow.py`). Keepass2Android,
the corpus's only .NET app, gets no finding, and that is right: of its three
`ExecSQL` calls two run constants and one (`FileDbHelper.DeleteAllBut`)
appends a timestamp read back from the database. So the check has no true
positive on a real app yet; it is tested on compiled C# only
(`tests/data/SqlChecks.cs`, 13 unsafe and 11 safe methods, optimized and debug).
The stack depth is right at all 64,368 returns in the app's own and
third-party assemblies, and the check adds about a second to its scan.

## Identifier methods and Rust libraries (2026-12-23)

**Four labels corrected, tp to fp**: PRI-001 `getDeviceId` in InsecureBankv2,
NetGuard, KDE Connect and Fossify Messages. The criterion had been "the exact
name, in an app that holds `READ_PHONE_STATE`". The dex method tables show
the only `getDeviceId` there is `KeyEvent`'s, `MotionEvent`'s or one of the
app's or Play services' own classes; no `TelephonyManager` method of that name
is referenced and no code loads the name as a string for reflection. MobSF had
already found no device-ID code in NetGuard. The criterion is now: the method
belongs to a class in `android.telephony` or `android.net.wifi`.

| Rule | Change | tp | fp |
|---|---|---|---|
| PRI-001 | in a dex, only when telephony or Wi-Fi has the method (or no method has the name: reflection) | 10 to 6 (the corrected labels) | 2 to 0 |
| NAT-009 | Rust libraries (`rustc version` stamp) skipped: Logseq's `librsapi.so`, Amaze's `librootoperations.so` | 22 | 8 to 0 |

Precision 92% (1536/1667 with the corrected labels) to 93% (1536/1653).
Recall and documented weaknesses unchanged. No rule scores worse than in
v2.7.0.

Missed on purpose: unprotected C code linked into a Rust library. The NDK's
startup files leave a clang stamp in every library, so the two look the same.

## Realm in clear, secrets in implicit launches (2026-12-23)

Three documented weaknesses that no rule covered are now found, each in the
class its write-up names; all three findings are tp:

| App | Rule | Finding |
|---|---|---|
| DVIA-v2 | STO-004 | `RealmViewController` opens Realm (Swift); the app never sets an encryption key |
| iGoat-Swift | STO-004 | `RealmExerciseVC` opens Realm (Objective-C); the same |
| OVAA | IPC-009 (new) | `MainActivity` starts an activity by its action, with `?token=` + a token in the `url` extra |

No other app has either finding. Precision stays 93% (1539/1656); documented
weaknesses found go from 84/85 to 87/88, with 34 more no rule covers.

Missed: a Realm key set only for one of several databases (any key anywhere in
the app silences the check), and an Intent built in one method and launched in
another.

## A deep link that sets the login server (2026-12-23)

OVAA's documented "arbitrary login_url via deeplink" is now INP-007, tp:
`DeeplinkActivity.onCreate` hands the link to `processDeeplink`, which passes
its `url` parameter to `setLoginUrl`, which stores it as `login_url`.

Tracing it exposed a bug in the taint engine. A method's summary was kept from
the first round only, so `processDeeplink`, already summarised for an extra it
forwards, never got the one for the deeper `setLoginUrl`. Fixing that changes
every Android taint rule, yet on the 39 other Android apps no finding appears or
disappears.

Documented weaknesses found: 88/89, with 33 more no rule covers. Precision 93%
(1540/1657). Missed: a tainted URL used for a request at once, without being
stored. Apps that open shared links do that by design, so it is not reported.

## Where a URL is used (2026-12-23)

The homepages left in NET-001 look like endpoints as strings, so
`masa/urlflow.py` follows each `http://` constant through the bytecode, branches,
catch blocks and static or private helpers included. It drops a URL only when
every use is a comparison, a VIEW Intent, a log or exception message or an XML
attribute namespace, or when it is a constant no dex reads. Any other use keeps
the finding.

| Rule | Cause | fp removed |
|---|---|---|
| NET-001 | use in the bytecode (F-Droid's logback links, Conversations' OpenKeychain link, SoLoader's `java.vendor.url` test) | 14 |
| NET-001 | Brotli's dictionary, 122,784 fixed bytes of web text (Cronet in Obtainium, NewPipe) | 9 |
| NET-001 | identifiers: JSON Schema, KML, GPX; an `href:` link; Unicode's license link | 7 |
| NET-010 | `/xmlschemas/`, `xmlns=`, `targetNamespace=`, DTDs, `api.flutter.dev` | 17 |

NET-001 goes from 59 fp to 29 and NET-010 from 19 to 2; overall precision from
93% (1540/1657) to 96% (1539/1609). Recall 81/82 and documented 88/89 are
unchanged. The tp that went is InsecureBankv2's `http://www.google.com`, which
had no label and counted as true by default: Google's ads library only asks
whether some app can open it. As before, the exclusions were chosen on this
corpus.

The same tracking was tried on NET-010 and left out: it would drop a labelled
endpoint (`https://www.googleapis.com/drive/v2/`, an unread constant).

Left in NET-001: links kept in an object's field (license screens in K-9 and
Material Files), XMPP namespaces passed to the app's own XML classes, links in
prose, JavaScript, and iOS links (DVIA-v2, iGoat).

## iOS links (2026-12-23)

The two DVIA-v2 homepage links labelled fp (`http://www.thejuniperfund.org/`,
`http://damnvulnerableiosapp.com`) are tp, and the labels are corrected. The
donate and home screens hand each one to `DonateDetailsViewController`, whose
`viewDidLoad` loads `urlToLoad` in a `WKWebView`: the app fetches the page over
http itself.

iGoat's `http://www.github.com/OWASP/iGoat` stays fp and is no longer reported:
`BinaryCookiesExerciseVC` only passes it to `cookiesForURL:`. A link is dropped
when `openURL:`, `openURL:options:completionHandler:`, `canOpenURL:` or
`cookiesForURL:` gets it, no other call in the function that masa does not know
does, and the function calls nothing that may fetch. The string finding goes too
when that holds for every function using the text.

No app in the corpus opens an `http://` link straight in Safari and was flagged
for it, so that case is tested on built binaries only. All 126 labelled iOS
findings are now tp, on four training apps the rules were tuned on. Overall
precision 96% (1541/1608).

Missed: a link opened by a helper function, and SwiftUI's `Link` and `openURL`
environment value. Both stay reported.

## A picked file copied to shared storage (2026-12-23)

OVAA's documented "file theft by intercepting ACTION_PICK" is now INP-008, tp:
`MainActivity.onActivityResult` hands the returned URI to
`FileUtils.copyToCache`, which opens it and writes it to `getExternalCacheDir()`.
An app that answers the Intent with a `file:` path gets OVAA's private files.

Four things must hold: the class asks with an Intent any app can answer, the
URI comes from `onActivityResult`, the method that opens it also uses a shared
directory, and nothing there reads the URI's scheme or authority. Loop Habit
Tracker (`org.isoron.uhabits`) copies a picked file to the same directory but
asks with `ACTION_OPEN_DOCUMENT`, which only the system answers, so it is not
reported. No other app in the corpus has the pattern, so the rule has one true
positive and its false-positive rate elsewhere is not known.

Documented weaknesses found: 89/90, with 32 more no rule covers. Precision 96%
(1542/1609); no other finding changed.

Missed: an Intent built by a helper class, a copy written by a different method
than the one that opens the file, and lambdas passed to
`registerForActivityResult` that R8 renamed. Not considered: Android 11 and
later hide an app's shared directories from other apps, so the risk is to
devices up to Android 10.
