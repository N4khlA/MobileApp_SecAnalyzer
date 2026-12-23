# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [Unreleased]

### Added

- INP-008: a file another app returns for `ACTION_PICK`, `ACTION_GET_CONTENT`
  or the `GetContent` contract is copied to shared storage with no check of its
  URI, so a malicious app can have this app's private files copied out.

## [2.11.1] - 2026-12-23

### Fixed

- NET-001 checks where a dex uses the URL. One that is only compared, opened
  in the browser, logged, used as an XML attribute namespace, or kept in a
  constant nothing reads is no longer reported. Any use masa does not
  recognise still is.
- Brotli's built-in dictionary (in Cronet, .NET and Java decoders) is no longer
  scanned as the app's own strings.
- NET-010 skips XML schema names, DTDs and Flutter's API docs; NET-001 skips
  JSON Schema, KML and GPX identifiers and Unicode's license link.
- iOS: NET-001 no longer reports a link the code only opens in the browser
  (`openURL:`) or looks up cookies for, in Swift and Objective-C.
- iOS value tracking follows a Swift `URL(string:)` past its creation, into the
  buffers Swift builds it in.
- Benchmark precision goes from 93% to 96%, with no labelled true finding lost.

## [2.11.0] - 2026-12-23

### Added

- INP-007: an exported component saves a URL or host from the incoming Intent
  or deep link in preferences (`login_url`, `apiHost`), so a link can point
  the app at another server.
- IPC-009: an activity or service started by an app-defined action alone, with
  a secret among the extras (by the extra's key, its value's name or a URL
  parameter such as `?token=`), so any app can receive it.
- STO-004 on iOS covers Realm: a database the app opens while it never sets an
  encryption key (Swift and Objective-C).
- .NET IL check for SQL built from input (INP-001): text fields (Forms, MAUI,
  Android, iOS), Intent extras and URI parameters are followed through string
  building, helper methods, interfaces, fields and `async` code into sqlite-net, ADO.NET,
  Dapper, EF Core raw SQL and Android's `SQLiteDatabase`. Bound parameters,
  numbers and `Replace("'", "''")` are not reported.
- Library versions and an opt-in OSV lookup: the report lists Android's Maven
  libraries with the versions the build recorded (`META-INF/*.version`,
  `pom.properties`), and `masa analyze --osv` checks them in OSV.dev; a
  version with published vulnerabilities is SCP-005 (new rule).
  Only library names and versions are sent.
- `masa analyze --frida PATH` writes a Frida script that hooks the APIs the
  findings point at (ciphers and their keys and IVs, digests, preferences,
  logs, SQL, web views, TLS trust, Intent extras, clipboard, biometrics;
  CCCrypt, NSUserDefaults, keychain, file writes, NSURL, NSLog and SQLite
  on iOS), each hook headed by the findings it checks. masa does not run it.
- Third-party SDK inventory: the report (JSON `sdks`, a Markdown section)
  and `masa diff` list well-known analytics, ads, attribution, crash
  reporting, push, payment, storage and networking SDKs, found by dex
  package prefix or by iOS framework and class name.
- `masa diff OLD NEW`: permissions, exported components or URL schemes,
  endpoints and findings added or removed between two versions of an app;
  `--json` writes the changes, `--fail-on-new LEVEL` gates on new findings.
  The iOS report summary now lists usage descriptions and URL schemes.
- .NET IL checks for weak crypto: `DES`/`TripleDES` objects (CRY-001), `MD5`
  objects (CRY-002) and a cipher's `Mode` set to `CipherMode.ECB` (CRY-005),
  each reported with the method that does it.
- .NET IL check for secrets kept in preferences (STO-001): a string stored
  with `Preferences.Set` (Xamarin.Essentials, MAUI) or
  `ISharedPreferencesEditor.PutString` under a key that names a password,
  token, API key or credential.

### Fixed

- Android taint: a helper method that uses its input directly and also passes
  it to a deeper helper lost the second flow. All taint rules follow both now.
- iOS false positives on the training apps fall from 28 to 3 (iOS
  precision 81% to 98%):
  - SCP-004 reads only the app's own `MinimumOSVersion`, not each embedded
    framework's.
  - STO-007 no longer reports encrypted data: the result of an encryption call
    (RNCryptor, CryptoKit `seal`) is ciphertext.
  - NET-010 skips documentation links (a `/docs/` path).
  - NET-001 skips dated blog-article links (`/2013/11/...`) and URL templates
    whose host is an Objective-C `%@` placeholder.
- Android and .NET false positives: benchmark precision 89% to 93%:
  - NET-001 skips XML namespace and schema identifiers (`/xmlschemas/`,
    `/namespaces/`, `/ns#`), one-word hosts with no path (`http://navigation`,
    text fragments in native libraries) and links in prose (`(http://...)`).
  - CRY-005 and CRY-011 skip a crypto provider's `Alg.Alias.Cipher.*` catalog.
  - The weak-crypto string rules skip .NET's `BouncyCastle.*.dll`, like the
    native crypto libraries.
  - `LICENSE_OFL`, `NOTICE-ASL` and the like count as documentation.
  - PRI-001 in a dex needs the method to be telephony's or Wi-Fi's:
    `KeyEvent.getDeviceId` is a keyboard's number, not the phone's.
  - NAT-009 skips Rust libraries: rustc emits no stack canaries.

## [2.10.1] - 2026-12-22

Measured on a first real .NET app, Keepass2Android 1.16-r2: from 604 findings
to 78, and one real weakness that 2.10.0 missed.

### Added

- NET-004 on C#: an accept-all certificate callback is also found when the
  method returns it or keeps it in a field, instead of installing it itself.
- Keepass2Android is in the benchmark, every finding labelled except five
  that the evidence cannot settle.

### Fixed

- Precompiled .NET libraries (`libaot-*.dll.so`, one per assembly) and
  `libxamarin-app.so` no longer get the C hardening findings (RELRO, stack
  canary): no C compiler made them.
- The strings of .NET's own native runtime (`libSystem.*.Native.so`,
  `libmonosgen-2.0.so`) are no longer reported in a .NET app: they are the
  same in every one. The hardening of these libraries is still checked.
- URLs in a bundled library's Maven metadata (`META-INF/maven/`) and Google
  OAuth scope names (`https://www.googleapis.com/auth/...`) are no longer
  reported as endpoints or cleartext traffic.
- SCP-002 (Apache HTTP client) is reported once per dex file, not once per
  class.

## [2.10.0] - 2026-12-22

Xamarin, .NET MAUI and Unity (Mono) apps are read: the C# string literals,
the files embedded in the assemblies, and certificate checks that accept
everything. A malformed native library no longer stops a scan.

### Added

- The string literals of the app's own C# assemblies are scanned on Android
  and iOS. Assemblies are read as plain `.dll` files, compressed (LZ4, or
  Zstandard on Python 3.14 and later), in assembly stores (versions 1 to 3)
  and in the stub `.so` files of .NET 9 and later. .NET's own libraries are
  left out, an assembly shipped for several ABIs is reported once, and one
  that cannot be read is listed as skipped.
- Files embedded in an assembly, such as `appsettings.json`, are scanned like
  any other file of the app.
- NET-004 on C#: a certificate callback (`ServicePointManager`,
  `HttpClientHandler`, `SslStream`) that can only return true, and
  `DangerousAcceptAnyServerCertificateValidator`. The finding names the
  method that installs it.
- Not yet measured on the benchmark, which has no .NET app.

### Fixed

- A malformed native library (a section table offset past any file, or a file
  cut off inside its ELF or Mach-O header) stopped the whole scan with an
  error. It is now scanned as far as it can be read.
- The .NET stub libraries, which hold data and no code, no longer get the C
  hardening findings (RELRO, stack canary).

## [2.9.0] - 2026-12-18

iOS value tracking follows values across functions: literals a helper
returns, literals a caller passes, closure contexts read field by field,
and literals stored in properties. The iOS training apps' documented
recall rises from 22 to 25 of 26 (all of DVIA's), with no new false
positive; iOS precision is 81%.

### Changed

- iOS value tracking: a call to one of the binary's own functions gets the
  string literals that function returns (one level deep). It now finds
  iGoat's credentials sent to `http://localhost:8080/igoat/token` (NET-001),
  a URL built in a helper: documented recall on the training apps rises
  from 81 to 82 of 85, with no new false positive.
- iOS value tracking keeps values held in 32-bit registers and locals, and
  through Swift's integer conversions (`UInt32(kCCPRFHmacAlgSHA1)`). It now
  finds DVIA's PIN derived with HMAC-SHA1 (CRY-003): documented recall on
  the training apps rises to 83 of 85.
- iOS value tracking reads a Swift closure's context field by field when
  its creator builds the context on the stack, so each captured value
  reaches only the code that loads it; a closure given to `withUnsafeBytes`
  gets the bytes of the `Data` it is called on; literals a caller passes to
  one of the app's functions are followed into it; and closures are
  followed four levels deep. It finds iGoat's literal IV (CRY-006), with no
  new false positive; scans of the iOS training apps take about 15% longer.
- iOS value tracking follows literals through instance variables: a load
  of a property (through its Objective-C ivar offset variable) gets the
  literals any method of the app stores there. It finds iGoat's hardcoded
  encryption key, set in `init` and read by the method that encrypts
  (CRY-008), and two endpoint URLs kept in properties (NET-001): documented
  recall on the training apps rises to 84 of 85.

## [2.8.1] - 2026-12-14

iOS value tracking follows values Swift passes by address and reads a
closure's captures where they arrive. DVIA's web view injection and device
logs are now found, with no new false positive.

### Changed

- iOS value tracking follows values Swift passes by address (string
  interpolation, generic calls), including addresses copied between
  registers or spilled to the stack. It now finds DVIA's web view injection
  (NET-018) and device logs (LOG-001): documented recall on the training
  apps rises from 79 to 81 of 85.
- A closure gets its creator's labels only where its captures arrive (x20
  for a Swift closure, x0 for a block), and its context in x20 counts only
  when the closure reads it, so a completion handler's own parameters are
  no longer taken for input.

## [2.8.0] - 2026-12-09

iOS value tracking follows both paths of a branch and the strings Swift
builds through a local buffer. The iOS training apps' documented recall
rises from 15 to 20 of 26 and iOS precision from 79% to 80%.

### Changed

- iOS value tracking joins the paths of a branch: where a branch lands, the
  saved slots and callee-saved registers join the path walked, and code that
  only a jump reaches starts from the jump's state. A call given the address
  of a local (Swift string interpolation) adds its labels to that local.
  Five more documented weaknesses of the iOS training apps are found (iGoat
  SQL injection, XSS and device logs; DVIA NSUserDefaults and Core Data):
  documented recall on the training apps rises from 74 to 79 of 85, and
  iOS precision from 79% to 80%.
- iOS value tracking is tighter where it over-reached: a closure inherits
  what its creator's registers hold, not every stack slot; C and
  Objective-C calls no longer inherit x20 (Swift's self); a type metadata
  accessor's result carries no labels; and a call to a function that
  hashes, derives a key or encrypts (directly, or through its closures,
  tail jumps and the calls its closures make) returns derived data, not
  input.
- LOG-001 on iOS reads what a log call is given (arguments and stack), not
  x20, and skips a literal that is an error message naming a secret
  ("Error reading password from keychain - ").

## [2.7.0] - 2026-12-09

iOS code analysis: masa reads the arm64 binary and judges what each call
receives. The iOS training apps' documented recall rises from 3 of 27 to 15
of 26 and iOS precision from 56% to 79%; precision on the 43-app benchmark
stays at 87%.

### Added

- iOS code analysis. masa reads the arm64 Mach-O (`masa/macho.py`): imports
  through stubs and the GOT, `__objc_stubs`, selector and class references,
  CFStrings, Objective-C classes and methods, with dyld bind opcodes or
  chained fixups. It decodes the instructions that form calls and addresses
  (`masa/a64.py`), and attributes each function to `Class -method`, a Swift
  symbol, or, when the binary is stripped, the class of the methods that call
  it (`masa/ioscode.py`). CRY-002, CRY-003, STO-008, STO-009 and NET-020 now
  report the method that makes the call, and only when it does.
  Root-detection and obfuscation evidence counts from the app's own classes.
  Stdlib only; DVIA-v2's 8 MB binary is read in under 3 s.
- iOS argument checks. Within each function masa now follows literals,
  constants, call results, a text field's `text` and a URL handler's
  parameters through registers, frame slots and object fields
  (`masa/iosflow.py`), and judges what each call receives
  (`masa/ioschecks.py`): stores opened with no key (STO-004), secrets or
  input in NSUserDefaults (STO-006), files (STO-007) and the pasteboard
  (PRI-004), CommonCrypto's algorithm, ECB mode, literal key and IV
  (CRY-001, CRY-004, CRY-005, CRY-008, CRY-006), PBKDF2 with HMAC-SHA1
  (CRY-003), a literal `password:` argument (SEC-009), logs of input or
  secrets (LOG-001), input into web views (NET-018) and SQL (INP-001),
  `http://` literals reaching a URL constructor (NET-001, replacing the
  string finding for the same URL), `evaluatePolicy` with no keychain item
  bound to biometry (ATH-003) and challenge handlers that trust the server
  without evaluating it (NET-004).
- NET-020 "UIWebView in Use (iOS)", from a class reference in the binary.
- Benchmark: iGoat-Swift, DVIA-v2 and UnCrackable iOS Level 2, with the
  weaknesses each app ships as exercises (`bench/LABELLING.md`).

### Changed

- The fingerprints of iOS CRY-002, CRY-003, STO-008 and STO-009 findings
  change: each now names a method, and a string that only mentions an API no
  longer counts. Baselines show them as new. A binary that can't be read
  (encrypted, no arm64 slice, or corrupt) keeps the string checks, and the
  report's coverage block says its code was not analysed.
- iOS findings for STO-004, STO-006, STO-007, LOG-001, PRI-004, NET-018,
  INP-001, CRY-001, CRY-004, CRY-005, CRY-006, CRY-008, ATH-003 and NET-004
  now come from the code when the binary can be read: their fingerprints
  change and baselines show them as new.
- iOS code analysis edge cases: a binary with no function-start table is
  now "not analysed" and keeps its string findings; closures reached through
  `adrp`+`add` are followed and attributed; `add ..., lsl #12` is decoded;
  an address 32 bytes before a C string is no longer read as a Swift
  literal; Swift small strings with NUL bytes are rejected; object stores
  stay linear in long functions. SEC-009 also checks functions that belong
  to no class, and a masked password (`"*****"`) is not reported.
- STO-009 needs `NSFileProtectionNone` to be set: the only protection class
  in the method, with a file-attribute write. CocoaLumberjack and Couchbase
  Lite, which compare against it or map an option to it, are no longer
  reported.
- Benchmark: 43 apps. iOS precision rose from 56% to 79% (73% after the
  call checks and the two string fixes below, 79% after the argument
  checks); the iOS training apps' documented recall rose from 3 of 27 to 15
  of 26, with the misses and two truth corrections listed in
  `bench/LABELLING.md`.
- Benchmark: 71 of the 77 unlabelled findings are labelled from the APKs'
  bytecode and native libraries (`bench/LABELLING.md`). Precision is 87%
  over 1,713 findings, with 6 left unlabelled.

### Fixed

- The strings of a fat Mach-O (armv7 and arm64) were never scanned: they were
  kept per slice and the top-level list was empty. iGoat-Swift and
  UnCrackable iOS L2 had no string findings at all.
- Mach-O strings no longer include the code signature, whose certificates
  carry Apple's OCSP and CRL URLs (NET-001 false positives on every binary).
- PRI-005 reads the bytecode: `getWindow().addFlags(0x2000)` or
  `setFlags(0x2000, ...)` counts as screen protection. `FLAG_SECURE` is an
  int in compiled code, so the string search missed it; six benchmark apps
  (Aegis, Aurora Store, FairEmail, Conversations, F-Droid, RedReader) were
  flagged although they set it.

## [2.6.0] - 2026-12-06

Documented-weakness recall on the four training apps reaches 100% (59/59);
precision on the 40-app benchmark stays at 88%.

### Added

- Attacker data followed into private components: an exported component
  that copies an Intent or deep-link value into `putExtra(key, ...)` of an
  explicit `new Intent(this, X.class)` makes `getIntent().get*Extra(key)` in
  `X` count as attacker data, so INP-004 and the other taint rules fire in a
  non-exported activity (OVAA's deep link handing its URL to
  `WebViewActivity`). Only the forwarded keys are tainted.
- LOG-001 flags a logged object whose class's `toString()` reads a secret
  field (OVAA's `Log.d` of a `LoginData` whose `toString()` includes the
  password).
- `capacitor.config.ts` (or `.js`) in an Ionic source tree is checked like
  `capacitor.config.json`: CFG-013 (WebView debugging), CFG-016 (remote
  `server.url`), NET-019 (cleartext, mixed content) and LOG-003 (release
  logging) read unquoted keys and single-quoted values, in files with an
  `appId` or `webDir` key.

### Fixed

- CFG-013 and NET-004 skip a call made only for another build flavour: the
  method compares the package name with a different package's
  (`equals` / `Intrinsics.areEqual` with `"com.example.dev"`) and the call
  sits in the branch taken when they match. Standard Notes turns on WebView
  debugging this way for `com.standardnotes.dev`, CFG-013's one false
  positive on the benchmark. A comparison with the app's own package still
  counts: then the call runs.
- CFG-011, CFG-012, CFG-015 and CFG-017 skip commented-out entries
  (`<!-- <access origin="*"/> -->`) in an uncompiled `config.xml`.
- Tests the review asked for: the NET-004 guard compiled as
  `and-int/lit16`, a Flutter snapshot end to end with the symbol names
  current Flutter uses (`_kDartSnapshotText`), and a Capacitor iOS bundle
  (framework detection, CFG-014, LOG-003).

## [2.5.0] - 2026-12-04

Fixes from a code review of 2.3.0 to 2.4.0 (two independent reviews,
every finding reproduced before it was fixed), and five more checks for
Cordova and Capacitor apps.
116 rules. On the 40-app benchmark: precision 88% (1332/1515), recall 97%
(60/62).

Known false positive: CFG-013's only benchmark hit, Standard Notes, turns
on WebView debugging only when its package is `com.standardnotes.dev` (a
development build); masa can't see that from the release build, so the
rule stands at 0% (0/1) there (`bench/LABELLING.md`).

### Added

- **More Cordova and Capacitor checks**, covering the gaps named by a
  mobile-pentest checklist and the reviews:
  - CFG-014: the web app's entry page (`www/` or `public/index.html`) sets
    no Content-Security-Policy, the main defence that keeps injected script
    away from the native plugins. Both hybrid apps in the benchmark (Acode,
    Logseq) have none.
  - CFG-015: Cordova `<allow-intent href="*">` (any scheme, not the
    template's http/https/tel/sms/mailto/geo/market).
  - CFG-016: Capacitor `server.url` pointing at a remote or LAN host, which
    gives that host's pages every plugin (often live reload left in).
  - CFG-017: Cordova `AndroidInsecureFileModeEnabled`, which serves the web
    app from `file://` again.
  - LOG-003: Capacitor `loggingBehavior: "production"`, which logs plugin
    calls and their arguments in release builds.

### Fixed

- **A crafted APK could crash masa.** A compiled `res/*.xml` with a
  `<widget>` root and a negative float attribute, or about a thousand
  nested elements, made the Cordova config check raise; so could deeply
  nested `<queries>` in the manifest. Float attributes now decode for any
  bit pattern, and broken resources are skipped.
- **Slow patterns on hostile input.** CFG-011 and CFG-012 could take
  quadratic time on a file with many `<allow-navigation` / `<access`
  openings and no closing `>` (72 s on 300 KB, hours at the 8 MiB limit);
  NET-004's `onReceivedSslError ... proceed()` form had the same flaw
  (60 s on 556 KB). All are now bounded: under 1 s on the same input.
- **NET-004's debug-build guard was too coarse.** A FLAG_DEBUGGABLE test
  anywhere in the method hid every `proceed()`, and a `BuildConfig.DEBUG`
  read hid it in exactly the builds where it runs. Now a `proceed()` is
  skipped only when it sits in the branch taken after
  `ApplicationInfo.flags & FLAG_DEBUGGABLE`, never for
  `android:debuggable="true"`. The text form (decompiled or source code)
  skips the same guard, so a jadx run no longer brings the Cordova false
  critical back.
- **CFG-013 now finds `WebView.setWebContentsDebuggingEnabled(true)` in
  the bytecode** (the app's own code, outside a debuggable-only branch).
  Its text form checks only config files, so Cordova's engine, which
  enables debugging for debuggable builds, is not reported from decompiled
  code.
- **Rule misses on real code:**
  - CFG-011 found a compiled Cordova config only if it also had an
    `<access>` element.
  - CFG-012 missed `origin="https://*/*"`.
  - INP-005 missed `eval("(" + json + ")")`, `` eval(`${code}`) `` and
    `window.eval(x)`; object methods named `eval` and commented-out calls
    are no longer reported.
  - INP-006 missed nested arguments (`JSON.stringify({a: f(x)})`) and
    replies to the sender (`e.source.postMessage(reply, "*")`).
  - `.mjs` and `.cjs` files were not scanned as JavaScript.
- **Capacitor:** CFG-011 and CFG-012 are no longer reported from the
  `config.xml` Capacitor generates (it enforces neither element and
  regenerates the file on every sync); `capacitor.config.json` is checked.
  NET-019 only fires inside a Capacitor config.
- **App code in folders:**
  - An unpacked APK folder counted `META-INF` and other library leftovers
    as app code (a 2.4.0 regression); it now counts like the APK.
  - jadx's `sources/` folder is a source root, a `kotlin` folder inside a
    package is not, and an app package named `vendor` is not vendored code.
  - `sr` only marks a code host in `ht.sr.*` (sourcehut), not `com.sr.*`.
- **Flutter:** a Dart snapshot is recognised from its parsed dynamic symbol
  table (exports `_kDart*Snapshot*`, imports nothing), not from a failed
  parse; it is also spared NAT-007, since it has no relocations to protect.
  `libapp.so` alone no longer marks an app as Flutter.

Not changed: which OWASP check each new rule counts under. Moving CFG-011
and CFG-012 to an M8 check, as one review suggested, would shift every
hybrid app's score.

## [2.4.0] - 2026-12-03

JavaScript rules for hybrid apps and React Native bundles, no more false
critical on every Cordova and Capacitor app, and library code under a code
host's package no longer passes for the app's own. The benchmark has 40
apps, with a Capacitor app (Logseq): precision 88%, recall 97% (60/62).

### Added

- **JavaScript rules for hybrid apps and React Native bundles.**
  - INP-005: code built at run time, i.e. `eval()` of a non-literal,
    `new Function()` with a non-literal body, or `setTimeout`/`setInterval`
    with a string. `new Function("return this")`, the `globalThis` polyfill,
    is constant and not reported.
  - INP-006: `postMessage` to another window (parent, opener, an iframe)
    with target origin `"*"`. Posting to the app's own window, the
    `setImmediate` trick in libsodium and VS Code, is not reported.
  - On the benchmark both fire in Standard Notes' bundled web app (6
    findings, all true) and in Logseq (5 more, all true). Assignments to `innerHTML` were left out: of 192
    matches in the corpus, about half are fixed markup and the rest can't be
    told apart from attacker data by a string scan.
- The benchmark has a Capacitor app, Logseq 0.10.15 (40 apps).

### Fixed

- NET-004 no longer reports a `SslErrorHandler.proceed()` that only runs in
  debug builds: the method masks `ApplicationInfo.flags` with
  `FLAG_DEBUGGABLE` or reads `BuildConfig.DEBUG`. Cordova's
  `SystemWebViewClient` does this, so every Cordova and Capacitor app got
  a false critical (Acode, Logseq); NET-004's precision on the benchmark
  goes from 67% to 100%.
- INP-005 treats `new Function(...)` with only string literals as constant
  even when a literal holds escapes, as in PixiJS's unsafe-eval probe
  (`"return param1[param2] \x3d\x3d\x3d param3;"`).

- Apps under a code host's package (`io.github.alice.app`,
  `com.github.gotify`) no longer count every library under the same host
  as their own code: the owner prefix keeps a third part there
  (`io.github.alice.`), so Glide (`com.github.bumptech`) is a library of
  `com.github.gotify`. Used by the OWASP evidence, CRY-002 and IPC-007.
- A source tree that also holds a built `.dex` (`app/build/...`) keeps its
  sources as the app's own code for the OWASP evidence: `.java`/`.kt`/
  `.smali` files are judged by the package their path names, and vendored
  folders (`node_modules`, `Pods`, `vendor`, `third_party`) don't count.
  Before, any dex made masa count only `assets/` and `res/`. The same rule
  stops an apktool `smali/` folder from counting its libraries.

## [2.3.1] - 2026-12-02

Cordova apps whose resources were shrunk get their config checked.

### Fixed

- Cordova's compiled `config.xml` is found by content anywhere under
  `res/`, since resource shrinking renames it (Acode ships it as
  `res/ZW.xml`); before, CFG-011 and CFG-012 only looked at
  `res/xml/config.xml`.

### Changed

- The benchmark has a Cordova app, Acode 1.13.5 (39 apps), and MobSF was
  rerun on the 32 comparison apps (same results as in November) and on
  Acode (`bench/COMPARISON.md`). `bench/mobsf.py` takes the report from the
  scan response, since MobSF 4.6.9 answered "Report not Found" to
  `report_json`.

## [2.3.0] - 2026-12-02

Bundled libraries no longer earn an app OWASP credit, cross-platform apps
say which framework they use and how much of it masa reads, and 8 new rules
cover FileProvider root paths, implicit broadcasts, `setResult()`, Cognito
ids and Cordova/Capacitor configs. On the benchmark: precision 89%, recall
97% (60/62), BIN-003 precision 78% -> 90%.

### Added

- **Rules for weaknesses no rule covered.** Of the training apps' 19
  out-of-reach weaknesses, 8 now have a rule and are found:
  - CFG-010: a FileProvider paths file declares `<root-path>` (OVAA,
    InsecureShop). Resource files are found by content anywhere under
    `res/`, since resource shrinking renames them (`res/zz.xml`).
  - IPC-007: an Intent with one of the app's own actions gets extras and is
    sent with `sendBroadcast()` without a package, component or permission.
    Launcher shortcut and badge broadcasts, meant for other apps, are not
    reported.
  - IPC-008: `setResult()` returns the incoming Intent of an exported
    activity, or passes on the data another app returned to
    `onActivityResult` (a copied value in a fresh Intent is fine).
  - SEC-012: a hardcoded AWS Cognito identity pool id.
  - STO-002 from bytecode: `File.setReadable/setWritable(true, false)`.
  InsecureShop's "intercepted implicit intent" turned out to be the
  dynamic receiver IPC-006 already finds, so it moved in scope too.
- **Cross-platform apps.** The coverage block (console, Markdown, HTML,
  JSON, SARIF) names the framework an app is built with (Flutter, React
  Native, Cordova, Capacitor, Xamarin/.NET, Unity) and how much of its code
  masa reads: a Flutter app's Dart code in `libapp.so` is scanned for
  strings, not analysed.
  - Cordova and Capacitor configs are checked: CFG-011 (the WebView may
    navigate to any origin, which then reaches the native plugins),
    CFG-012 (`<access origin="*">`), CFG-013 (WebView remote debugging on
    in the shipped build) and NET-019 (Capacitor allows cleartext or mixed
    content). An APK's compiled `res/xml/config.xml` is decoded for them.
  - A Flutter AOT snapshot (`libapp.so`, `App.framework/App`) is no longer
    reported for a missing stack canary (NAT-009) or ARC (NAT-010): no C
    compiler produced it.

### Changed

- **The OWASP score no longer credits libraries.** Secure random, AEAD,
  key derivation, keystore/keychain, biometrics, consent and root detection
  count only when the app's own code uses them: its classes (under its
  package or its launcher activity's, plus R8's renamed ones, which may
  hold app code), its `assets/` and `res/` files, and its native libraries
  other than bundled engines (Conscrypt, Cronet, Flutter, WebRTC, React
  Native, Hermes, OpenSSL/BoringSSL and the like). kotlin-stdlib's
  `File.isRooted` no longer passes for root detection, and OkHttp's GCM
  cipher suites no longer pass for AEAD. On iOS, `Frameworks/` doesn't
  count, except Flutter's `App.framework` and Unity's
  `UnityFramework.framework`, which hold the app's own code. Before, androidx's `FingerprintManagerCompat` alone earned the
  biometrics check and Play services' opt-in strings the consent check in
  nearly every app. The report names the controls seen only in libraries.
  R8 sometimes moves app code into a library's class (Aegis's keystore
  code sits in an androidx class); a library-named class that calls the
  app's own classes counts as app code, since a library can't know the app.

### Fixed

- The network security config of apps whose resources were renamed by
  shrinking (`res/8G.xml`) was not found when the manifest names it by
  resource id; it now is, so NET-003/NET-017 report K-9, F-Droid, FairEmail
  and 15 more apps that allow cleartext or trust user CAs.

## [2.2.1] - 2026-12-01

OWASP category scores no longer give credit for evidence that matched inside
other words.

### Fixed

- **OWASP score evidence matched inside other words.** The "certificate
  pinning implemented" check (M5-3) matched `pinning` in `BIKING_SPINNING`
  (a Google Fit constant in Play Services) and passed for any app bundling
  OkHttp's `CertificatePinner` class, used or not; it passed for 25 of the
  37 benchmark APKs and now for the 3 that ship a pin (`<pin-set>` in a
  compiled network config, which is now decoded for evidence, or a
  `sha256/...` hash). The consent check (M6-3) matched "OptIn" inside
  `mDrawableTopTint`, an Android widget field; it now needs whole words or
  camelCase parts. On iOS, root detection matched `frida` inside "Friday".
  Findings are unchanged; category scores drop where credit was unearned
  (InsecureBankv2's M5 goes from 50% to 30%).

## [2.2.0] - 2026-12-01

Recall measured honestly and then raised: masa finds 96% of four training apps'
published weaknesses (was 59%), at 88% precision on a 38-app benchmark.

### Changed

- **Recall gaps closed: 96% of the training apps' documented weaknesses**
  (49/51, was 59%), with precision held at 88% (1,162/1,313) and every new
  finding on the 34 other apps labelled (74 true, 2 false).
  - `resources.arsc` is read: the string values of a compiled app's
    resources are scanned as a new `resource` file kind, for secrets and
    staging hosts (network rules skip it: mostly links shown to users). It
    finds OVAA's dev credentials and Damn Vulnerable Bank's Google API key.
    CFG-005 accepts `user:password@` hosts, and such a URL is a SEC-009.
  - New bytecode checks: WebView `setAllowFileAccess`/`setAllowContentAccess`
    (NET-012) and `...FromFileURLs` (NET-013) set to true; any
    `SslErrorHandler.proceed()` (NET-004); `MessageDigest.getInstance("MD5")`
    in the app's own package (CRY-002); `BiometricPrompt.authenticate`
    without a `CryptoObject` outside a library that also uses one (ATH-003);
    `createPackageContext` then `loadClass` (SCP-003); an XOR right after
    `charAt` on a constant string (CRY-009); a clipboard label naming a
    card, password, OTP or key (PRI-004); a receiver registered for an
    app-defined action without export flags (IPC-006); literal
    password-like values put into a map in a credentials method (SEC-009).
  - Taint: text typed into an `EditText` reaching raw SQL (INP-001) or
    logged after a password label (LOG-001); JSON access/auth/refresh tokens
    and JWTs in logs; Intent values kept in a field before use (INP-004,
    INP-002); provider `openFile` URIs (INP-002). SEC-006 knows `sk-...` keys.
- **Recall measured on four training apps.** AndroGoat, OVAA, Damn
  Vulnerable Bank and InsecureShop joined the benchmark, with each published
  weakness scored one by one: a finding of the mapped rule must point at the
  right class or file. masa finds 30 of the 51 it has a rule for (59%), and
  19 more are out of any rule's reach (listed in `bench/BENCHMARK.md`, not
  dropped). The README's "100% recall" rested on 14 weaknesses in two apps;
  per app and rule it is now 69% (38/55). Precision is 88% (1,088/1,237).
  `bench/run.py` reads `documented` entries, reports found, missed and out of
  reach per app, and fails `--check` when fewer are found.
- **Network security config in compiled apps.** The manifest names it by
  resource id, which masa read as missing, and the file is binary XML, which
  masa read as text, so NET-003 and NET-017 never fired on a real APK. masa
  now finds the file by content and decodes binary XML (AndroGoat and Damn
  Vulnerable Bank trust user CAs and allow cleartext). The demo app is built
  the way aapt builds apps (a referenced, compiled config), so tests cover it.
- Less noise, measured on that benchmark: 109 false positives removed and no
  labelled true positive lost, so precision is 85% (1,003/1,183, was 83%
  before the new apps and 78% with them). Jitsi Meet goes from 50% to 75%,
  Standard Notes from 26% to 69%.
  - NET-001 skips identifier and doc hosts (slf4j.org, webrtc.org's
    `rtp-hdrext` IDs, ietf.org, any jabber.org), namespace paths (`.../ns/...`),
    `http://%s` host templates (React Native's dev server), and links after
    "See also", "shown here" or "refer to".
  - Translation files (JSON, YAML, properties, .po, .arb, .ftl under
    `locales/`, `i18n/`, `l10n/`, `lang/` or `translations/`) count as
    documentation, so their example URLs are no longer endpoints. NET-008
    (hardcoded IP) skips documentation, like NET-001.
  - INP-002 skips JavaScript's `new File([blob], name)`.
  - `public-suffix-list.txt` is skipped like the `.dat` public suffix lists.
- The last false positives on the React Native apps, 32 across the
  benchmark, again with no labelled true positive lost: precision 87%
  (1,003/1,151), and Jitsi Meet and Standard Notes have none left.
  - LOG-001 stops at `;`, `{` or `}` instead of reading 120 characters into
    the next function, and skips a parser's "Stuck with token" message.
    LOG-002 needs "debug" inside the `print(...)` call itself.
  - SEC-006 skips URL parameter names (`?apiKey=` + a variable). SEC-009
    skips "values" that start with code (`)`, `+`, `,`, `.concat(`), where
    the quote closed a string such as `'a=ice-pwd:'`. The demo app loses a
    SEC-006 on `"...?access_token=" + AUTH_TOKEN` for the same reason; the
    hardcoded token itself is still reported.
  - NET-006 needs ssl, cert or tls next to "unpinning".
  - NET-001 skips links in prose ("will be http://...", "added, http://...")
    and `href=` links, `references:[...]` lists, and jitsi.org's XMPP
    namespaces, css-infos.net, momentjs.com and phrogz.net. NET-008 skips
    "will be http://..." too. NET-010 skips `docs.` hosts and CFG-005 skips
    `/doc/` and `/docs/` paths.
- The benchmark has two React Native apps: Jitsi Meet (plain JS bundle) and
  Standard Notes (Hermes bundle plus a bundled web app), 161 findings, 142
  labelled under new criteria in `bench/LABELLING.md`. They are the noisiest
  apps; recall stays 100% (14/14).
- Four labels in FairEmail and App Manager followed their findings to new
  fingerprints: 2.1.0's snippet window changed the snippets of matches deep
  in long lines.
- `bench/run.py --check` no longer reports a rule as regressed when all its
  findings were false positives and it stops firing (precision 0 -> n/a).
- The release workflow uses `actions/upload-artifact` and
  `actions/download-artifact` v7 (v4 ran on the retired Node.js 20).


## [2.1.0] - 2026-11-29

React Native apps get scanned, and big apps scan much faster.

### Added

- **React Native bundles.** A plain JavaScript bundle (`index.android.bundle`,
  `main.jsbundle`, any `.js`) is scanned as source up to 64 MiB instead of
  being skipped at the 8 MiB text limit. Element and Jitsi Meet (11 MB
  bundles each) now report complete coverage, with 18–19 extra findings
  each (MD5/SHA-1 in bundled libraries, `getMacAddress`, analytics
  endpoints). The bundle costs about 10 s of scan time.
- **Hermes bytecode** is recognised by its magic bytes in APKs and IPAs, and
  its string table is read (16- and 12-byte function headers, so both the
  main and static_h Hermes formats) and scanned like dex strings. A file
  whose layout doesn't decode falls back to raw strings. Either way the
  coverage block says the code itself was not analysed. On Standard Notes
  (F-Droid, Hermes v96) all 15,626 strings are read, where raw extraction
  would have merged them into 753 runs, one of them 94,760 characters.

### Changed

- Faster scans of large apps: each rule now gets literal anchors derived
  from its regex (text any match must contain), and a string or file without
  one is skipped without running the regex. Findings are unchanged; on four
  F-Droid apps scans took 32–47% less time (Element 75 → 40 s, OsmAnd
  94 → 64 s, Wikipedia 43 → 27 s), except Termux, where time goes to native
  libraries rather than regexes.
- A source map (`*.map`) is skipped when the file it maps ships beside it
  (`app.js.map` next to `app.js`): that code is scanned in the generated
  file, and the map's comments and license headers only added noise. A map
  without its file is still scanned. On Standard Notes this removes 19
  findings (4 duplicates, 13 from comments, 2 readable names such as a
  bundled PDF library's `rc4`), cuts the scan from 63 s to 54 s, and makes
  coverage complete, since its two maps over 8 MiB no longer count as
  skipped.
- The literal-anchor prefilter now also covers non-ASCII text, which used
  to always run every regex. Lowercasing plus mapping dotless i and long s
  to `i`/`s` keeps every match `(?i)` could make (checked against every
  code point in the tests). Standard Notes, whose web assets include
  multi-megabyte non-ASCII one-line JS files, scans in 63 s instead of
  194 s with identical findings: one rule (IPC-001) had been backtracking
  through a 2.7 MB line at every `var`.
- On minified lines (over 240 characters) a finding's snippet is the 240
  characters around the match rather than the start of the line, and
  `pattern-not` checks that window instead of the whole line. Snippets
  (and so fingerprints) only change where the match used to fall outside
  the snippet.
- A key/value match whose key appears on 5 or more minified lines of one
  file is a translation or lookup table (`password:"Passwort"`,
  `password:"Senha"`, ...) and is dropped.
- SEC-009/SEC-010 skip values that contain their own key
  (`password:"$t(lockRoomPassword)"`, `LOGIN='LOGIN'`) and, like CRY-007,
  values made only of `\u` escapes (emoji tables). NET-001 skips XML
  namespace URIs (after `xmlns=`/`xmlns:`, or under `/protocol/`) and
  "Read more at" documentation links. On the benchmark this removes 6 false
  positives and no labelled true positive.

## [2.0.0] - 2026-11-29

masa now reads code, not just strings, and its rules are data.

### Added

- **Rules as data**: the 101 rules moved from Python to TOML
  (`masa/data/rules/<category>.toml`, format in `docs/RULES.md`), with
  CWE/MASVS ids, optional `pattern-not` (drop a match whose line also
  matches) and `pattern-inside` (keep only matches inside a span), and
  vulnerable/safe fixtures for every pattern rule (134 in all). The loader
  refuses unknown keys, bad regexes, bad severities/OWASP ids and clashing
  ids, naming the rule.
- `masa analyze --rules PATH` (repeatable) adds your own rule files or
  directories; `masa rules --test [PATH]` runs the fixtures and exits 1 on
  a failure (CI runs it on the installed wheel).
- **Bytecode analysis** (`masa/dexcode.py`, no dependencies): masa decodes each method's Dalvik instructions and follows
  literals, fields (including values set in constructors and `<clinit>`),
  StringBuilder chains and call results through registers, and up to three
  calls deep through parameters. New code checks: password fields in
  `Log.*` (LOG-001), credential keys in `putString` (STO-001), framework
  SQLite opened (STO-004, once per dex), `setJavaScriptEnabled(true)`
  (NET-018), a fixed IV (CRY-006) and a fixed key (CRY-008) reaching
  `IvParameterSpec`/`GCMParameterSpec`/`SecretKeySpec`. Findings carry
  `evidence_type: "bytecode"`, the method, and the value trace, e.g.
  `aes256encrypt(field CryptoClass.key = "This is the super secret key
  123".getBytes()) -> new SecretKeySpec(parameter 2)`. Only methods that
  call a checked API are decoded.
- **Control flow**: methods are split into basic blocks (gotos, branches,
  packed/sparse switches, try/catch handlers from the dex try tables);
  each block starts from the join of its predecessors, and a register that
  differs by path holds every alternative. A value set in a block that
  jumps away no longer leaks into code it cannot reach.
- **Taint from incoming Intents**: in exported, permission-less
  activities, services and receivers, data from `getIntent()` or the
  Intent handed to `onReceive`/`onNewIntent`/`onStartCommand`/`onBind`/
  `onHandleIntent` is followed (through up to three calls) into
  `startActivity` & co. as a nested Intent (IPC-001), `rawQuery`/`execSQL`
  (INP-001), `new File(...)` (INP-002) and `WebView.loadUrl` (INP-004,
  new rule, CWE-601). A method named like a sanitizer (`sanitize*`,
  `validate*`, `escape*`, `canonical*`) ends the taint. On the corpus: two
  real paths in Fossify Notes (a VIEW Intent's `real_file_path_2` extra
  opened as a `File`), labelled tp.
- **Content-provider taint**: in exported providers without a permission,
  the `selection`, `projection` and `sortOrder` arguments of `query`,
  `update` and `delete` are followed into the SQL text parameters of
  `SQLiteDatabase` and `SQLiteQueryBuilder` (INP-001; bound
  `selectionArgs` and `ContentValues` never count). Finds InsecureBankv2's
  insecure provider (3 paths).
- Benchmark: recall 57% -> **100%** (14/14); precision 81% -> 83%. Every
  new bytecode finding is labelled (75 tp, 1 fp).
- `masa.samples.DexAsm`, a small Dalvik assembler (with labels, branches
  and try/catch) for test fixtures.

### Changed

- **Python 3.11+** is required (3.10 reached end of life in October 2026);
  the rules are read with the standard library's `tomllib`.
- Scan time over the 32 benchmark apps is about 340 s, roughly 10% more
  than 1.4.1, for the bytecode pass.

### Removed

- `masa/taxonomy.py`: CWE and MASVS ids now live in each rule's TOML entry
  (`Rule.cwe`, `Rule.masvs` are unchanged).

- `bench/COMPARISON.md`: masa vs MobSF 4.6.9 on the 32 benchmark apps
  (`bench/mobsf.py` drives MobSF's REST API). Recall 8/14 vs 4/14, precision
  on the clean apps 82% vs 70% (sampled), 500 s vs 5,076 s.
- Label review: 60 random labels re-checked against MobSF's decompiled code,
  manifest parser and binary analysis: 56 confirmed, 4 inconclusive, 0
  contradicted. The InsecureBankv2 and UnCrackable L1 ground truth is now
  verified against decompiled code.

## [1.4.1] - 2026-11-29

### Added

- Benchmark corpus grown from 12 to 32 apps (20 more F-Droid apps: crypto,
  VPN, XMPP, sync, file managers, a Flutter app). Precision on 1,058
  labelled findings is 81% (88% on the first 12); recall unchanged at 57%.

- CI job `bench` runs `bench/run.py --check` on changes to `masa/` or
  `bench/` and fails when a rule's precision or recall drops. Apps are
  cached by `corpus.json` hash; F-Droid downloads fall back to
  `/archive/` once a version leaves `/repo/` (the sha256 pin still holds).

### Changed

- NAT-002 (weak crypto in native code) now fires on ELF **imports**
  (undefined `.dynsym` entries such as `MD5_Init`, `EVP_sha1`): code that
  calls a weak primitive. Libraries that embed BoringSSL/OpenSSL (Flutter,
  Cronet, WebRTC, libarchive) export those names and carry cipher-name
  tables; that was 512 false positives on the grown corpus, now 0.
- SEC-007 (private key) needs a base64 body after the PEM header; the bare
  header is a constant in every PEM parser (sshj, BouncyCastle).
- NET-006 no longer matches `allowInsecure`, which never once meant pinning
  (a settings label in a Flutter app's translations).
- AboutLibraries credits lists and license texts are recognised by content,
  so resource shrinking (`res/M7.json`, `res/XB`) no longer hides them;
  `DEPENDENCIES` counts as a doc file; NET-001 skips XMPP namespaces.
- PRI-001 matches whole identifiers (`getDeviceId`, not `sGetDeviceIdMethod`,
  `getDeviceIdleController` or `loadWidgetDeviceIdPref`).
- SCP-002 needs the Apache client packages (`org.apache.http.client|impl|conn`)
  or `AndroidHttpClient`; other classes named `DefaultHttpClient` and the
  legacy jar's path no longer count.
- SCP-003 matches `DexClassLoader`/`InMemoryDexClassLoader` only;
  `PathClassLoader` is every app's own loader.
- CRY-002/CRY-003 skip Guava's `Hashing.md5()`/`Hashing.sha1()` message text.

### Fixed

- Manifest, binary-structure and behaviour findings (CFG-*, PERM-*, BIN-*,
  NAT-006..010, ...) carried no CWE or MASVS id in JSON, Markdown and HTML:
  they were built from rule copies made before the ids were attached. SARIF
  was not affected.
- PERM-002 (permission declared but unused) called used permissions unused:
  its usage keywords were whole words, so `getExternalStorageDirectory`,
  `FusedLocationProviderClient` or `GeofencingClient` never counted as use.
  All 20 keywords now match as prefixes.

## [1.4.0] - 2026-11-28

Rules tuned against a labelled benchmark of 12 real apps: precision 88%,
recall 57% (`bench/BENCHMARK.md`).

### Added

- `bench/`: a benchmark on real apps. `python bench/run.py` downloads a
  pinned corpus (InsecureBankv2, OWASP UnCrackable, 7 F-Droid apps), scans
  it and scores recall and precision against `bench/truth/`, writing
  `bench/BENCHMARK.md`; `--check` fails when a rule scores worse.

### Changed

- NET-010 (hardcoded API endpoint) now needs an API-shaped URL: an `api`
  host (`api.x`, `api-v2.x`, `*apis.com`) or an `/api`, `/rest`, `/graphql`,
  `/rpc` or `/vN` path segment. It used to match any URL, and on the
  benchmark 98% of its 7,726 hits were licenses, docs, XML schemas and
  timezone data. It now fires 174 times, nearly all on real backends.
- NET-001 (cleartext HTTP URL) skips URLs that are never fetched: XML
  namespaces and schemas (`schemas.*`, `schema.org`, `purl.org`,
  `xmlpull.org`, `microformats.org`), JAXP property names
  (`http://javax.xml.…`) and license links (Apache, GNU, OSI). The bundled
  Public Suffix List (`public_suffix_list.dat`, `effective_tld_names.dat`)
  is no longer text-scanned: its comments name every domain registry's
  website. On the benchmark NET-001 went from 1,773 hits to 122.
- CRY-001 (DES/3DES) matches the transformation code asks for: `"DES"`,
  `"DESede"`, `"DES/CBC/PKCS5Padding"` and the like, quoted in source or as
  a whole dex string, plus `kCCAlgorithmDES`/`kCCAlgorithm3DES`. It no
  longer fires on TLS cipher-suite tables, OpenSSL and BouncyCastle
  algorithm catalogs, SQLite's `fts3DestroyMethod` (a case-insensitive
  `3DES` match), or bare `CCCrypt`, which CommonCrypto also uses for AES.
  Known gap: an app that explicitly enables a `3DES_EDE` TLS suite is no
  longer reported. On the benchmark CRY-001 went from 493 hits to 7.
- Weak-crypto rules (OWASP M10, e.g. NAT-002, CRY-004) skip bundled crypto
  libraries (`libconscrypt*`, `libcrypto*`, `libssl*`, `libsqlcipher*`, …):
  a TLS library exports `EVP_des_cbc` because it implements DES, not because
  the app uses it. Secret, endpoint and hardening checks still run on them.
  NAT-002 went from 477 hits to 0, all of them in Conscrypt.
- PRI-002 (analytics/tracking SDK) is case-sensitive and finds Adjust by its
  package (`com.adjust.sdk`, `ADJConfig` on iOS). `(?i)Adjust` matched the
  word "adjust" in every app (`setAdjustViewBounds`, SQLite's
  `whereRangeAdjust`, ...): 429 of its 431 benchmark hits, all in F-Droid
  apps, which ban trackers. It now also detects Google Analytics by its entry
  class. On the benchmark: 431 hits to 1, Google Analytics in InsecureBankv2.
- CFG-005 (staging/test endpoint) needs the keyword as a whole host label or
  a dash-separated part of one (`staging.x`, `api-dev.x`, `qa2.x`), never the
  TLD, or a special-use `.test`/`.internal`/`.local` host. "dev" inside
  `developer.android.com`/`developers.google.com` and the public `.dev` TLD
  (`protobuf.dev`, `amp.dev`) were 96% of its hits. Also added `stage`,
  `stg`, `uat` and `preprod`. On the benchmark: 268 hits to 12.
- Every rule under 50% precision on the labelled benchmark was fixed
  (`bench/LABELLING.md` has the criteria); overall precision went from 66%
  to 88%, recall unchanged:
  - NET-008 skips loopback (`127.*`, `0.0.0.0`).
  - NET-006: `allowInsecure` must be a whole word, not part of ExoPlayer's
    `forceAllowInsecureDecoderComponents`.
  - INP-* run on source code only: `new File(` never survives compilation,
    so in dex it only ever matched messages.
  - IPC-004 needs a call (`checkCallingOrSelfPermission(`); bare method names
    in dex are references from AndroidX.
  - CRY-004 matches the transformation (`"RC4"`, `"ARCFOUR"`,
    `kCCAlgorithmRC4`), not catalogs or cipher blocklists.
  - PRI-001 drops telephony IDs (`getDeviceId`, `getImei`, ...) when the app
    lacks `READ_PHONE_STATE`, without which the call only throws (8% -> 100%).
  - CFG-005 skips URL patterns with `*` wildcards (link-cleaning lists).
  - BIN-002 counts R8/ProGuard's 1-2 letter class names as obfuscation
    evidence; compiled apps rarely contain the word "ProGuard".
  - NET-001 (15% -> 33%) skips docs (extensionless `README`, `CHANGES`,
    `LICENSE`, ... are docs now), comment-only lines (also NET-010), "See /
    Check http://..." messages, DTD identifiers, `/ns/` namespaces, media and
    XML-feature identifiers, `example.com`, MPL/EPL license links, and the
    generated `aboutlibraries.json` credits list. Its remaining false
    positives are library homepage strings that a string cannot tell apart
    from a real URL.
- NET-001 is now **medium** (was high). At 33% precision on the benchmark, an
  `http://` string alone cannot show the app fetches it, so it should not
  fail a `--fail-on high` build by itself. Cleartext enabled in the manifest
  or network security config (NET-002, NET-003) stays high.

## [1.3.1] - 2026-11-28

### Fixed

Found by the first benchmark run; none showed up on masa's own fixtures,
because the fixture builders shared each bug.

- Binary `AndroidManifest.xml` from real APKs was never read: string pool
  offsets were taken from the chunk start instead of `stringsStart`, and the
  AXML builder wrote them the same wrong way. Every real APK came out with
  no package, components or permissions, so all manifest checks (exported
  components, debuggable, backup, target SDK, permissions) were silent, while
  the scan still reported complete coverage. On InsecureBankv2, recall of
  the expected weaknesses went from 29% to 57%.
- The manifest `package` was looked up in the `android:` namespace and was
  always empty on real APKs.
- Any real IPA crashed masa: the provisioning-profile parser caught
  `plistlib.InvalidPlistException`, which does not exist. Real profiles are
  CMS-signed, so they always hit that path. The embedded plist is now
  parsed, which also makes the `get-task-allow` check (CFG-004) work on real
  IPAs.
- `META-INF/*.SF` and `*.MF` signature files were scanned as code, so their
  `SHA1-Digest` lines fired NAT-002 about 1,900 times across 12 apps.

## [1.3.0] - 2026-11-26

On PyPI under the name `masa-scan` (`masa` was taken). The command and the
import name stay `masa`.

### Added

- Suppressions: inline `masa-ignore` / `masa-ignore: ID[, ID] -- reason`
  comments, on the finding's line or on a comment line just above it, and a
  `.masa.toml` / `.masa.json` config with `[[ignore]]` entries (`rule`,
  `path` glob, required `reason`). Suppressed findings move
  to `suppressed` in JSON and carry SARIF `suppressions`; they no longer
  fail the gate or count toward the grade. `--config PATH` picks the file.
- Baseline mode: `--baseline old.report.json` keeps findings already in an
  earlier report as `baselined` (SARIF `baselineState: unchanged`), and only
  new ones fail the gate. Baselines must come from masa 1.3 or later.
- Every finding has a `fingerprint` (rule, file, normalised snippet, extra
  fields; no line number), so it survives code moving around.
- CWE and OWASP MASVS v2 ids on every rule (`masa/taxonomy.py`), in JSON,
  Markdown and HTML, in `masa rules`, and as SARIF tags
  (`external/cwe/cwe-798`) for GitHub code scanning.
- GitHub Action (`action.yml`): `uses: N4khlA/MobileApp_SecAnalyzer@v1.3.0`.
  It uploads SARIF and then applies the gate, so alerts show even on a failed
  build.
- Release workflow publishing to PyPI through trusted publishing (no stored
  token).
- Android IPC rules (`ipc` category): intent redirection (IPC-001), mutable
  implicit PendingIntent (IPC-002), sticky broadcasts (IPC-003),
  `check/enforceCallingOrSelfPermission` (IPC-004), caller identity from
  Intent extras or `getCreatorPackage` (IPC-005), dynamic receivers without
  an export flag (IPC-006).
- Manifest checks: providers with only read or write permission (CFG-006),
  components guarded by a `normal`/`dangerous` custom permission (CFG-007),
  deprecated `signatureOrSystem` (CFG-008), root-wide
  `grant-uri-permission` (CFG-009). Custom `<permission>` declarations are
  now parsed from both binary and plain-text manifests.
- `network_security_config.xml` trusting user CAs outside
  `<debug-overrides>` (NET-017); `<pin-set>` counts as pinning evidence.
- WebView JavaScript enabled (NET-018), secrets on the clipboard (PRI-004),
  no `FLAG_SECURE` (PRI-005).
- Biometrics used as a yes/no gate without a Keystore/Keychain key, on
  Android and iOS (ATH-003); custom iOS URL schemes (ATH-004).
- iOS storage: `kSecAttrAccessibleAlways` (STO-008) and disabled file Data
  Protection (STO-009).
- Binary hardening: missing stack canary on ELF and Mach-O (NAT-009),
  Objective-C without ARC (NAT-010), v1-only APK signing / Janus (BIN-005),
  unsigned APK (BIN-006, info).
- dex2jar + CFR decompiler pipeline (CFR via a `cfr` wrapper or
  `MASA_CFR_JAR`). jadx is now tried first, since the rules target Java
  source and apktool only yields smali.
- `tests/test_detection.py`: vulnerable/safe pairs for every new rule plus
  clean-app false-positive scans.

### Changed

- Pattern rules only run on the file kinds they apply to. API-call rules
  (crypto, storage, logging, auth, input, IPC, supply chain) skip
  configuration and documentation files; native rules (NAT-001..004) run on
  native binaries and C/C++/Objective-C source only. Secrets and endpoints
  are still reported in every file.
- SARIF `partialFingerprints` moved from `masa/v1` (included the line) to
  `masa/v2` (the line-free fingerprint). GitHub will re-open existing alerts
  once after upgrading.

### Fixed

- NAT-002 (weak crypto in native code) fired on Java source and dex strings,
  duplicating the CRY rules, yet missed OpenSSL symbols such as `MD5_Init`
  and `DES_key_schedule` because `\b` treats `_` as a word character. On
  the demo APK: 6 misplaced hits gone, 2 real ones in `libvulnbank.so` found.
- `android:exported="false"` in a plain-text manifest was read as the
  string `"false"`, which is truthy, so private components were reported as
  exported (CFG-001, high).
- Manifest findings have no line number, so de-duplication kept only the
  first exported component and the first dangerous permission.
- Gradle projects (`app/src/main/AndroidManifest.xml`) failed with
  "AndroidManifest.xml not found".
- Exported activities, services and receivers without an intent-filter
  were never reported. The launcher activity is no longer reported unless
  it also accepts other actions.
- Providers protected by `readPermission`/`writePermission` were reported
  as unprotected.
- BIN-002 and BIN-003 ("no obfuscation", "no root detection") carried a
  regex that matched the evidence itself, so they fired on the exact line
  that proved the protection was there.
- NET-010 fired on the `xmlns:android` schema URL in every manifest, and
  NET-001 (high) on the Apple DTD URL in every XML plist.
- 64-bit Mach-O `cryptid` was read from the padding field, so encrypted
  App Store binaries were reported as unencrypted (BIN-004).
- The AXML builder could not write `TYPE_INT_HEX` attributes.

### Changed

- Minimum Python version is 3.10. Python 3.9 reached end-of-life in October
  2025, and current pytest and setuptools releases no longer install on it.
- CI tests Python 3.10-3.14 and builds the wheel on 3.14.
- CI uses `actions/checkout@v7` and `actions/setup-python@v7`.
- Dependabot only raises a version floor when a new release falls outside the
  allowed range, and groups updates into one PR per ecosystem.

## [1.2.0] - 2026-10-21

### Added

- Scan coverage tracking. Every file that could not be analysed, and every
  file scanned only as raw strings, is listed in the console, JSON, Markdown,
  HTML and SARIF output.
- `--strict` fails the gate when any input file could not be analysed.
- Unrecognised `.so` files are now scanned as raw strings instead of skipped.

### Changed

- **Breaking:** exit codes now match Semgrep and Bandit. `1` means the gate
  failed (it was `2`), and `2` means an error (it was `1`). The old scheme
  could not tell a failed gate from a mistyped command, because argparse
  also exits `2`.
- `masa` with no command prints help to stderr and exits `2`.
- The reason for a failed gate is printed to stderr.
- APK and IPA loading share one reader in `masa/archive.py`.

### Fixed

- A zip entry with a forged size or bad CRC was silently dropped, so the
  scan looked cleaner than it was. On the demo APK, forging the size of
  `classes.dex` hid 18 of 38 findings with no warning.
- A corrupt deflate stream, an encrypted entry or an unsupported compression
  method aborted the whole scan instead of skipping that entry.
- Text files over 8 MiB, and folder-mode files over the size limit, were
  skipped without being reported.
- A finding on `AndroidManifest.xml` was reported again for the normalized
  manifest view, inflating counts and the risk score.
- The SHA-256 in the HTML report header was unreadable.

## [1.1.0] - 2026-10-21

### Added

- SARIF 2.1.0 output through `--sarif PATH`, including rule metadata and
  `security-severity` properties for code scanning.
- `--fail-on` severity gate. `masa analyze` exits 2 when a finding at or above
  the requested level is present.
- `--version` and the `masa 1.1.0` output.
- GitHub Actions CI for Python 3.9-3.13, plus a wheel build/install job.
- Dependabot configuration for pip and GitHub Actions.
- Zip size limits before APK/IPA entries are decompressed into memory.
- Tests for SARIF, the severity gate, archive limits and platform detection.

### Changed

- The sample fixture builder moved to `masa/samples.py`, so `masa demo` works
  from an installed wheel instead of only from a source checkout.
- `masa demo` writes to `./masa-demo` by default.
- Minimum Python version is 3.9. Python 3.8 is end-of-life.
- The report version string now comes from `masa.__version__`.
- Development setup uses `pip install -e ".[dev]"`.

### Fixed

- `detect_platform` treated any path containing `.app` as an iOS bundle.
- Removed unused imports and variables reported by ruff.
