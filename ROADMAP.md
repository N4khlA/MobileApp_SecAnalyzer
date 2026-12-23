# masa roadmap

Where masa is today (v2.11.1, on PyPI as `masa-scan`): 120 rules, the
pattern ones as TOML data with fixtures, plus manifest, plist, binary and
Dalvik bytecode checks (value tracking and Intent/provider taint, no
decompiler), each tagged with CWE and MASVS ids. It is zero-dependency,
reports in SARIF, JSON, Markdown and HTML, has a coverage-honest
"incomplete scan" signal, supports suppressions, baselines and custom rules,
and ships as a GitHub Action. On a labelled benchmark of 44 real apps its
findings are 96% precise. Recall is measured on the published weakness
lists of training apps: 100% (61/61) on the four Android ones, 96% (27/28) on
iGoat-Swift and DVIA-v2.

What holds it back: apps built with Flutter or Unity are read as
strings only, and Xamarin/.NET ones as strings, embedded files and four code
checks: TLS validation, weak crypto, stored secrets and SQL (the report's coverage block now names the framework and says
so; React Native bundles are scanned, Hermes ones as strings only), and data is followed into another
component only through explicit Intent extras (not through implicit
Intents, services' binders or shared storage).

The direction is to become **the lightweight, CI-native MobSF alternative**: one
`pip install`, no server, honest about what it did not scan, with numbers
measured on real apps behind every rule.

---

## v1.3: usable in a real pipeline (released 2026-11-26)

The goal of v1.3 is that a team can adopt masa without it nagging them forever.

- [x] **Suppressions**: support an inline `// masa-ignore: SEC-006 reason` comment
      and a `.masa.toml` file with `ignore = [{rule, path, reason}]`. Suppressed
      findings still appear in JSON/SARIF with `suppressions[]` (SARIF supports
      this natively).
- [x] **Baseline mode**: `masa analyze app.apk --baseline old.json` reports only
      new findings. Fingerprint each finding as rule + file + normalised snippet,
      not by line number.
- [x] **CWE + MASVS/MASTG ids on every rule**, for example `SEC-001 → CWE-798,
      MASVS-STORAGE-1`. Put them in SARIF `taxa` and show them in the HTML report.
      Auditors look for these ids.
- [x] **Per-rule file scoping**: add `Rule.applies_to` (for example
      `{"java","kt","smali"}`) so crypto rules stop matching `.md` and `.json`.
      This is the cheapest false-positive win and it also speeds up scanning.
- [x] **PyPI release + GitHub Action**: `pip install masa-scan` (`masa` was
      taken) and `uses: N4khlA/MobileApp_SecAnalyzer@v1.3.0`, from this repo's
      `action.yml`. Releases publish through PyPI trusted publishing on a tag.

## v1.4: prove it works (1.4.0 released 2026-11-28; partly done)

The goal of v1.4 is a precision/recall table that no one can argue with.

- [~] **Benchmark corpus** in `bench/`, using known-vulnerable apps with published
      ground truth: OWASP MASTG test apps, DIVA, InsecureBankv2, AndroGoat,
      OVAA, and DVIA-v2 for iOS. Pin each by SHA-256 and fetch them with a
      script; don't commit the APKs. *Done for InsecureBankv2 and the four
      OWASP UnCrackable apps; DIVA, AndroGoat, OVAA and DVIA-v2 had no
      reachable download. Ground truth is a draft from published lists.*
- [~] **Clean corpus**: 50 to 100 popular open-source apps from F-Droid. Use it to
      measure the false-positive rate per rule. *27 apps so far, every
      verifiable finding labelled (`bench/LABELLING.md`).*
- [x] Add a `bench/run.py` script that writes per-rule TP/FP/FN, then a
      `BENCHMARK.md` table and a CI job that fails when precision regresses.
      *Done: `.github/workflows/bench.yml` runs `--check` on every change.*
- [~] **Head-to-head comparison** with MobSF and semgrep's mobile rules on the same
      corpus, covering precision, recall, scan time and install size. This is
      the README headline and a paper section. *MobSF done
      (`bench/COMPARISON.md`); semgrep not yet.*
- [x] Demote or delete any rule below roughly 50% precision on the clean corpus,
      and log it in the CHANGELOG the way the existing "confesses everything"
      entries do. *Nine rules fixed (66% -> 88% overall); NET-001 demoted
      to medium at 33%.*

## v2.0: past regex (released 2026-11-29)

The goal of v2.0 is to understand code, not just strings.

- [x] **Rules as data**: TOML, not YAML, because `tomllib` is in the
      standard library and YAML is not (masa stays dependency-free;
      Python 3.10 reached end of life in October 2026, so 3.11+ is
      required). One file per category in `masa/data/rules/`, with
      `pattern`, `pattern-not`, `pattern-inside`, CWE/MASVS ids and
      vulnerable/safe fixtures for every pattern rule (134 fixtures).
      `masa analyze --rules DIR` adds outside rules; `masa rules --test`
      runs fixtures; the format is in `docs/RULES.md`.
- [x] **Bytecode value tracking, no decompiler** (`masa/dexcode.py`): Dalvik
      instructions decoded natively into basic blocks (branches, switches,
      try/catch handlers), values joined per path at merge points;
      literals/fields/call results followed through registers and up to
      three calls. Six code checks (LOG-001, STO-001, STO-004, NET-018,
      CRY-006, CRY-008) took recall from 8/14 to 14/14. *Known limit: one
      pass, so a loop's back edge is ignored.*
- [x] **Taint from incoming Intents**, on the bytecode directly (no smali):
      sources are `getIntent()` and the Intent parameter of `onReceive`,
      `onNewIntent`, `onStartCommand`, `onBind`, `onHandleIntent`, and
      everything read from them (extras, `getData()`, query parameters);
      sinks are `startActivity` & co. with a nested Intent (IPC-001),
      `rawQuery`/`execSQL` (INP-001), `new File(...)` (INP-002) and
      `loadUrl` (new INP-004). Followed through up to three calls; a
      method named like a sanitizer clears the taint. Exported content
      providers count too: `selection`, `projection` and `sortOrder`
      reaching `SQLiteDatabase`/`SQLiteQueryBuilder` (INP-001).
- [x] **Reachability**: sources only exist in exported components without
      a permission (providers: without read/write permission), and a taint
      finding is a data path from such a source to the sink, so it is
      reachable by construction. No separate call graph was needed: the
      summaries already walk callers up to three levels. *Not covered:
      dynamically registered receivers (IPC-006 flags those instead).*
- [x] Stay zero-dependency: everything above runs on the standard library,
      so no `masa[deep]` extra was needed.

## Next: recall gaps found by the training apps

Each item below was a published weakness of AndroGoat, OVAA, Damn Vulnerable
Bank or InsecureShop that masa had a rule for but missed (21 of 51, recall
59%). After the items ticked here, none are left (recall 100%, 59/59, with 8
more weaknesses moved into scope by the new rules).

- [x] **Resource strings**: `res/values/strings.xml` is compiled into
      `resources.arsc`, which masa skips, so no string resource of a compiled
      app is scanned (OVAA's dev credentials, InsecureShop's Cognito pool).
- [x] **Bytecode checks for calls the patterns can't see in dex**:
      `setAllowFileAccess`/`...FromFileURLs`/`setAllowUniversalAccessFromFileURLs(true)`
      (NET-012/013), `onReceivedSslError` calling `proceed()` (NET-004),
      `MessageDigest.getInstance("MD5")` (CRY-002), `setPrimaryClip` (PRI-004),
      `BiometricPrompt.authenticate` without a `CryptoObject` (ATH-003),
      `registerReceiver` without export flags (IPC-006), `createPackageContext`
      plus `loadClass` (SCP-003), an XOR loop with a constant key (CRY-009).
- [x] **Taint from more sources**: UI input (`EditText.getText`) into
      `rawQuery` (INP-001) and, after a password label, into `Log` (LOG-001);
      JSON token fields into `Log`; Intent values kept in a field before
      `loadUrl` (INP-004).
- [x] **Across components and calls**: OVAA's deep link hands its URL to a
      non-exported WebView activity (INP-004, through Intent extras
      forwarded to an explicit in-app target), and its login logs an object
      whose `toString()` reads the password (LOG-001).
- [x] **Secrets as bare strings**: provider-prefixed keys (`sk-...`) and
      credentials put into collections (SEC-006, SEC-009).
- [x] **New rules** for weaknesses no rule covered: FileProvider
      `root-path` (CFG-010), implicit broadcasts carrying extras (IPC-007),
      `setResult` with a caller's Intent (IPC-008), Cognito identity pool ids
      (SEC-012), world-readable files from `setReadable(true, false)`
      (STO-002). Out of reach drops from 19 to 11 documented weaknesses.
      Since then: secrets in implicit activity Intents (IPC-009), a deep-link
      login URL (INP-007) and file theft via ACTION_PICK (INP-008).
      *Still out: deserialization, memory corruption, plaintext credentials
      in app files, keyboard cache, a promo code.*

## v2.x: cross-platform frameworks (pick by demand)

Most store apps aren't plain Java or Swift any more. Each framework below is a
self-contained module.

- [x] **React Native**: `assets/index.android.bundle` and `main.jsbundle` are
      scanned as JavaScript up to 64 MiB (snippets cut around the match on
      minified lines; a key repeated on 5+ minified lines is a translation
      table, not a secret). Hermes bytecode is found by its magic bytes and
      its string table read (both function-header sizes, main and static_h),
      with raw strings as the fallback. Checked on Standard Notes (F-Droid,
      Hermes v96): all 15,626 strings read. *Not done: the `AsyncStorage`
      rule (minified bundles keep no `AsyncStorage` name to match).*
- [~] **Flutter**: strings from `libapp.so` are scanned like any native
      library's (Obtainium: its store APIs, external storage), and the Dart
      snapshot is spared the C hardening checks (no false NAT-009).
      *Not done: `badCertificateCallback` returning true and
      `shared_preferences` holding secrets, which need the snapshot's code,
      not its strings.*
- [~] **Xamarin/.NET MAUI** (`masa/dotnet.py`): the C# string literals of the
      app's own assemblies, from plain `.dll` files, LZ4 or Zstandard
      compressed ones (Zstandard needs Python 3.14), assembly stores
      (versions 1 to 3) and the stub `.so` files of .NET 9 and later; Unity's
      Mono assemblies too. Embedded files (`appsettings.json`) are scanned,
      and the IL (`masa/cil.py`) shows certificate callbacks that always
      return true (NET-004), DES, 3DES, MD5 and ECB in use (CRY-001,
      CRY-002, CRY-005), secrets kept in preferences (STO-001) and input
      followed into SQL (INP-001, `masa/ilflow.py`). The reader matches
      .NET's own reflection on Microsoft's assemblies (78,101 methods).
      Keepass2Android is in the benchmark. *Not done: an app with the older
      `assemblies.blob` format there; input that arrives through XAML
      bindings or another assembly.*
- [x] **Cordova/Capacitor**: `www/` is scanned as source; `config.xml`
      (decoded when compiled into `res/xml/`) and `capacitor.config.json` are
      checked for open navigation (CFG-011), `<access origin="*">` (CFG-012),
      WebView debugging (CFG-013) and cleartext or mixed content (NET-019).
      Acode (F-Droid, Cordova) is in the benchmark: its renamed, compiled
      config (`res/ZW.xml`) is found by content. Logseq (F-Droid,
      Capacitor) is in it too: detected as Capacitor, its config checked.
- [x] Report the detected framework in the coverage block (Flutter, React
      Native, Cordova, Capacitor, Xamarin/.NET, Unity), so the report says
      how much of the app's code was read instead of looking clean.

## Later / optional

- [x] SBOM: list third-party SDKs (Firebase, Facebook, ad SDKs) found by package
  prefix, and match them against OSV for known-vulnerable versions. This covers
  OWASP M2 properly. *Done: the report and `masa diff` list 28 well-known
  SDKs (analytics, ads, attribution, crash reporting, push, payments,
  storage, networking) by dex package prefix or iOS framework and class
  name, and Android's Maven libraries with the versions the build recorded;
  `--osv` looks those up in OSV.dev (SCP-005). Not done: iOS library
  versions (CocoaPods and SwiftPM leave none in the bundle).*
- [x] Diff mode: `masa diff v1.apk v2.apk` lists permissions, exported
  components, endpoints and findings added or removed between releases.
- [x] A small dynamic companion that generates a Frida script that hooks exactly
  the APIs the static findings point at (`masa analyze --frida hooks.js`).

---

## What "bigger and better" looks like

| Milestone | Proof point |
|---|---|
| v1.3 | Installable from PyPI, used in your own CI, plus one external repo using the Action |
| v1.4 | `BENCHMARK.md` with precision/recall against MobSF on public apps |
| v2.0 | Taint findings with source→sink traces, and a lower FP rate than v1.4 on the same corpus |
| Paper | "Lightweight static analysis of mobile apps: how far does a zero-dependency scanner get?" The v1.4 benchmark plus the v2.0 taint delta is enough for a workshop paper or a strong PFE report |

Suggested order: build v1.4 before v2.0. Without the benchmark you cannot show
that taint analysis improved anything.
