# iOS code analysis: design

Date: 2026-12-06. Status: draft, for approval.

## Intent

masa should be as good on iOS as on Android. On Android, three things make
it trustworthy:

1. **Code-level checks.** `masa/dexcode.py` interprets Dalvik bytecode,
   follows constants and attacker data into API calls, and judges the
   arguments. For example, it flags `Cipher.getInstance("AES/ECB/...")` only
   when that string reaches the call.
2. **App vs library.** Findings name the app's own class and method
   (`LoginActivity.processLogin`), and practices count only when the app's
   own code shows them.
3. **Measured recall.** Four training apps publish their weakness lists.
   Each weakness counts as found only when the right rule points at the
   right place: 100% (59/59) today.

On iOS, masa has none of the three. `masa/ipa.py` reads `Info.plist`,
entitlements and text files. It then runs the pattern rules over every
printable string in each Mach-O (`native.extract_strings`) and reads the
load commands only for hardening facts (PIE, canary, ARC, encryption). It
cannot tell a call from a string, a framework from the app, or a constant
passed to `SecItemAdd` from one merely present. The benchmark has one iOS
app, UnCrackable iOS L1, so iOS recall is not measured at all.

## Goals

- Read a decrypted iOS Mach-O structurally:
  - load commands, segments and sections;
  - the symbol table and the imported symbols, from the dyld bind info or
    the chained fixups;
  - the Objective-C class list, method lists, selector references and
    class references;
  - the `__cfstring` and `__cstring` literals;
  - function starts.
- Decode enough ARM64 to follow constants within a function into calls:
  - C calls through `__stubs` to imported symbols;
  - Objective-C messages through `objc_msgSend`, with the selector in `x1`;
  - arguments in `x0` to `x7`, from immediates, address loads (`adrp` +
    `add`/`ldr`) of literals and selector refs, and GOT loads of imported
    constants such as `kSecAttrAccessibleAlways`.
- Attribute each finding to a class and method (`LoginViewController
  -login:`) or a function symbol, as on Android.
- Separate the app's code from libraries: embedded third-party frameworks,
  and statically linked pods inside the main binary, by Objective-C class
  prefix and Swift module name.
- Turn the pattern-based iOS claims into call-based ones where the binary
  shows the call. Each claim goes to the existing rule whose claim it is;
  new rules are added only where no rule covers it. The checks:
  - Keychain items with `kSecAttrAccessibleAlways` or `...AlwaysThisDeviceOnly`
    in a `SecItemAdd`/`SecItemUpdate` query.
  - `CCCrypt` with the ECB option or DES/3DES/RC4, and a hardcoded key
    passed to it.
  - `CC_MD5`/`CC_SHA1` calls.
  - `NSLog`/`os_log` with a credential-named format or argument.
  - `NSUserDefaults setObject:forKey:` with a credential-named key.
  - `UIPasteboard setString:`.
  - `UIWebView` use, and `WKWebView loadHTMLString:`.
  - `sqlite3_exec` on a string built with `stringWithFormat:`.
  - `NSFileProtectionNone` or the no-protection writing option on a write.
  - A trust challenge handler that answers `useCredential` with no
    `SecTrustEvaluate*` call.
  - Jailbreak detection and obfuscation evidence from the app's own class
    and selector names (BIN-002, BIN-003).
- Measure all of it on iOS training apps with published weakness lists,
  labelled by the method in `bench/LABELLING.md`, before and after each
  stage.

- Handle Swift inside a function, since both main benchmark apps are mostly
  Swift:
  - Swift string literals: up to 15 bytes packed into registers with
    `movz`/`movk`, longer ones as a `__cstring` address with flag bits;
  - bridging through `_bridgeToObjectiveC()` before an `objc_msgSend`;
  - Swift imports by mangled name (CryptoKit `Insecure.MD5`, Swift
    `UserDefaults`);
  - attribution of non-`@objc` methods from Swift symbols, or from type
    metadata when the binary is stripped.

  *Builder check; the designer's call: without this, most argument-level
  checks would miss on both main apps.*

## Non-goals

- Taint across functions in Swift. Swift's calling convention (self in
  `x20`, async contexts, witness tables) makes this a different project.
  Within-function flow is in scope; cross-method flow covers Objective-C
  only, if a stage has room.
- Decrypting FairPlay-encrypted App Store binaries. An encrypted binary
  stays reported as not analysed (BIN-004, plus a coverage note), and
  string scanning continues as today.
- 32-bit ARM (armv7), x86_64 simulator slices and bitcode. masa picks the
  arm64 slice of a fat binary. An app with no arm64 slice keeps today's
  strings-only scan, and the coverage block says so.
- React Native, Flutter, Cordova and Unity code on iOS: their code is not in
  the Mach-O, and the existing framework handling covers them.

## Anti-goals

The work fails, even if it runs, if any of these happen:

- Precision on the benchmark drops: the Android apps (87% today), or the iOS
  apps compared with their strings-only baseline.
- A new runtime dependency (capstone, LIEF, radare2). masa stays one
  `pip install`, stdlib only.
- A claim made where the analysis did not run (encrypted, no arm64 slice,
  decoder gave up) without the coverage block saying so.
- Scans much slower than today. A 20 MB binary must finish in under 60 s on
  a laptop.

## Decisions on reporting

These are the designer's calls, settled after the builder check, following
Android practice:

- **Done means what it meant on Android.** The check list above is a start,
  not a fixed scope. After stage 0, the documented iOS weaknesses that have a
  rule but are missed drive which checks get added. The work is done when
  every documented weakness a static scan can see is found, and each one it
  cannot see (Realm or Core Data contents at runtime, keyboard cache,
  screenshots) is listed as out of reach with the reason, as on Android.
  There is no fixed percentage.
- **Call evidence replaces string evidence only where the analysis ran.**
  For a claim with a call-based check, drop the string-only finding in a
  binary that was decoded cleanly and shows no such call in any function.
  Keep the string finding where the analysis did not run (encrypted, no
  arm64 slice, or the decoder gave up on that binary) and say so in the
  coverage block. This is where the precision gain comes from.
- **Library code is still reported.** As on Android, a weak call inside a
  bundled pod or framework is reported and names its class, so the reader
  can tell it is not the app's own code. Only positive practices are
  credited from app code alone.
- **Minimum corpus.** Stages 1 to 4 need at least one of iGoat-Swift and
  DVIA-v2 usable (unencrypted, arm64, a release or debug device build). The
  UnCrackable apps add almost no documented weaknesses. If both main apps
  fail the check, the work stops after stage 0, to be decided again.

## Constraints

- Python 3.9+ stdlib only, like the rest of masa. Tests use the in-repo
  assemblers (`masa/samples.py`), which gain a small Mach-O and ARM64
  builder in the style of `DexAsm`.
- Findings keep today's shape (`Finding`, rule ids, fingerprints), so
  reports, baselines and suppressions keep working. The file field names
  the binary; the snippet starts with the class and method, as on Android.
- When an iOS finding moves from string to call evidence, its fingerprint
  changes. A user's baseline then shows the finding as new, so the
  changelog must say so.
- Stages ship separately. Each one updates the benchmark and passes the
  bench check (`bench/run.py --check`) and the full test suite.
- TDD throughout: a failing test first, for every check and every decoder
  feature.

## Approaches

| | What | Gains | Costs |
|---|---|---|---|
| A | Structural Mach-O reading, no disassembly | Imports, selectors, classes, literals per binary; app vs framework; most API-use claims become precise | No arguments: can't tell `kSecAttrAccessibleAlways` in a keychain query from the constant merely referenced |
| **B (picked)** | A plus a small ARM64 decoder with per-function constant tracking | Argument-level checks like Android's (ECB option, accessibility constant, secret string into `NSLog`), attribution to methods | Bigger; Swift data flow across functions stays out of reach |
| C | Disassemble with capstone or radare2 | The most complete decoding | Breaks the stdlib-only, one-`pip install` promise; the user approves installs |

B was picked because it is the only option that reaches Android's
argument-level checks without a dependency. It is built in stages, A's part
first, so each stage ships something measurable.

## Stages

0. **Benchmark first.**
   - Add to `bench/corpus.json`, pinned by SHA-256 from the official
     repositories:
     - iGoat-Swift (`OWASP/iGoat-Swift`, `iGoat-Swift.ipa`, 16.7 MB);
     - DVIA-v2 (`prateek147/DVIA-v2`, `DVIA-v2.ipa`, 9.6 MB);
     - UnCrackable iOS L2 (`OWASP/owasp-mastg`, `Crackmes/iOS/Level_02`).
   - Write the `documented` weakness lists from each project's own
     published list, mapping weaknesses to rules before looking at masa's
     output, as was done for the Android training apps.
   - Confirm that each binary is unencrypted (`cryptid == 0`) and has an
     arm64 slice. If one isn't, drop it and say why.
   - Record the strings-only baseline: recall per documented weakness, and
     precision.
1. **Mach-O structure** (new module):
   - parse thin and fat binaries, the segments and sections, the symbol
     table, the imports (bind opcodes and chained fixups), the Objective-C
     metadata (classes, methods with their implementation addresses,
     selector refs, class refs), the literals and the function starts;
   - map each function to its class and method or symbol;
   - classify each binary and class as app or library;
   - credit evidence (jailbreak detection, keychain, biometrics) only from
     the app's own code, as `APP_CODE_KEYS` does on Android.
2. **Call-based checks from structure.** Use the claims that need only
   "this function calls X" or "this function references constant Y":
   - weak hash calls;
   - pasteboard writes;
   - `UIWebView`;
   - jailbreak detection evidence;
   - obfuscation from the app's class names.

   Where structure shows a call, report it with the method that makes it,
   and drop the string-only finding for the same claim.
3. **ARM64 decoder and constant tracking.** Decode the instruction subset
   that address and constant flow needs: `adrp`, `add`, `ldr`/`ldur` (GOT
   and literal), `mov`/`movz`/`movk`/`orr`, `bl`/`blr`/`b`, `stp`/`ldp` and
   `ret`. Track register values per basic block within a function, and
   resolve stub calls and `objc_msgSend` selectors. Then the argument-level
   checks:
   - the keychain accessibility constant in a keychain query;
   - the `CCCrypt` mode, algorithm and hardcoded key;
   - credential strings reaching `NSLog` or `os_log`;
   - credential keys in user defaults;
   - `sqlite3_exec` on a formatted string;
   - file protection on writes.
4. **Within-function data flow and the trust handler.** Values from URL
   scheme handlers (`application:openURL:options:`) and from text fields
   reaching `loadRequest:`, `evaluateJavaScript:` or SQL within the same
   method. Trust challenge handlers that call the completion with
   `useCredential` and never call `SecTrustEvaluate*`.

## What the benchmark apps contain

Checked on 2026-12-06 from the official downloads:

| App | SHA-256 (prefix) | Main binary | Encrypted | Symbols | Imports | Notes |
|---|---|---|---|---|---|---|
| iGoat-Swift | `36427310…` | fat: armv7 + arm64, 5.6 MB | no (`cryptid 0`) | 1,005 (mostly stripped) | bind opcodes (`LC_DYLD_INFO_ONLY`) | Swift + Objective-C; embeds Realm |
| DVIA-v2 | `dabf92a5…` | thin arm64, 8.3 MB | no | 82,352 (not stripped) | bind opcodes | Swift + Objective-C; `__objc_stubs` (Xcode 14 selector stubs); embeds Parse, Bolts, Realm, RealmSwift |
| UnCrackable iOS L2 | `a1743889…` | fat, arm64 slice, 0.2 MB | no | 118 | bind opcodes | Objective-C only |

What this means for the build:

- The minimum corpus holds: both main apps are unencrypted arm64 builds.
- None of the three uses chained fixups. They stay in stage 1, because
  current Xcode emits them, but are tested on built binaries only.
- The decoder must resolve `__objc_stubs`: in DVIA-v2,
  `bl _objc_msgSend$selector` carries the selector in the stub, not in
  `x1`.
- Attribution is easy on DVIA-v2, which keeps its symbols. iGoat-Swift is
  stripped, so it tests attribution from Objective-C metadata and Swift
  type metadata.

## Left to the builder

- Module layout (for example `masa/macho.py` for structure, `masa/a64.py`
  for the decoder, `masa/ioscode.py` for the checks, mirroring
  `dexcode.py`).
- Rule ids: reuse an existing rule wherever its claim matches (STO-*,
  CRY-*, LOG-*, NET-*), and add new ones only where none does.
- How far the decoder goes beyond the listed subset: only as far as the
  benchmark apps need.
- The exact app-vs-library heuristics, tested on the benchmark apps'
  bundled pods.
