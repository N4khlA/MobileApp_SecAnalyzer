# masa vs MobSF

Both tools scanned the same 32 pinned apps (`corpus.json`). MobSF v4.6.9
(Docker image `opensecurity/mobile-security-framework-mobsf:latest`,
default settings), which decompiles every app with jadx, ran on
2026-11-28/29; its raw reports come from `bench/mobsf.py` and are not
committed. masa ran without a decompiler, first as 1.4.1 (the original
comparison, dex strings only) and again on 2026-12-02 from `main` (2.2.1
plus unreleased work), which also reads Dalvik bytecode. The MobSF scans
were not rerun.

| | masa 1.4.1 | masa `main` (2026-12-02) | MobSF 4.6.9 |
|---|---|---|---|
| Recall on the 14 verified weaknesses | 8/14 (57%) | **14/14 (100%)** | 4/14 (29%) |
| Precision on the 27 clean apps | 82% (805/977, every finding labelled) | **89%** (959/1083 labelled; 35 not labelled yet) | 70% (28/40, random sample, ±14 pts) |
| Total scan time, 32 apps | 500 s | **272 s** | 5,076 s |
| Install size | 84 KB wheel | 125 KB wheel | 0.7 GB compressed Docker image |
| Issues reported on the 27 clean apps | 1,012 findings (710 medium or higher) | 1,118 findings (797 medium or higher) | 743 high/warning items |

masa's figures come from `bench/results/` and the labels in `truth/`
(`python bench/run.py`, then the 32 apps that have a MobSF report). Scan
times are on the same laptop; masa's dropped although it now decodes
bytecode, because 2.1.0 gave every rule literal anchors that skip most
strings before the regex runs (`CHANGELOG.md`).

The issue counts use different units: masa reports each piece of evidence,
MobSF one item per rule per app (with the files listed inside).

## Recall

The 14 weaknesses are InsecureBankv2's 13 published ones and UnCrackable
L1's ECB mode, each verified against MobSF's decompiled code
(`truth/*.json`, `_note`).

| Weakness | masa 1.4.1 | masa `main` | MobSF (default) |
|---|---|---|---|
| Exported components | yes (CFG-001) | yes | yes (`explicitly_exported`) |
| `allowBackup` | yes (CFG-002) | yes | yes (`app_allowbackup`) |
| `debuggable` | yes (CFG-004) | yes | yes (`app_is_debuggable`) |
| AES in ECB mode (UnCrackable L1) | yes (CRY-005) | yes | yes (`android_aws_ecb_default`) |
| Cleartext HTTP | yes (NET-001) | yes | no |
| External storage | yes (STO-003) | yes | no |
| No obfuscation | yes (BIN-002) | yes | no rule for it |
| Old target SDK | yes (SCP-001) | yes | no (`vulnerable_os_version` is about minSdk) |
| Credentials in logs | no | yes (LOG-001, bytecode) | no |
| Credentials in SharedPreferences | no | yes (STO-001, bytecode) | no |
| Plaintext SQLite | no | yes (STO-004, bytecode) | no |
| WebView JavaScript | no | yes (NET-018, bytecode) | no |
| Hardcoded IV | no | yes (CRY-006, bytecode) | no |
| Key from a hardcoded string | no | yes (CRY-008, bytecode) | no |

**MobSF reports nothing from InsecureBankv2's code.** Its jadx
decompilation succeeds (the classes can be read back through its
`view_source` API), but code analysis and URL extraction return 0 findings
and 0 URLs for this app, while they work on the other 31. An obvious
suspect is `SKIP_CLASS_PATH` in `mobsf/MobSF/settings.py`, which lists
`com/android/` (InsecureBankv2's package is `com.android.insecurebankv2`).
Removing that entry inside the container and rescanning changed nothing (0
findings again), so the cause is still unexplained. The 13 InsecureBankv2
weaknesses therefore measure MobSF's result on this app, not its rules; on
an app it does analyse, such as UnCrackable L1, it found the expected
weakness.

masa 1.4.1's six misses were code-level: dex strings alone cannot show
that a password reaches `Log.d` or that an IV array is all zeros. Since 2.0
masa decodes the Dalvik bytecode of the methods that call those APIs and
follows values within them (`masa/dexcode.py`), which finds all six without
a decompiler.

## Precision

A random sample of 40 of MobSF's 743 high/warning items on the clean apps
(seed 2026), judged with the same criterion as masa's labels (is the claim
true for its evidence?, `LABELLING.md`). True: exported components, backup,
cleartext, Janus (v1 signing with minSdk 23), SHA-1 and weak-cipher use,
`java.util.Random`, task affinity, user-CA trust, a SHA-1 signing
certificate. False (12):

- "Files may contain hardcoded sensitive information" (3/3): `password` and
  `username` fields and UI-state classes, no literal values.
- "This app may contain hardcoded secrets" (2/2): translated UI strings that
  contain "password" or "auth".
- "IP Address disclosure" (2/2): a `192.168.1.1` input placeholder and a
  `127.0.0.1` OAuth redirect.
- "Protected by a permission, but the protection level should be checked"
  (4/4): `DUMP`, `BIND_QUICK_SETTINGS_TILE` and `BIND_CHOOSER_TARGET_SERVICE`,
  all system/signature permissions.
- A content provider reported "not Protected" although it declares
  `readPermission` and `writePermission`.

## Where each tool is ahead

- masa reads strings in Flutter's compiled Dart code (`libapp.so`): it found
  Obtainium's store APIs (APKPure, RuStore, IzzyOnDroid, Aptoide), which are
  not in MobSF's URL list.
- MobSF's permission list for InsecureBankv2 omits three declared
  permissions (`READ_PHONE_STATE`, `READ_CALL_LOG`, `READ_EXTERNAL_STORAGE`
  with `maxSdkVersion="18"`); masa lists all twelve.
- The two tools agree library by library on missing stack canaries
  (e.g. `libsqliteJni.so` on arm64/x86_64 only).
- MobSF sees decompiled source: on the apps it analyses it reports
  code-level issues across whole classes, and offers dynamic analysis.
  masa's bytecode checks follow values within a method and from Intents to
  a few sinks, not across the whole app.
- masa says what it did not read: the coverage block lists skipped files
  and, for Flutter, React Native, Cordova, Capacitor, Xamarin or Unity
  apps, how much of the framework's code was scanned.

## Reproducing

    openssl rand -hex 32 > ~/.mobsf_key && chmod 600 ~/.mobsf_key
    sudo docker run -d --name mobsf -p 127.0.0.1:8000:8000 \
        -e MOBSF_API_KEY="$(cat ~/.mobsf_key)" \
        opensecurity/mobile-security-framework-mobsf:latest
    python bench/mobsf.py          # ~85 min for the 32 apps

The no-skip check: remove `'com/android/', ` from `SKIP_CLASS_PATH` inside
the container, restart it, and run
`python bench/mobsf.py --suffix noskip InsecureBankv2` (it still returned 0
code findings).
