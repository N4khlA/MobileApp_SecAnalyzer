# iOS code analysis, stages 0 to 2: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure masa's iOS recall on two training apps. Then replace string guesses with call evidence read from the Mach-O: which function calls or references which import, selector, class or constant, attributed to `Class -method`.

**Architecture:** Three new modules mirror `dexcode.py`:
- `masa/macho.py` reads the structure.
- `masa/a64.py` decodes the few ARM64 instructions that give call and address references.
- `masa/ioscode.py` attributes functions, separates app from library, and runs the checks.

Pasteboard writes move from stage 2 to stage 3: PRI-004 claims *sensitive* data reaches the clipboard, so a bare `setString:` call can't settle it without the argument. Keychain accessibility is checked here at function level (the constant together with `SecItemAdd` in one function), and made exact in stage 3.

`masa/ipa.py` calls `ioscode.analyze()` for each Mach-O and drops the string-only findings it supersedes. Stages 3 and 4 (argument tracking, data flow) get their own plan, after this one's benchmark shows which documented weaknesses are missed.

**Tech Stack:** Python 3.9+ stdlib (`struct`, `zipfile`, `plistlib`), unittest/pytest, the in-repo assemblers in `masa/samples.py`.

**Spec:** `docs/superpowers/specs/2026-12-06-ios-code-analysis-design.md`

## Global Constraints

- Stdlib only; no capstone, LIEF or radare2.
- Findings keep the `Finding` shape and rule ids. The `file` field is the binary's path in the bundle; the snippet starts with `Class -method:` or the function name.
- An encrypted binary (`cryptid != 0`), a binary with no arm64 slice, or one that fails to parse keeps today's string scan, and gets a `coverage.degrade(path, ...)` note saying the code was not analysed.
- Library code is still reported. Positive practices (evidence keys) count only from app code.
- String-only findings of a rule with a call check (`CALL_RULES`) are dropped only for binaries that `ioscode.analyze` reports as analysed.
- A 20 MB binary is scanned in under 60 s.
- Commits are short and lowercase, with no attribution lines. Run the full suite (`python3 -m pytest -q tests/`) and `python3 -m masa rules --test` before each commit.

## Review Focus

1. **A fat binary with armv7 first and arm64 second** (iGoat-Swift, UnCrackable L2): the arm64 slice is chosen; the armv7 one is never parsed as arm64. Test in Task 2.
2. **A pointer in `__objc_selrefs`/`__objc_classlist` written as a chained-fixup value** (high bits set): it decodes to the right address instead of garbage. Test in Task 2.
3. **A truncated or corrupt binary** (section offsets past the end of the file): `macho.parse` returns `None`, or raises `ValueError` that `ipa.py` turns into a coverage note, and never an `IndexError` that kills the scan. Test in Task 2.
4. **A stripped Swift binary** (iGoat-Swift): functions without a symbol or Objective-C method still get a name (`sub_<hex>`), and their findings are still reported. Test in Task 3.
5. **An encrypted App Store binary:** no code findings, string findings kept, a coverage note present. Test in Task 5.

---

### Task 1: iOS training apps in the benchmark, with the strings-only baseline

**Files:**
- Modify: `bench/corpus.json`
- Create: `bench/truth/iGoat-Swift.json`, `bench/truth/DVIA-v2.json`, `bench/truth/UnCrackable-iOS-L2.json`
- Modify: `bench/LABELLING.md`, `bench/BENCHMARK.md`, `bench/metrics.json` (both regenerated)

**Interfaces:**
- Produces: corpus names `iGoat-Swift`, `DVIA-v2`, `UnCrackable-iOS-L2`, used by every later task's bench step.

- [ ] **Step 1: Add the three corpus entries.** Each has `kind` (`vulnerable`, `vulnerable`, `hardened`), `url` and `sha256`:
  - iGoat-Swift: `https://raw.githubusercontent.com/OWASP/iGoat-Swift/master/iGoat-Swift.ipa`, `364273106c7fdb7b627bf7821a1539af4044025bf7190ebb760afb4b85c15a47`
  - DVIA-v2: `https://raw.githubusercontent.com/prateek147/DVIA-v2/master/DVIA-v2.ipa`, `dabf92a5ca1cc00221fa3a12f1b58f1095da5698ea4dcb92ab0c64699cff6d5f`
  - UnCrackable-iOS-L2: `https://raw.githubusercontent.com/OWASP/mastg/master/Crackmes/iOS/Level_02/UnCrackable-Level2.ipa`, `a1743889e47be52fe4967e8766fedb88e8d55c76bd0a52b4c6535e554790ecdc`
- [ ] **Step 2: Write each `documented` list from the project's own published list**, before running masa:
  - iGoat-Swift: the exercise list in its README;
  - DVIA-v2: the vulnerability list in its README and on its site.

  Map each weakness to the rule whose claim covers it (`rule` + `where`), or `rule: null` with `why`. Follow `bench/LABELLING.md` "Training apps", steps 1 to 3. Confirm each weakness in the binary from its strings, classes and selectors (`python3 -I` script over the Mach-O; never run code from the IPA). Protections the apps ask you to bypass (jailbreak detection, pinning) are not weaknesses. `expected` lists the rules masa should fire. UnCrackable-iOS-L2 gets `expected: {}` and `documented: []`, like L1.
- [ ] **Step 3: Run the refresh.**
  Run: `python3 bench/run.py` (in the background; about 10 min).
  Expected: `refresh exit=0`, and BENCHMARK.md lists the three apps.
- [ ] **Step 4: Label every finding on the three apps** per LABELLING.md (`labels` in each truth file). Re-run the refresh so precision counts them.
- [ ] **Step 5: Record the baseline.** Add a dated LABELLING.md section "iOS training apps (2026-12-..)" with:
  - the documented recall per app;
  - the iOS precision;
  - the list of missed documented weaknesses.

  These numbers are what stages 1 and 2 are judged against.
- [ ] **Step 6: Commit.** `git add bench/ && git commit -m "add igoat-swift, dvia-v2 and uncrackable ios l2 to the benchmark"`

---

### Task 2: Mach-O structure reader and its test builder

**Files:**
- Create: `masa/macho.py`
- Modify: `masa/samples.py` (add `MachOAsm`)
- Test: `tests/test_macho.py`

**Interfaces:**
- Produces, in `masa/macho.py`:
  - `parse(data: bytes) -> Optional[MachO]`: picks the arm64 slice of a fat binary. Returns `None` for non-Mach-O input or when there is no arm64 slice. Raises `ValueError` for a corrupt arm64 slice.
  - `class MachO` with:
    - `encrypted: bool`
    - `sections: Dict[str, Section]`, keyed `"__TEXT,__text"`; `Section` is a namedtuple `(addr, offset, size)`
    - `symbols: Dict[int, str]`: defined symbols by address (local and external)
    - `stubs: Dict[int, str]`: stub address to imported symbol, from `__stubs`, `__auth_stubs` and the indirect symbol table (`reserved1`, entry size `reserved2`)
    - `got: Dict[int, str]`: pointer-slot address to imported symbol, from `__got`, `__auth_got`, `__la_symbol_ptr` and the indirect symbol table
    - `objc_stubs: Dict[int, str]`: `__objc_stubs` entry address to selector (each 32-byte stub starts `adrp x1` + `ldr x1, [x1, #off]` to a selref)
    - `selrefs: Dict[int, str]`
    - `classrefs: Dict[int, str]`: from `__objc_classrefs`; imported classes resolve through the bound symbol name, `_OBJC_CLASS_$_UIWebView` → `UIWebView`
    - `cfstrings: Dict[int, str]`
    - `classes: List[ObjcClass]`; `ObjcClass` is a namedtuple `(name, methods)`, where each method is `(selector, imp, is_class_method)`
    - `function_starts: List[int]`, sorted
    - `read(addr, n) -> bytes`
    - `cstring(addr) -> Optional[str]`
    - `ptr(addr) -> int`: reads 8 bytes. A value with bits 36..63 set is a chained-fixup pointer: keep the low 36 bits, and add the `__TEXT` vmaddr if the result is below it.
- Produces, in `masa/samples.py`: `class MachOAsm` with:
  - `function(name: str, code: list, stripped: bool = False)`
  - `objc_class(name: str, methods: Dict[str, list], class_methods: Dict[str, list] = None)`
  - `build(encrypted: bool = False, fat_with_armv7: bool = False, chained_pointers: bool = False) -> bytes`; `chained_pointers` writes each data pointer as `0x8010000000000000 | (target - __TEXT vmaddr)`

  Code items:
  - `("bl", "_CC_MD5")`: a call through a stub; the import is created on first use.
  - `("bl_objc", "setString:")`: a call through an `__objc_stubs` entry.
  - `("adrp_ldr", reg, kind, value)`, where kind is `"sel"`, `"class"` or `"got"`.
  - `("adrp_add", reg, kind, value)`, where kind is `"cfstring"` or `"cstring"`.
  - `("ret",)`

  Imported classes become `classrefs` bound to `_OBJC_CLASS_$_<name>`. The builder emits `LC_SEGMENT_64` (`__TEXT`, `__DATA`), `LC_SYMTAB`, `LC_DYSYMTAB` (indirect symbols), `LC_FUNCTION_STARTS` and `LC_ENCRYPTION_INFO_64`.

- [ ] **Step 1: Write the failing tests** in `tests/test_macho.py`:

```python
def test_imports_selectors_classes_and_methods(self):
    asm = MachOAsm()
    asm.objc_class("LoginVC", {"login:": [("bl", "_CC_MD5"), ("adrp_ldr", 1, "sel", "setString:"), ("ret",)]})
    asm.function("_helper", [("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"), ("ret",)])
    m = macho.parse(asm.build())
    self.assertIn("_CC_MD5", m.stubs.values())
    self.assertIn("_kSecAttrAccessibleAlways", m.got.values())
    self.assertIn("setString:", m.selrefs.values())
    cls = {c.name: c for c in m.classes}["LoginVC"]
    self.assertEqual([(s, cm) for s, _imp, cm in cls.methods], [("login:", False)])
    self.assertIn(cls.methods[0][1], m.function_starts)
    self.assertEqual(m.symbols[min(a for a, n in m.symbols.items() if n == "_helper")], "_helper")

def test_fat_binary_uses_the_arm64_slice(self):         # Review Focus 1
    m = macho.parse(MachOAsm().build(fat_with_armv7=True))
    self.assertIsNotNone(m)

def test_chained_pointer_decodes(self):                  # Review Focus 2
    asm = MachOAsm(); asm.function("_f", [("adrp_ldr", 1, "sel", "viewDidLoad"), ("ret",)])
    m = macho.parse(asm.build(chained_pointers=True))
    self.assertEqual(sorted(m.selrefs.values()), ["viewDidLoad"])

def test_corrupt_binary_raises_valueerror(self):         # Review Focus 3
    data = bytearray(MachOAsm().build()); data = bytes(data[:600])
    with self.assertRaises(ValueError): macho.parse(data)

def test_encrypted_flag(self):
    self.assertTrue(macho.parse(MachOAsm().build(encrypted=True)).encrypted)

def test_not_macho_returns_none(self):
    self.assertIsNone(macho.parse(b"PK\x03\x04junk"))
```

- [ ] **Step 2: Run them to see them fail.** Run: `python3 -m pytest -q tests/test_macho.py`. Expected: ImportError / ModuleNotFoundError for `masa.macho`.
- [ ] **Step 3: Implement `MachOAsm` in `masa/samples.py`**, then `masa/macho.py` to the interface above. Bounds-check every read and raise `ValueError` on out-of-range offsets. Method lists:
  - entry size 24: pointers to name, types and imp;
  - flag `0x80000000` (relative lists): 12-byte entries with an `int32` name offset to a selref, a types offset and an imp offset.

  Class and metaclass methods come from `class_ro_t` (`data & ~7`).
- [ ] **Step 4: Run them to see them pass,** plus the full suite: `python3 -m pytest -q tests/`.
- [ ] **Step 5: Smoke-check on the real apps** with a scratch script (not a test): `macho.parse` on the three benchmark binaries. Expected:
  - DVIA-v2 has more than 1,000 classes, and `objc_stubs` is non-empty;
  - iGoat-Swift has more than 100 classes;
  - all three report `encrypted` False;
  - each parse takes under 5 s.
- [ ] **Step 6: Commit.** `git add masa/macho.py masa/samples.py tests/test_macho.py && git commit -m "read mach-o imports, objc metadata and literals"`

---

### Task 3: Function references and attribution

**Files:**
- Create: `masa/a64.py`, `masa/ioscode.py`
- Test: `tests/test_ioscode.py`

**Interfaces:**
- Consumes: `macho.MachO` (Task 2).
- Produces, in `masa/a64.py`:
  - `bl_target(word: int, pc: int) -> Optional[int]`
  - `adrp(word: int, pc: int) -> Optional[Tuple[int, int]]`: `(reg, page)`
  - `add_imm(word) -> Optional[Tuple[int, int, int]]`: `(dst, src, imm)`
  - `ldr_imm64(word) -> Optional[Tuple[int, int, int]]`: `(dst, base, offset)`
- Produces, in `masa/ioscode.py`:
  - `Function` namedtuple `(start, end, name)`. `name` is `"LoginVC -login:"`, `"LoginVC +shared"`, a symbol (`"_helper"`, Swift symbols demangled to `Module.Type.method` where `_$s` is simple) or `"sub_<hex>"`.
  - `functions(m: MachO) -> List[Function]`: boundaries from `function_starts`; names from Objective-C imps first, then `symbols`.
  - `Refs` namedtuple `(calls, selectors, classes, constants, strings)`; `calls` holds imported symbols and objc-stub selectors, `strings` holds cfstring and cstring values.
  - `refs(m: MachO, fn: Function) -> Refs`: one pass over the function's words.
    - `bl` to a stub adds the import to `calls`; `bl` to an objc stub adds the selector to `selectors`.
    - `adrp` followed within 4 instructions by `add`/`ldr` on the same register forms an address. Look it up in `selrefs`, `classrefs`, `got` (→ `constants`), `cfstrings` and `cstring`.
  - `swift_class_name(objc_name: str) -> str`: `_TtC10iGoat_Swift7LoginVC` → `iGoat_Swift.LoginVC`.
  - `is_app_class(name: str, app_module: str) -> bool`.
    - A Swift class is app code if its module equals `app_module` (the `CFBundleExecutable` with `-` and spaces replaced by `_`).
    - An Objective-C class is app code unless it has a prefix in `LIBRARY_PREFIXES = ("AF", "SD", "FIR", "GUL", "GTM", "RLM", "PF", "BF", "FB", "AWS", "GPB", "MB", "YY", "Realm", "Parse", "Bolts", "PodsDummy_")`.

- [ ] **Step 1: Write the failing tests:**

```python
def test_refs_find_calls_selectors_classes_constants_strings(self):
    asm = MachOAsm()
    asm.objc_class("LoginVC", {"save:": [
        ("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"), ("bl", "_SecItemAdd"),
        ("adrp_ldr", 0, "class", "UIWebView"), ("bl_objc", "setString:"),
        ("adrp_add", 2, "cfstring", "password"), ("ret",)]})
    m = macho.parse(asm.build())
    fn = next(f for f in ioscode.functions(m) if f.name == "LoginVC -save:")
    r = ioscode.refs(m, fn)
    self.assertIn("_SecItemAdd", r.calls)
    self.assertIn("setString:", r.selectors)
    self.assertIn("UIWebView", r.classes)
    self.assertIn("_kSecAttrAccessibleAlways", r.constants)
    self.assertIn("password", r.strings)

def test_stripped_function_gets_sub_name(self):          # Review Focus 4
    asm = MachOAsm(); asm.function("_x", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
    names = [f.name for f in ioscode.functions(macho.parse(asm.build()))]
    self.assertTrue(any(n.startswith("sub_") for n in names))

def test_app_class_by_swift_module_and_objc_prefix(self):
    self.assertTrue(ioscode.is_app_class("_TtC10iGoat_Swift7LoginVC", "iGoat_Swift"))
    self.assertFalse(ioscode.is_app_class("_TtC10RealmSwift5Realm", "iGoat_Swift"))
    self.assertFalse(ioscode.is_app_class("AFHTTPSessionManager", "iGoat_Swift"))
    self.assertTrue(ioscode.is_app_class("LoginViewController", "iGoat_Swift"))
```

  Also add unit tests for each `a64` decoder on known encodings, e.g. `bl_target(0x94000002, 0x1000) == 0x1008` and `adrp(0x90000001, 0x1000) == (1, 0x0)`.
- [ ] **Step 2: Run them to see them fail.** Run: `python3 -m pytest -q tests/test_ioscode.py`. Expected: ModuleNotFoundError.
- [ ] **Step 3: Implement `a64.py` and the `ioscode.py` functions above.**
- [ ] **Step 4: Run them to see them pass,** plus the full suite.
- [ ] **Step 5: Commit.** `git add masa/a64.py masa/ioscode.py tests/test_ioscode.py && git commit -m "attribute ios functions and collect their references"`

---

### Task 4: Call-based checks

**Files:**
- Modify: `masa/ioscode.py`
- Modify: `masa/data/rules/network.toml`: new rule `NET-020` "UIWebView in Use (iOS)":
  - severity `low`, `owasp = "M8"`, `cwe = "CWE-749"`, `masvs = "MASVS-PLATFORM-2"`;
  - no pattern (`# no pattern: checked in code`);
  - description: UIWebView is deprecated, cannot disable JavaScript per page, and gives no control over file access;
  - remediation: use WKWebView.
- Test: `tests/test_ioscode.py`

**Interfaces:**
- Consumes: `functions`, `refs`, `is_app_class` (Task 3).
- Produces:
  - `analyze(data: bytes, filename: str, rules: Dict[str, Rule], app_module: str) -> Tuple[List[Finding], Set[str], bool]`, returning `(findings, evidence_keys, analysed)`. `analysed` is False for `None`, encrypted or corrupt (`ValueError`) input.
  - `CALL_RULES = {"CRY-002", "CRY-003", "STO-008", "STO-009", "NET-020"}`.

  Checks, one finding per (rule, function), with snippet `"<Function.name>: <call>"`:
  - **CRY-002:** `_CC_MD5` in `calls`, or a call whose name contains `7InsecureO3MD5V`.
  - **CRY-003:** `_CC_SHA1`, or a call containing `7InsecureO4SHA1V`.
  - **STO-008:** `_kSecAttrAccessibleAlways` or `_kSecAttrAccessibleAlwaysThisDeviceOnly` in `constants`, and `_SecItemAdd` or `_SecItemUpdate` in `calls` of the same function.
  - **STO-009:** `_NSFileProtectionNone` in `constants`.
  - **NET-020:** `UIWebView` in `classes`.

  Evidence keys, from app-code functions and app classes only:
  - `"root_detection"`: a class or selector name, or a string, matching `ipa.EVIDENCE["root_detection"]`;
  - `"obfuscation"`: three or more app classes whose name is one or two letters.

- [ ] **Step 1: Write the failing tests**, one per check, each with a positive and a near-miss:
  - `test_md5_call` → `["CRY-002"]`. Near-miss: `"CC_MD5"` only as a cfstring → `[]`.
  - `test_keychain_always_in_secitemadd` → `["STO-008"]`. Near-miss: the constant without `_SecItemAdd` → `[]`.
  - `test_file_protection_none` → `["STO-009"]`.
  - `test_uiwebview_class_ref` → `["NET-020"]`. Near-miss: `WKWebView` → `[]`.
  - `test_snippet_names_method`: the snippet starts with `"LoginVC -save:"`.
  - `test_root_detection_evidence_from_app_class_only`: selector `isJailbroken` on app class `SecurityCheck` gives `"root_detection"`; the same on `FIRJailbreak` does not.
  - `test_encrypted_not_analysed` (Review Focus 5): `analyze(MachOAsm().build(encrypted=True), ...)` returns `([], set(), False)`.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement `analyze` and the NET-020 rule.**
- [ ] **Step 4: Run the tests to see them pass,** plus `python3 -m masa rules --test` and the full suite.
- [ ] **Step 5: Commit.** `git add masa/ioscode.py masa/data/rules/network.toml tests/test_ioscode.py && git commit -m "ios checks from calls and references"`

---

### Task 5: Wire into the IPA scan

**Files:**
- Modify: `masa/ipa.py` (the binaries loop, around `native.analyze_binary`; the evidence pool section)
- Test: `tests/test_detection.py` (new class `IosCodeTest`, building bundles with `MachOAsm` the way `ScreenProtectionBytecodeTest` builds APKs)

**Interfaces:**
- Consumes: `ioscode.analyze`, `ioscode.CALL_RULES` (Task 4).

- [ ] **Step 1: Write the failing tests:**
  - `test_md5_call_reported_with_method`: a `.app` whose executable calls `_CC_MD5` from `LoginVC -save:` gives a CRY-002 finding whose snippet starts with `LoginVC -save:`.
  - `test_string_only_finding_dropped_when_analysed`: an executable with `"CC_MD5"` only as a cfstring and no call gives no CRY-002.
  - `test_encrypted_keeps_strings_and_notes_coverage` (Review Focus 5): the same with `encrypted=True` keeps the string CRY-002, and `result.coverage.degraded` names the executable with "code not analysed".
  - `test_library_framework_still_reported`: `Frameworks/Realm.framework/Realm` calling `_CC_SHA1` gives CRY-003 with `file` under `Frameworks/`.
  - `test_root_detection_credited_from_app_code`: an `isJailbroken` app method suppresses BIN-003.
- [ ] **Step 2: Run them to see them fail.**
- [ ] **Step 3: Implement.** For each Mach-O, call `ioscode.analyze(data, name, BY_ID, app_module)`:
  - extend the findings;
  - add the evidence keys as `PositiveCheck(key, key, "found in app code")` before the absence rules;
  - if analysed, remove findings with `rule.id in CALL_RULES` and `file == name` that came from the string scan;
  - if not analysed and the binary is Mach-O, call `result.coverage.degrade(name, "code not analysed (encrypted, no arm64 slice, or unreadable); strings only")`.

  `app_module` is `CFBundleExecutable` with `-` and spaces replaced by `_`.
- [ ] **Step 4: Run the tests to see them pass,** plus the full suite and `python3 -m masa rules --test`.
- [ ] **Step 5: Commit.** `git add masa/ipa.py tests/test_detection.py && git commit -m "use mach-o call evidence in ipa scans"`

---

### Task 6: Measure, label, document

**Files:**
- Modify: `bench/truth/*.json` (labels for new findings), `bench/LABELLING.md`, `bench/BENCHMARK.md`, `bench/metrics.json`, `CHANGELOG.md`, `README.md`, `ROADMAP.md`

- [ ] **Step 1: Refresh.** Run: `python3 bench/run.py` (background). Expected: exit 0; iOS documented recall at or above the Task 1 baseline; Android numbers unchanged (precision 87%, documented 59/59).
- [ ] **Step 2: Label the new iOS findings** per LABELLING.md, then re-run the refresh. Expected:
  - iOS precision at or above the baseline;
  - no Android regression, so `python3 bench/run.py --check` against the pre-task `metrics.json` exits 0 for the Android rules.

  If iOS precision drops, stop and fix before documenting (spec anti-goal).
- [ ] **Step 3: Write the result.** A LABELLING.md section with the before/after per app, the list of documented weaknesses still missed (input for the stage 3/4 plan), and the new criteria. CHANGELOG `[Unreleased]`:
  - iOS call evidence, attributed to methods;
  - NET-020;
  - fingerprints of the iOS findings for CRY-002, CRY-003, STO-008, STO-009 change, so baselines show them as new.

  README: the iOS line in the benchmark table. ROADMAP: replace "iOS code is still read as strings only" with what is now read and what is not (arguments, data flow).
- [ ] **Step 4: Commit and push.** `git add bench/ CHANGELOG.md README.md ROADMAP.md && git commit -m "measure ios code analysis on the benchmark" && git push` (if the push times out, ask the user to push).
