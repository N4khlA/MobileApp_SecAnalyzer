# iOS code analysis, stages 3 and 4: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Follow values through registers inside each iOS function so that
masa judges the arguments of a call (the key passed to `CCCrypt`, the value
passed to `setObject:forKey:`, text-field input reaching `loadHTMLString:` or
SQL), and find the documented iGoat-Swift and DVIA-v2 weaknesses that stages
1 and 2 missed.

**Architecture:** `masa/a64.py` gains the instructions that move values
(`adr`, `mov*`, `orr`, `sub`, `b`, loads and stores). A new
`masa/iosflow.py` runs one forward pass over a function and records, at each
call, what every argument register may hold: an exact value when only
constants built it, and a set of labels (a literal string, an imported
constant, the result of a call such as `text`). Labels pass through moves,
stack slots, objects and calls, and into the closures a function creates. A
new `masa/ioschecks.py` holds the argument-level checks. `masa/ioscode.py`
wires them in and learns to name the stripped Swift code behind `@objc`
thunks and closures.

**Tech Stack:** Python 3.9+ stdlib only; unittest; the in-repo
`masa/samples.MachOAsm` builder for every test binary.

**Spec:** `docs/superpowers/specs/2026-12-06-ios-code-analysis-design.md`
(stages 3 and 4, "Decisions on reporting", "Anti-goals"). The targets come
from the list at the end of `bench/LABELLING.md`, section "iOS code analysis
(2026-12-07)".

## Global Constraints

- Python 3.9+ stdlib only. No capstone, LIEF or radare2.
- Findings keep today's shape (`Finding`, rule ids, fingerprints); the
  snippet starts with the class and method, as on Android.
- Call evidence replaces string evidence only where the analysis ran: a rule
  in `ioscode.CALL_RULES` drops its string-scan findings for a binary only
  when that binary was decoded.
- Library code is still reported for weak calls, naming its class; positive
  practices count from app code only.
- Precision must not drop: Android apps (87%), iOS apps (73%, 86/118 after
  stage 2).
- A 20 MB binary must finish in under 60 s on a laptop.
- TDD throughout: a failing test first, for every check and decoder feature.
- When an iOS finding moves from string to call evidence its fingerprint
  changes; the changelog says so.
- Commits: short, lowercase, plain; no Claude or Anthropic attribution.
- Never run code from the benchmark IPAs; read them with `python3 -I`.

## Decisions this plan makes

These settle what the spec leaves to the builder. Each is a call the
executor keeps unless the benchmark proves it wrong (then: a ledgered
ruling).

1. **One forward pass, not per basic block.** The spec says "per basic
   block". Swift unwraps every optional with a branch between the `text`
   read and its use, so clearing values at block boundaries would lose
   almost every flow on both apps. The pass keeps everything it has seen
   ("may hold"); checks stay precise because they demand a specific label
   in a specific argument register.
2. **Labels, not types.** A value is `(exact, labels, obj)`. Labels are
   `(kind, detail)` pairs: `("str", text)` a literal; `("const", symbol)` an
   imported constant; `("class", name)`; `("sel", name)`; `("ret", callee)`
   the result of a call; `("entry", "openURL")` a URL-handler parameter.
   User input is `("ret", "text")`, `("ret", "attributedText")` or any
   `("entry", …)` label.
3. **Calls pass labels through.** A call's result (`x0`, `x1`) carries the
   labels of all its arguments (except `sel` labels) plus `("ret", callee)`.
   That is how input reaches a sink through Swift bridging, interpolation,
   `Data(using:)` or `stringWithFormat:`.
4. **Objects collect what is put into them.** Every call result gets a fresh
   object id. A store through a register (`str x, [x8, #n]`) or a message
   whose selector starts with `set`, `add`, `insert`, `append` or `replace`
   adds the stored or passed labels to every register and slot holding the
   same object. A load through a labelled register carries its labels. This
   covers dictionaries, arrays, Core Data objects and captured closure
   contexts.
5. **Closures inherit.** When a tracked function takes the address of
   another function (`adr`), that function is tracked again with the
   creator's labels on `x0`–`x7` and `x20`, up to depth 3, each target once
   per creator.
6. **INP-001 needs input, not just a format.** Every bundled SQLite wrapper
   (YapDatabase, Couchbase Lite, FMDB) formats table names into SQL, so
   "`sqlite3_exec` on a formatted string" alone would flood the report.
   INP-001 fires when user input reaches the SQL argument.
7. **STO-004 and ATH-003 are app-code checks.** Opening a database or
   calling `evaluatePolicy` is not weak by itself in a library; whether the
   store holds secrets, or the result guards a secret, is the app's choice.
8. **NET-001 from code.** An `http://` literal that reaches a URL
   constructor is a request the app makes, so in app code it is reported
   even for hosts the string rule leaves out (localhost, example.com). In
   library code it is reported only when the NET-001 pattern matches the
   literal. The string finding for the same URL in the same binary is
   dropped.
9. **Only functions near a sink are tracked.** The pass runs on functions
   whose references name a sink (`ioschecks.SINKS`) and on the closures they
   create, which keeps large binaries within the time budget.

## Review Focus

1. A function with no `LC_FUNCTION_STARTS` split (one giant function), or a
   closure cycle (A creates B, B creates A): the pass must finish, bounded
   in time, with no recursion error.
2. Arbitrary or truncated instruction words, branches outside `__text`,
   stack offsets that go negative: the pass must never raise; a bad binary
   is not-analysed, not a crash.
3. Swift strings whose count nibble disagrees with their bytes, non-ASCII
   small strings, or a large-literal address that is not a C-string start:
   no label, never a mis-decoded one.
4. Library classes (YDB, CBL, FMDB prefixes) doing what the app-code-only
   checks look for: no STO-004 or ATH-003 finding.
5. A string-scan finding dropped for a rule whose code check cannot see the
   case (an Objective-C `NSLog` with the secret in a stack vararg): the code
   check must still report it.

---

### Task 1: Decode the value-moving instructions

**Files:**
- Modify: `masa/a64.py`
- Test: `tests/test_ioscode.py` (class `A64Test`)

**Interfaces:**
- Produces (all return `None` for any other word; 64-bit forms only):
  - `adr(word: int, pc: int) -> Optional[Tuple[int, int]]` → `(reg, address)`
  - `b_target(word: int, pc: int) -> Optional[int]` (unconditional `b`)
  - `branch_reg(word: int) -> Optional[Tuple[str, int]]` → `("blr"|"br"|"ret", reg)`
  - `mov_wide(word: int) -> Optional[Tuple[int, str, int, int]]` → `(rd, "z"|"k"|"n", imm16, shift)`
  - `mov_reg(word: int) -> Optional[Tuple[int, int]]` → `(dst, src)` for
    `orr xd, xzr, xm` (None when `xm` is `xzr`) and `add xd, xn, #0`
    (31 means `sp` here)
  - `orr_imm(word: int) -> Optional[Tuple[int, int, int]]` → `(dst, src, imm)`,
    the logical immediate decoded; `src` 31 means `xzr`
  - `sub_imm(word: int) -> Optional[Tuple[int, int, int]]` → `(dst, src, imm)`
    (`add_imm` already exists)
  - `mem64(word: int) -> Optional[Tuple[str, Tuple[int, ...], int, int, str]]`
    → `(op, regs, base, offset, mode)`, `op` in `str|ldr|stp|ldp`, `mode` in
    `offset|pre|post`; covers STR/LDR unsigned offset, STUR/LDUR, STP/LDP
    signed offset, pre- and post-index.

- [ ] **Step 1: Write the failing tests** (real words; the first two are from
  iGoat-Swift's `-verifyItemPressed:` thunk)

```python
    def test_adr_and_b(self):
        self.assertEqual(a64.adr(0x10FFE9E3, 0x1000F085C), (3, 0x1000F0598))
        self.assertEqual(a64.b_target(0x14000082, 0x1000F0864), 0x1000F0A6C)
        self.assertIsNone(a64.b_target(0x94000082, 0x1000))   # bl, not b
        self.assertIsNone(a64.adr(0x90000001, 0x1000))        # adrp

    def test_branch_reg(self):
        self.assertEqual(a64.branch_reg(0xD63F0100), ("blr", 8))
        self.assertEqual(a64.branch_reg(0xD61F0200), ("br", 16))
        self.assertEqual(a64.branch_reg(0xD65F03C0), ("ret", 30))

    def test_mov_wide_and_reg(self):
        self.assertEqual(a64.mov_wide(0xD2824680), (0, "z", 0x1234, 0))
        self.assertEqual(a64.mov_wide(0xF2B579A0), (0, "k", 0xABCD, 16))
        self.assertEqual(a64.mov_wide(0x92800000), (0, "n", 0, 0))
        self.assertEqual(a64.mov_reg(0xAA0203E1), (1, 2))
        self.assertEqual(a64.mov_reg(0x910003FD), (29, 31))   # mov x29, sp
        self.assertIsNone(a64.mov_reg(0x91004021))            # add #0x10

    def test_orr_imm_and_sub(self):
        self.assertEqual(a64.orr_imm(0xB2410101), (1, 8, 1 << 63))
        self.assertEqual(a64.sub_imm(0xD1008101), (1, 8, 0x20))

    def test_mem64(self):
        self.assertEqual(a64.mem64(0xF90007E0), ("str", (0,), 31, 8, "offset"))
        self.assertEqual(a64.mem64(0xF94007E2), ("ldr", (2,), 31, 8, "offset"))
        self.assertEqual(a64.mem64(0xF81F83A0), ("str", (0,), 29, -8, "offset"))
        self.assertEqual(a64.mem64(0xF85F83A1), ("ldr", (1,), 29, -8, "offset"))
        self.assertEqual(a64.mem64(0xA9BF7BFD), ("stp", (29, 30), 31, -16, "pre"))
        self.assertEqual(a64.mem64(0xA8C17BFD), ("ldp", (29, 30), 31, 16, "post"))
        self.assertEqual(a64.mem64(0xA9014FF4), ("stp", (20, 19), 31, 16, "offset"))
        self.assertIsNone(a64.mem64(0xB9400000))              # 32-bit ldr

    def test_never_raises_on_any_word(self):  # Review Focus 2
        import random
        rnd = random.Random(7)
        for _ in range(20000):
            w = rnd.getrandbits(32)
            for f in (a64.mov_wide, a64.mov_reg, a64.orr_imm, a64.sub_imm,
                      a64.mem64, a64.branch_reg):
                f(w)
            a64.adr(w, 0x100000000)
            a64.b_target(w, 0x100000000)
```

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k A64Test -q`
Expected: FAIL with `AttributeError: module 'masa.a64' has no attribute 'adr'`

- [ ] **Step 3: Implement the decoders in `masa/a64.py`**

`orr_imm` needs the standard logical-immediate decode (N:immr:imms →
element size, run of ones, rotate, replicate to 64 bits); reject reserved
encodings by returning `None`.

- [ ] **Step 4: Run the tests to see them pass**

Run: `python3 -m pytest tests/test_ioscode.py -k A64Test -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add masa/a64.py tests/test_ioscode.py
git commit -m "decode the arm64 instructions that move values"
```

---

### Task 2: Name the Swift code behind thunks and closures

On iGoat-Swift the code of each `@objc` action is a stripped function that
the 3-instruction thunk reaches with `adr x3, impl; nop; b trampoline`, and
each closure is reached by an `adr`. Stage 2 followed only `bl`, so
`sqlite3_open` on the `creds` table, the `CCCrypt` call and most screens'
real code were named `sub_…`.

**Files:**
- Modify: `masa/samples.py` (`MachOAsm`), `masa/ioscode.py`
  (`_attribute_callees`, `refs`)
- Test: `tests/test_ioscode.py` (class `IosCodeTest`)

**Interfaces:**
- Consumes: `a64.adr`, `a64.b_target` (Task 1).
- Produces:
  - `MachOAsm` code items: `("mov", reg, value)` (one `movz` for the low
    16 bits, then a `movk` for each non-zero higher 16-bit chunk);
    `("mov_reg", dst, src)`; `("adr", reg, label)`; `("b", label)`;
    `("blr", reg)`; `("str"|"ldr", reg, base, offset)` (unsigned offset, base
    31 = `sp`); `("stp"|"ldp", r1, r2, base, offset)` (signed offset);
    `("orr_hi", dst, src)` (`orr dst, src, #1<<63`); `("swift_str", reg, text)` (≤15 ASCII bytes: two `mov` items
    building the Swift small string in `reg` and `reg+1`; longer: the text
    goes in `__cstring`, `reg+1` = `adrp`/`add` of its address − 0x20 then
    `orr_hi`, `reg` = `mov` of `0xD000000000000000 | len`). Item sizes come
    from a `_size(item)` helper instead of the fixed `_SIZE` table.
  - Attribution rules, applied in this order in `functions()`:
    1. A named function of at most 4 instructions is a thunk. Its target is
       its `adr` target when that is a function start, else its `b` target.
       The target, if unnamed, takes the thunk's own name, but only when
       every thunk that points at it has the same name (a shared trampoline
       stays unnamed).
    2. `adr` and `b` edges to a function start count as call edges in the
       existing "class of the callers" loop.
  - `refs()` treats an `adr` result like an `adrp`+`add` address.

- [ ] **Step 1: Write the failing tests**

```python
    def _named(self, asm):
        m = macho.parse(asm.build())
        return m, ioscode.functions(m)

    def test_thunk_target_takes_the_thunk_name(self):
        asm = MachOAsm()
        asm.function("_impl", [("bl", "_CC_MD5"), ("ret",)], stripped=True)
        asm.function("_impl2", [("bl", "_CC_SHA1"), ("ret",)], stripped=True)
        asm.function("_tramp", [("blr", 3), ("ret",)], stripped=True)
        asm.objc_class("LoginVC", {"login:": [("adr", 3, "_impl"), ("b", "_tramp")],
                                   "save:": [("adr", 3, "_impl2"), ("b", "_tramp")]})
        m, fns = self._named(asm)
        by_call = {c: f.name for f in fns for c in ioscode.refs(m, f).calls}
        self.assertEqual(by_call["_CC_MD5"], "LoginVC -login:")
        self.assertEqual(by_call["_CC_SHA1"], "LoginVC -save:")
        tramp = [f for f in fns if f.name == "sub_%x" % f.start]
        self.assertEqual(len(tramp), 1)       # shared by two thunks: unnamed

    def test_closure_by_adr_is_attributed(self):
        asm = MachOAsm()
        asm.function("_closure", [("bl", "_CCCrypt"), ("ret",)], stripped=True)
        asm.objc_class("CryptoVC", {"go": [("adr", 0, "_closure"),
                                           ("bl", "_dispatch_async"), ("ret",)]})
        m = macho.parse(asm.build())
        f = [f for f in ioscode.functions(m) if "_CCCrypt" in ioscode.refs(m, f).calls][0]
        self.assertTrue(f.name.startswith("CryptoVC sub_"))

    def test_adr_literal_is_a_reference(self):
        asm = MachOAsm()
        asm.objc_class("A", {"f": [("adr", 0, "cstring:http://x.test/a"), ("ret",)]})
        m = macho.parse(asm.build())
        self.assertIn("http://x.test/a", ioscode.refs(m, ioscode.functions(m)[0]).strings)
```

(`("adr", reg, "cstring:<text>")` takes a literal's address; the builder
places such texts in `__cstring` close enough for `adr`'s ±1 MB range.)

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k "thunk or closure_by_adr or adr_literal" -q`
Expected: FAIL (`KeyError: 'adr'` from the builder)

- [ ] **Step 3: Add the builder items, then the two attribution rules and the
  `adr` reference in `masa/ioscode.py`**

- [ ] **Step 4: Run the whole iOS test file**

Run: `python3 -m pytest tests/test_ioscode.py tests/test_macho.py -q`
Expected: PASS (the stage 2 tests still pass)

- [ ] **Step 5: Check the names on iGoat-Swift**

Extract `Payload/iGoat-Swift.app/iGoat-Swift` from
`bench/apps/iGoat-Swift.ipa` into a fresh scratch directory and run a
`python3 -I` script (kept outside that directory) that prints the name of the function calling `_sqlite3_open` with the
`creds` SQL, and of each function calling `_CCCrypt`.
Expected: the `creds` function is named `iGoat_Swift.RandomKeyGenerationExerciseVC …`
(reached from `-submit:`); the app's `_CCCrypt` callers carry
`BrokenCryptographyExerciseVC` or another app class, not `sub_…`. Record
what you see in the ledger.

- [ ] **Step 6: Commit**

```bash
git add masa/samples.py masa/ioscode.py tests/test_ioscode.py
git commit -m "name swift code reached from objc thunks and closures"
```

---

### Task 3: Track values through a function

**Files:**
- Create: `masa/iosflow.py`
- Test: `tests/test_iosflow.py`

**Interfaces:**
- Consumes: Task 1 decoders; `ioscode.Function`, `ioscode._words`,
  `ioscode._cstring_starts`; `MachO.selrefs`, `classrefs`, `got`,
  `cfstrings`, `stubs`, `objc_stubs`.
- Produces:

```python
class Val(NamedTuple):
    exact: Optional[int]                   # known only when constants built it
    labels: FrozenSet[Tuple[str, str]]     # see "Decisions" 2
    obj: Optional[int]                     # object id: the pc of the call that returned it

class Site(NamedTuple):
    pc: int
    callee: str        # "_CCCrypt", or the selector of an Objective-C message
    objc: bool
    args: Tuple[Val, ...]                  # x0..x7 at the call
    self_: Val                             # x20 (Swift self / closure context)
    stack: FrozenSet[Tuple[str, str]]      # labels stored to [sp, #n] since the previous call

EMPTY: Val                                 # Val(None, frozenset(), None)
def track(m, fn, entry: FrozenSet = frozenset(), entry_regs: Iterable[int] = ()
          ) -> Tuple[List[Site], List[Tuple[int, FrozenSet]]]
```

`track` returns the call sites and the closures created (`adr` of a function
start: the target address and the union of the labels, minus `sel`, held in
`x0`–`x28` and the frame slots at that point).

Semantics, in one forward pass over the words of `fn`:

- `adrp` sets an exact page; `add`/`sub` immediate and `orr` immediate
  combine exact values; `mov*` build exact values; `mov` copies the whole
  `Val`. An exact value that is a selref, classref, GOT slot (after an
  `ldr`), CFString or C-string start adds the matching label, as
  `ioscode.refs` names them (`("sel", …)`, `("class", …)`, `("const", …)`,
  `("str", …)`).
- `stp`/`str`/`stur` to `[sp|x29, #n]` save a `Val` in a frame slot (track
  the `sp` delta through pre/post-index and `sub sp`/`add sp`, and `x29` from
  `add x29, sp, #n`); loads read it back. Stores through any other base add
  the stored labels to that base's object ("Decisions" 4); loads through a
  labelled base get its labels except `sel`.
- A call is `bl` to a stub (`callee` = import), `bl` to an `__objc_stubs`
  entry (`objc=True`, `callee` = its selector), `bl` to `_objc_msgSend`
  (`objc=True`, `callee` = the selector label on `x1`; `"?"` when unknown),
  or `bl`/`blr` elsewhere (`callee` = `"sub_<hex>"` / `"blr"`). At a call:
  record the `Site`; then `x0`/`x1` = a fresh object with the arguments'
  labels (all of `x0`–`x7`, `x20` and `stack`, minus `sel`) plus
  `("ret", callee)`; clear `x2`–`x18`; keep `x19`–`x28`, `sp`, `x29`, slots;
  reset `stack`.
- For an Objective-C message whose selector starts with `set`, `add`,
  `insert`, `append` or `replace`, add the labels of `x2`–`x7` to the
  receiver's object everywhere it is held.
- `entry` labels go on each register in `entry_regs` before the first word.
- Every label set is capped at 64 (keep `sorted(...)[:64]`).
- Unknown words change nothing; nothing in the pass raises.

- [ ] **Step 1: Write the failing tests**

```python
def _fn(code, name="f", stripped=False, extra=None):
    asm = MachOAsm()
    for n, c in (extra or []):
        asm.function(n, c, stripped=True)
    asm.function(name, list(code) + [("ret",)], stripped=stripped)
    m = macho.parse(asm.build())
    return m, [f for f in ioscode.functions(m) if f.name == name][0]

def _site(code, callee, **kw):
    m, fn = _fn(code, **kw)
    sites, _ = iosflow.track(m, fn)
    return [s for s in sites if s.callee == callee][0]

class TrackTest(unittest.TestCase):
    def test_literal_and_constant_reach_arguments(self):
        s = _site([("adrp_add", 3, "cstring", "abcdefghijklmnop"),
                   ("adrp_ldr", 1, "got", "_kSecAttrAccessibleAlways"),
                   ("bl", "_CCCrypt")], "_CCCrypt")
        self.assertIn(("str", "abcdefghijklmnop"), s.args[3].labels)
        self.assertIn(("const", "_kSecAttrAccessibleAlways"), s.args[1].labels)

    def test_immediates_are_exact(self):
        s = _site([("mov", 1, 1), ("mov", 2, 0x10000003), ("bl", "_CCCrypt")], "_CCCrypt")
        self.assertEqual((s.args[1].exact, s.args[2].exact), (1, 0x10000003))

    def test_objc_message_selector_from_x1(self):
        s = _site([("adrp_ldr", 1, "sel", "setString:"), ("bl", "_objc_msgSend")],
                  "setString:")
        self.assertTrue(s.objc)

    def test_objc_stub_selector(self):
        self.assertTrue(_site([("bl_objc", "loadHTMLString:baseURL:")],
                              "loadHTMLString:baseURL:").objc)

    def test_result_carries_argument_labels_through_calls(self):
        s = _site([("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                   ("bl", "_$sSS10FoundationE36_unconditionallyBridgeFromObjectiveCySSSo8NSStringCSgFZ"),
                   ("mov_reg", 2, 0), ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                   ("bl", "_objc_msgSend")], "loadHTMLString:baseURL:")
        self.assertIn(("ret", "text"), s.args[2].labels)

    def test_callee_saved_survive_calls_and_scratch_does_not(self):
        s = _site([("adrp_add", 19, "cstring", "keep"), ("adrp_add", 9, "cstring", "lose"),
                   ("bl", "_free"), ("mov_reg", 0, 19), ("mov_reg", 2, 9),
                   ("bl", "_puts")], "_puts")
        self.assertIn(("str", "keep"), s.args[0].labels)
        self.assertEqual(s.args[2].labels, frozenset())

    def test_frame_slots(self):
        s = _site([("stp", 29, 30, 31, -16), ("adrp_add", 0, "cstring", "pw"),
                   ("str", 0, 31, 8), ("bl", "_free"), ("ldr", 2, 31, 8),
                   ("bl", "_puts")], "_puts")
        self.assertIn(("str", "pw"), s.args[2].labels)

    def test_stack_varargs(self):
        s = _site([("adrp_add", 9, "cstring", "hunter2"), ("str", 9, 31, 0),
                   ("adrp_add", 0, "cfstring", "pw %@"), ("bl", "_NSLog")], "_NSLog")
        self.assertIn(("str", "hunter2"), s.stack)

    def test_setter_labels_the_receiver_object(self):
        s = _site([("adrp_ldr", 0, "class", "NSMutableDictionary"), ("bl", "_objc_alloc_init"),
                   ("mov_reg", 19, 0), ("adrp_add", 2, "cfstring", "password"),
                   ("adrp_ldr", 1, "sel", "setValue:forKey:"), ("bl", "_objc_msgSend"),
                   ("mov_reg", 0, 19), ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                   ("bl", "_objc_msgSend")], "writeToFile:atomically:")
        self.assertIn(("str", "password"), s.args[0].labels)

    def test_store_through_object_and_load_back(self):
        s = _site([("bl", "_malloc"), ("mov_reg", 19, 0),
                   ("adrp_add", 9, "cstring", "secret"), ("str", 9, 19, 16),
                   ("mov_reg", 0, 19), ("bl", "_puts")], "_puts")
        self.assertIn(("str", "secret"), s.args[0].labels)

    def test_closure_creation_is_reported(self):
        m, fn = _fn([("adrp_add", 19, "cstring", "k"), ("adr", 0, "_c"),
                     ("bl", "_dispatch_async")], extra=[("_c", [("ret",)])])
        _sites, closures = iosflow.track(m, fn)
        self.assertEqual(len(closures), 1)
        self.assertIn(("str", "k"), closures[0][1])

    def test_random_words_finish_fast_and_do_not_raise(self):  # Review Focus 1, 2
        import random, time
        asm = MachOAsm()
        asm.function("big", [("mov_reg", 1, 2)] * 100000 + [("ret",)])
        data = bytearray(asm.build())
        sec = macho.parse(bytes(data)).sections["__TEXT,__text"]
        rnd = random.Random(3)
        data[sec.offset:sec.offset + sec.size] = rnd.randbytes(sec.size)
        m = macho.parse(bytes(data))
        t = time.monotonic()
        for f in ioscode.functions(m):
            iosflow.track(m, f)
        self.assertLess(time.monotonic() - t, 10)
```

(`random.Random.randbytes` needs 3.9, the project floor.)

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_iosflow.py -q`
Expected: FAIL with `ImportError: cannot import name 'iosflow'`

- [ ] **Step 3: Implement `masa/iosflow.py`**

- [ ] **Step 4: Run the tests**

Run: `python3 -m pytest tests/test_iosflow.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add masa/iosflow.py tests/test_iosflow.py
git commit -m "track values through arm64 functions"
```

---

### Task 4: Swift literals, input sources and closures

**Files:**
- Modify: `masa/iosflow.py`
- Test: `tests/test_iosflow.py`

**Interfaces:**
- Consumes: Task 3.
- Produces:
  - `swift_small(lo: int, hi: int) -> Optional[str]`: the top nibble of `hi`
    is `0xE` (ASCII) or `0xA` (UTF-8), the count is `(hi >> 56) & 0xF`, the
    bytes are `lo` then the low 7 bytes of `hi`, little-endian; every byte
    past the count must be 0, and ASCII strings must be 7-bit; else `None`.
  - In `track`: at every call, each adjacent pair `(xN, xN+1)` with two
    exact values that `swift_small` decodes adds `("str", text)` to both;
    an exact value with bit 63 set whose low 63 bits + 0x20 is a C-string
    start adds that literal (a Swift large literal); `stp` of a pair that
    decodes labels the slot or object the same way.
  - `INPUT_SELECTORS = {"text", "attributedText"}` and
    `def is_input(labels) -> bool` (any `("ret", s)` with `s` in
    `INPUT_SELECTORS`, or any `entry` label).
  - `OPEN_URL = re.compile(r"application:(?:open|handleOpen)URL:|scene:openURLContexts:|\.application\.open\.|\.scene\.openURLContexts")`
  - `def flow(m, fns, wanted: Set[int]) -> Dict[int, List[Site]]`: tracks
    each wanted function; functions whose name matches `OPEN_URL` start with
    `("entry", "openURL")` on `x2`–`x7` (Objective-C names, containing ` -`)
    or `x0`–`x7` and `x20` (others); every closure a tracked function
    creates is tracked again with the creator's labels on `x0`–`x7` and
    `x20`, depth ≤ 3, once per (creator, target); a target's sites are the
    union of its runs.

- [ ] **Step 1: Write the failing tests**

```python
class SwiftTest(unittest.TestCase):
    def test_small_string(self):
        self.assertEqual(iosflow.swift_small(0x4E4950, 0xE3 << 56), "PIN")
        self.assertEqual(iosflow.swift_small(int.from_bytes(b"53cr3tP\0", "little"),
                                             0xE7 << 56), "53cr3tP")
        self.assertIsNone(iosflow.swift_small(0x4E4950, 0xE2 << 56))   # Review Focus 3
        self.assertIsNone(iosflow.swift_small(0xFF, 0xE1 << 56))       # not ASCII
        self.assertIsNone(iosflow.swift_small(0x4E4950, 0x13 << 56))   # not small

    def test_small_and_large_literals_reach_calls(self):
        s = _site([("swift_str", 0, "PIN"), ("bl", "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF")],
                  "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF")
        self.assertIn(("str", "PIN"), s.args[0].labels)
        s = _site([("swift_str", 0, "http://localhost:8080/igoat/token?username="),
                   ("bl", "_$s10Foundation3URLV6stringACSgSSh_tcfC")],
                  "_$s10Foundation3URLV6stringACSgSSh_tcfC")
        self.assertIn(("str", "http://localhost:8080/igoat/token?username="), s.args[1].labels)
        s = _site([("mov", 1, (1 << 63) | 0x1234), ("bl", "_puts")], "_puts")
        self.assertEqual(s.args[1].labels, frozenset())       # Review Focus 3

    def test_input_from_text(self):
        s = _site([("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"),
                   ("mov_reg", 1, 0), ("bl", "_sqlite3_prepare_v2")], "_sqlite3_prepare_v2")
        self.assertTrue(iosflow.is_input(s.args[1].labels))

class FlowTest(unittest.TestCase):
    def _flow(self, cls_methods, extra):
        asm = MachOAsm()
        for n, c in extra:
            asm.function(n, c, stripped=True)
        asm.objc_class("AppDelegate", cls_methods)
        m = macho.parse(asm.build())
        fns = ioscode.functions(m)
        return m, fns, iosflow.flow(m, fns, {f.start for f in fns})

    def test_open_url_parameter_is_input(self):
        m, fns, sites = self._flow({"application:openURL:options:": [
            ("adrp_ldr", 1, "sel", "loadRequest:"),
            ("bl", "_objc_msgSend"), ("ret",)]}, [])
        s = [s for v in sites.values() for s in v if s.callee == "loadRequest:"][0]
        self.assertTrue(iosflow.is_input(s.args[2].labels))

    def test_closure_inherits_creator_labels(self):
        m, fns, sites = self._flow({"save": [
            ("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend"), ("mov_reg", 20, 0),
            ("adr", 0, "_c"), ("bl", "_dispatch_async"), ("ret",)]},
            [("_c", [("mov_reg", 0, 20), ("bl", "_NSLog"), ("ret",)])])
        s = [s for v in sites.values() for s in v if s.callee == "_NSLog"][0]
        self.assertTrue(iosflow.is_input(s.args[0].labels))

    def test_closure_cycle_terminates(self):  # Review Focus 1
        m, fns, sites = self._flow({"go": [("adr", 0, "_a"), ("bl", "_x"), ("ret",)]},
                                   [("_a", [("adr", 0, "_b"), ("bl", "_x"), ("ret",)]),
                                    ("_b", [("adr", 0, "_a"), ("bl", "_x"), ("ret",)])])
        self.assertTrue(sites)
```

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_iosflow.py -k "Swift or Flow" -q`
Expected: FAIL (`AttributeError: … 'swift_small'`)

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run the iosflow tests**

Run: `python3 -m pytest tests/test_iosflow.py -q`
Expected: PASS

- [ ] **Step 5: Probe the literal forms on iGoat-Swift**

With a `python3 -I` script, list the app's `__cstring` entries that are
referenced by no function in `ioscode.refs` and by no `Site` label. iGoat's
`/Documents/Credentials.plist` was not referenced by any function in stage 2.
Expected: each remaining unreferenced app literal is explained (dead data or
a form named in the ledger). Add a decoder case, with its own failing test
first, for any form the benchmark apps use for more than a handful of
literals.

- [ ] **Step 6: Commit**

```bash
git add masa/iosflow.py tests/test_iosflow.py
git commit -m "decode swift literals and follow input into closures"
```

---

### Task 5: Wire the tracker into the scan; storage checks

**Files:**
- Create: `masa/ioschecks.py`
- Modify: `masa/ioscode.py` (`analyze`, `_checks`, `CALL_RULES`)
- Test: `tests/test_ioscode.py` (new class `StorageChecksTest`)

**Interfaces:**
- Consumes: `iosflow.flow`, `iosflow.Site`, `iosflow.is_input`;
  `ioscode.refs`, `is_app_class`, `_owner`.
- Produces:

```python
class Ctx(NamedTuple):
    app: bool                     # the function is the app's own code
    imports: FrozenSet[str]       # every imported symbol of the binary
    app_selectors: FrozenSet[str] # selectors referenced by app-code functions
    url_rule: Optional[Pattern]   # NET-001's pattern (Task 7), None if absent

SINKS: FrozenSet[str]             # every callee and selector a site check reads
SECRET: Pattern                   # dexcode._SECRET's pattern plus r"|\bpin\b"
def site_findings(sites: List[Site], ctx: Ctx) -> Iterator[Tuple[str, str]]
def ref_findings(r: Refs, ctx: Ctx) -> Iterator[Tuple[str, str]]
```

`analyze` builds `ctx` per function, runs `iosflow.flow` on the functions
whose refs name something in `SINKS` (plus the closures they create), and
reports `_checks(r)`, `ref_findings(r, ctx)` and `site_findings(sites,
ctx)` with today's dedupe on `(rule, function start)` and today's snippet
`"<function name>: <text>"`.

Storage checks (rule: when it fires → snippet text):

- **STO-008** (replaces the co-occurrence check in `_checks`): a
  `_SecItemAdd` site whose `x0`, or `_SecItemUpdate` site whose `x0` or
  `x1`, carries `("const", "_kSecAttrAccessibleAlways")` or
  `…AlwaysThisDeviceOnly` → `"kSecAttrAccessibleAlways in SecItemAdd"`.
- **STO-009** (replaces the co-occurrence check): the attribute argument of
  `setAttributes:ofItemAtPath:error:` (`x2`),
  `createFileAtPath:contents:attributes:` (`x4`),
  `createDirectoryAtPath:…:attributes:error:` / `…AtURL:…` (`x4`) or
  `setResourceValue:forKey:error:` (`x2`) carries `_NSFileProtectionNone` or
  `_NSURLFileProtectionNone` and no other protection-class constant; or
  `writeToFile:options:error:` / `writeToURL:options:error:` has
  `x3.exact & 0x10000000` (`NSDataWritingFileProtectionNone`) →
  `"NSFileProtectionNone in <selector>"`.
- **STO-006**: `setObject:forKey:`, `setValue:forKey:`, `setBool:forKey:`,
  `setInteger:forKey:` whose receiver carries `("ret",
  "standardUserDefaults")`, `("class", "NSUserDefaults")` or `("ret",
  "initWithSuiteName:")`, and whose key (`x3`) has a `str` label matching
  `SECRET` or whose value (`x2`) is input → `"NSUserDefaults <selector> with
  <the key literal or 'text-field input'>"`.
- **STO-007**: a write — selectors `writeToFile:atomically:`,
  `writeToFile:options:error:`, `writeToURL:atomically:`,
  `writeToURL:options:error:`, `writeToFile:atomically:encoding:error:`,
  `writeToURL:atomically:encoding:error:`, or Swift callees starting with
  `_$s10Foundation4DataV5write2to`, `_$sSS10FoundationE5write`,
  `_$sSy10FoundationE5write` — where any of `x0`–`x7`, `x20` carries input
  or a `str` label matching `SECRET` → `"<write> of <what>"`.
- **PRI-004**: `setString:`, `setStrings:`, `setItems:`, `addItems:`,
  `setValue:forPasteboardType:`, `setData:forPasteboardType:` whose
  receiver carries `("ret", "generalPasteboard")` or `("class",
  "UIPasteboard")`, and whose `x2` is input or matches
  `dexcode._CLIP_SECRET` → `"UIPasteboard <selector> with <what>"`.
- **STO-004** (app code only; refs-level unless noted):
  - `_sqlite3_open` / `_sqlite3_open_v2` / `_sqlite3_open16` called, and
    no `_sqlite3_key` / `_sqlite3_key_v2` in `ctx.imports` →
    `"sqlite3_open with no sqlite3_key"` plus `"; <SQL>"`, the first string
    in the function's refs that starts with `CREATE`, `INSERT`, `SELECT`
    or `UPDATE` (case-insensitive);
  - (site) a message whose selector is a setter matching `SECRET`
    (`setPassword:`) sent to an object carrying `("ret",
    "insertNewObjectForEntityForName:inManagedObjectContext:")` →
    `"Core Data object given <selector> (store not encrypted)"`;
  - `initWithPath:` with class ref `YapDatabase`, or
    `setObject:forKey:inCollection:`, and `setCipherKeyBlock:` not in
    `ctx.app_selectors` → `"YapDatabase with no cipher key"`;
  - `databaseNamed:error:` or `existingDatabaseNamed:error:`, and
    `setEncryptionKey:` not in `ctx.app_selectors` →
    `"Couchbase Lite database with no encryption key"`.
- `CALL_RULES` gains `STO-004`, `STO-006`, `STO-007`, `PRI-004`.

- [ ] **Step 1: Write the failing tests** (`_ids` and `_scan` as in
  `CallChecksTest`; `_scan` gains an `imports` keyword argument: a list of
  symbols that a separate stripped function calls, so the binary imports
  them without the tested method calling them)

```python
DEFAULTS = [("adrp_ldr", 0, "class", "NSUserDefaults"),
            ("adrp_ldr", 1, "sel", "standardUserDefaults"), ("bl", "_objc_msgSend"),
            ("mov_reg", 19, 0)]
TEXT = [("adrp_ldr", 1, "sel", "text"), ("bl", "_objc_msgSend")]

class StorageChecksTest(unittest.TestCase):
    def test_keychain_always_must_be_in_the_query(self):
        self.assertEqual(_ids([("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"),
                               ("bl", "_SecItemAdd")]), ["STO-008"])
        self.assertEqual(_ids([("adrp_ldr", 9, "got", "_kSecAttrAccessibleAlways"),
                               ("bl", "_free"), ("bl", "_SecItemAdd")]), [])

    def test_no_protection_writing_option(self):
        self.assertEqual(_ids([("mov", 3, 0x10000000),
                               ("adrp_ldr", 1, "sel", "writeToFile:options:error:"),
                               ("bl", "_objc_msgSend")]), ["STO-009"])

    def test_credential_key_in_user_defaults(self):
        code = DEFAULTS + [("mov_reg", 0, 19), ("adrp_add", 2, "cfstring", "53cr3tP"),
                           ("adrp_add", 3, "cfstring", "password"),
                           ("adrp_ldr", 1, "sel", "setObject:forKey:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-006"])

    def test_swift_pin_key_in_user_defaults(self):
        code = DEFAULTS + [("swift_str", 0, "PIN"),
                           ("bl", "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF"),
                           ("mov_reg", 3, 0), ("mov_reg", 0, 19),
                           ("adrp_ldr", 1, "sel", "setObject:forKey:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-006"])

    def test_input_value_in_user_defaults(self):
        code = DEFAULTS + TEXT + [("mov_reg", 2, 0), ("mov_reg", 0, 19),
                                  ("adrp_add", 3, "cfstring", "DemoValue"),
                                  ("adrp_ldr", 1, "sel", "setObject:forKey:"),
                                  ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-006"])

    def test_plain_default_is_not_reported(self):
        code = DEFAULTS + [("mov_reg", 0, 19), ("adrp_add", 2, "cfstring", "dark"),
                           ("adrp_add", 3, "cfstring", "theme"),
                           ("adrp_ldr", 1, "sel", "setObject:forKey:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), [])

    def test_plist_written_with_a_password(self):
        code = [("adrp_ldr", 0, "class", "NSMutableDictionary"), ("bl", "_objc_alloc_init"),
                ("mov_reg", 19, 0)] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19), ("adrp_add", 3, "cfstring", "password"),
                ("adrp_ldr", 1, "sel", "setValue:forKey:"), ("bl", "_objc_msgSend"),
                ("mov_reg", 0, 19), ("adrp_ldr", 1, "sel", "writeToFile:atomically:"),
                ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-007"])

    def test_pasteboard_gets_input(self):
        code = [("adrp_ldr", 0, "class", "UIPasteboard"),
                ("adrp_ldr", 1, "sel", "generalPasteboard"), ("bl", "_objc_msgSend"),
                ("mov_reg", 19, 0)] + TEXT + [("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_ldr", 1, "sel", "setString:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["PRI-004"])

    def test_sqlite_open_without_key(self):
        code = [("adrp_add", 1, "cstring",
                 "CREATE TABLE IF NOT EXISTS creds (id INTEGER)"), ("bl", "_sqlite3_open")]
        found = _scan(code)[0]
        self.assertEqual([f.rule.id for f in found], ["STO-004"])
        self.assertIn("creds", found[0].snippet)
        self.assertEqual(_ids(code, imports=["_sqlite3_key"]), [])

    def test_store_checks_skip_library_code(self):  # Review Focus 4
        for cls in ("YDBStore", "CBLStore", "RLMStore"):
            self.assertEqual(_ids([("bl", "_sqlite3_open")], cls=cls), [])

    def test_core_data_password(self):
        code = [("adrp_ldr", 1, "sel", "insertNewObjectForEntityForName:inManagedObjectContext:"),
                ("bl", "_objc_msgSend"), ("mov_reg", 19, 0)] + TEXT + [
                ("mov_reg", 2, 0), ("mov_reg", 0, 19),
                ("adrp_ldr", 1, "sel", "setPassword:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["STO-004"])

    def test_yap_and_couchbase_without_keys(self):
        self.assertEqual(_ids([("adrp_ldr", 0, "class", "YapDatabase"),
                               ("adrp_ldr", 1, "sel", "initWithPath:"),
                               ("bl", "_objc_msgSend")]), ["STO-004"])
        self.assertEqual(_ids([("adrp_ldr", 1, "sel", "databaseNamed:error:"),
                               ("bl", "_objc_msgSend")]), ["STO-004"])
```

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k StorageChecksTest -q`
Expected: FAIL (`ImportError` for `ioschecks`, or missing findings)

- [ ] **Step 3: Implement `masa/ioschecks.py` and the `analyze` wiring**

- [ ] **Step 4: Run the iOS tests**

Run: `python3 -m pytest tests/test_ioscode.py tests/test_iosflow.py tests/test_detection.py -q`
Expected: PASS (the stage 2 STO-008/STO-009 tests still pass under the
exact checks)

- [ ] **Step 5: Commit**

```bash
git add masa/ioschecks.py masa/ioscode.py masa/samples.py tests/test_ioscode.py
git commit -m "judge ios storage calls by their arguments"
```

---

### Task 6: Crypto argument checks

**Files:**
- Modify: `masa/ioschecks.py`, `masa/ioscode.py` (`CALL_RULES`)
- Test: `tests/test_ioscode.py` (new class `CryptoChecksTest`)

**Interfaces:**
- Consumes: Task 5's `site_findings`, `Ctx`.
- Produces, in `site_findings` (`CCCrypt(op x0, alg x1, options x2, key x3,
  keyLength x4, iv x5, …)`; `CCCryptorCreate` and
  `CCCryptorCreateWithMode`: the same first six for `CCCryptorCreate`; for
  `CCCryptorCreateWithMode(op x0, mode x1, alg x2, padding x3, iv x4, key
  x5, …)`):
  - **CRY-001**: algorithm exact 1 or 2 → `"CCCrypt with kCCAlgorithmDES"`
    / `"…3DES"`.
  - **CRY-004**: algorithm exact 4 → `"CCCrypt with kCCAlgorithmRC4"`.
  - **CRY-005**: `options.exact & 2` (kCCOptionECBMode), or
    `CCCryptorCreateWithMode` mode exact 1 (kCCModeECB) →
    `"CCCrypt with kCCOptionECBMode"`.
  - **CRY-008**: the key argument carries a `str` label of 4+ characters and
    no input → `"CCCrypt key from the literal \"<first 16 chars>\""`.
  - **CRY-006**: the IV argument carries a `str` label → `"CCCrypt IV from a
    literal"`.
  - **CRY-003**: `_CCKeyDerivationPBKDF` with `x5.exact == 1`
    (kCCPRFHmacAlgSHA1) → `"CCKeyDerivationPBKDF with HMAC-SHA1"`.
  - **SEC-009**: an Objective-C message with a `password:`/`Password:`
    label, whose argument at that label (`x2` + its index among the
    selector's parts) carries a `str` label of 4+ characters and no input;
    or `_CCKeyDerivationPBKDF` with such a label on `x1` →
    `"hardcoded password passed to <selector>"`.
  - `CALL_RULES` gains `CRY-001`, `CRY-004`, `CRY-005`, `CRY-006`,
    `CRY-008` (SEC-009 keeps its string findings: literals in config files
    are a separate claim).

- [ ] **Step 1: Write the failing tests**

```python
class CryptoChecksTest(unittest.TestCase):
    def test_algorithm_and_mode(self):
        self.assertEqual(_ids([("mov", 1, 1), ("bl", "_CCCrypt")]), ["CRY-001"])
        self.assertEqual(_ids([("mov", 1, 4), ("bl", "_CCCrypt")]), ["CRY-004"])
        self.assertEqual(_ids([("mov", 1, 0), ("mov", 2, 3), ("bl", "_CCCrypt")]), ["CRY-005"])
        self.assertEqual(_ids([("mov", 1, 0), ("mov", 2, 1), ("bl", "_CCCrypt")]), [])

    def test_literal_key_and_iv(self):
        self.assertEqual(_ids([("adrp_add", 3, "cstring", "abcdefghijklmnop"),
                               ("bl", "_CCCrypt")]), ["CRY-008"])
        self.assertEqual(_ids([("adrp_add", 5, "cstring", "0000000000000000"),
                               ("bl", "_CCCryptorCreate")]), ["CRY-006"])

    def test_swift_literal_key_through_data(self):
        self.assertEqual(_ids([("swift_str", 0, "abcdefghijklmnop"),
                               ("bl", "_$sSy10FoundationE4data5using20allowLossyConversionAA4DataVSgSSAAE8EncodingV_SbtF"),
                               ("mov_reg", 3, 0), ("bl", "_CCCrypt")]), ["CRY-008"])

    def test_input_key_is_not_a_literal_key(self):
        self.assertEqual(_ids(TEXT + [("mov_reg", 3, 0), ("bl", "_CCCrypt")]), [])

    def test_pbkdf2_with_sha1(self):
        self.assertEqual(_ids([("mov", 5, 1), ("bl", "_CCKeyDerivationPBKDF")]), ["CRY-003"])
        self.assertEqual(_ids([("mov", 5, 3), ("bl", "_CCKeyDerivationPBKDF")]), [])

    def test_hardcoded_password_argument(self):
        code = [("adrp_add", 4, "cfstring", "@daloq3as$qweasdlasasjdnj"),
                ("adrp_ldr", 1, "sel", "encryptData:withSettings:password:error:"),
                ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code), ["SEC-009"])
        code[0] = ("adrp_add", 2, "cfstring", "@daloq3as$qweasdlasasjdnj")   # data, not password
        self.assertEqual(_ids(code), [])
```

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k CryptoChecksTest -q`
Expected: FAIL

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run the iOS tests**

Run: `python3 -m pytest tests/test_ioscode.py tests/test_iosflow.py -q`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add masa/ioschecks.py masa/ioscode.py tests/test_ioscode.py
git commit -m "judge commoncrypto calls by their arguments"
```

---

### Task 7: Input, logs and cleartext URLs

**Files:**
- Modify: `masa/ioschecks.py`, `masa/ioscode.py` (`CALL_RULES`, `ctx.url_rule`),
  `masa/ipa.py` (`_code_checks`)
- Test: `tests/test_ioscode.py` (new class `FlowChecksTest`),
  `tests/test_detection.py` (NET-001 dedupe)

**Interfaces:**
- Consumes: Tasks 4–5.
- Produces, in `site_findings`:
  - **LOG-001**: a log call — `_NSLog`, `_NSLogv`, `_os_log_impl`,
    `_os_log_error_impl`, `_os_log_debug_impl`, `_syslog`, `_printf`, or a
    callee starting with `_$s10Foundation5NSLog`, `_$s2os0A4_log`,
    `_$ss5print_`, `_$ss10debugPrint_`, `_$ss4dump_` — where `x0`–`x7`,
    `x20` or `stack` carry input, or a `str` label matching
    `dexcode._LOG_SECRET` → `"<log> of <text-field input | \"<literal>\">"`.
  - **NET-018**: `loadHTMLString:baseURL:`, `evaluateJavaScript:completionHandler:`,
    `stringByEvaluatingJavaScriptFromString:` or `loadRequest:` with input on
    `x2` → `"<selector> with <text-field | URL-scheme> input (JavaScript on by default)"`.
  - **INP-001**: `_sqlite3_exec`, `_sqlite3_prepare`, `_sqlite3_prepare_v2`,
    `_sqlite3_prepare_v3` with input on `x1`, or `executeQuery:` /
    `executeUpdate:` with input on `x2` → `"<callee> with input in the SQL"`
    plus `"; <SQL literal>"` when `x1`/`x2` also carries a `str` label that
    starts with an SQL keyword.
  - **NET-001**: `URLWithString:`, `URLWithString:relativeToURL:`,
    `requestWithURL:` (x2), `initWithString:` when the receiver carries
    `("class", "NSURL")`, or a callee starting with
    `_$s10Foundation3URLV6string` (x0–x1), carrying a `str` label that
    starts with `http://` (case-insensitive) — in app code always, in
    library code only when `ctx.url_rule` matches it →
    `"<constructor> with <url>"`; the finding's `match` is the URL.
  - `CALL_RULES` gains `LOG-001`, `NET-018`, `INP-001`.
  - `ipa._code_checks`: after adding code findings, drop each string-scan
    NET-001 finding of the same file whose `match` equals a code NET-001
    finding's `match`.

- [ ] **Step 1: Write the failing tests**

```python
class FlowChecksTest(unittest.TestCase):
    def test_log_of_input_and_of_secret_format(self):
        self.assertEqual(_ids(TEXT + [("bl", "_$s10Foundation5NSLogyySS_s7CVarArg_pdtF")]),
                         ["LOG-001"])
        self.assertEqual(_ids([("adrp_add", 0, "cfstring", "password: %@"),
                               ("bl", "_NSLog")]), ["LOG-001"])
        self.assertEqual(_ids([("adrp_add", 0, "cfstring", "started"),
                               ("bl", "_NSLog")]), [])

    def test_log_vararg_on_the_stack(self):  # Review Focus 5
        self.assertEqual(_ids(TEXT + [("str", 0, 31, 0),
                                      ("adrp_add", 0, "cfstring", "user %@"),
                                      ("bl", "_NSLog")]), ["LOG-001"])

    def test_input_into_html(self):
        self.assertEqual(_ids(TEXT + [("mov_reg", 2, 0),
                                      ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                                      ("bl", "_objc_msgSend")]), ["NET-018"])
        self.assertEqual(_ids([("adrp_add", 2, "cfstring", "<b>hi</b>"),
                               ("adrp_ldr", 1, "sel", "loadHTMLString:baseURL:"),
                               ("bl", "_objc_msgSend")]), [])

    def test_input_into_sql(self):
        code = TEXT + [("bl", "_$sSS6appendyySSF"), ("mov_reg", 1, 0),
                       ("bl", "_sqlite3_prepare_v2")]
        self.assertEqual(_ids(code), ["INP-001"])
        self.assertEqual(_ids([("adrp_add", 1, "cstring", "SELECT id FROM creds WHERE username=?"),
                               ("bl", "_sqlite3_prepare_v2")]), [])

    def test_cleartext_url_reaches_constructor(self):
        found = _scan([("swift_str", 0, "http://localhost:8080/igoat/token?username="),
                       ("bl", "_$s10Foundation3URLV6stringACSgSSh_tcfC")])[0]
        self.assertEqual([f.rule.id for f in found], ["NET-001"])
        self.assertIn("localhost:8080/igoat/token", found[0].snippet)
        self.assertEqual(_ids([("adrp_add", 2, "cfstring", "http://localhost/x"),
                               ("adrp_ldr", 1, "sel", "URLWithString:"),
                               ("bl", "_objc_msgSend")], cls="CBLReachability"), [])
```

In `tests/test_detection.py`, add `test_ios_code_url_replaces_string_url`:
build an IPA whose main binary passes `http://example.org/api/v1` to
`URLWithString:`, scan it, and assert exactly one NET-001 finding for that
URL, whose snippet names the method.

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k FlowChecksTest tests/test_detection.py -k ios_code_url -q`
Expected: FAIL

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run the full suite**

Run: `python3 -m pytest -q 2>&1 | tail -3`
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add masa/ioschecks.py masa/ioscode.py masa/ipa.py tests/test_ioscode.py tests/test_detection.py
git commit -m "follow ios input into logs, web views, sql and urls"
```

---

### Task 8: Biometrics and the trust handler

**Files:**
- Modify: `masa/ioschecks.py`, `masa/ioscode.py` (`analyze`, `CALL_RULES`)
- Test: `tests/test_ioscode.py` (new class `AuthChecksTest`)

**Interfaces:**
- Consumes: Task 5's `ref_findings`, `Ctx`.
- Produces:
  - **ATH-003** (`ref_findings`, app code only): the function references
    `evaluatePolicy:localizedReason:reply:` and `ctx.imports` has no
    `_SecAccessControlCreateWithFlags` →
    `"evaluatePolicy:localizedReason:reply: with no keychain item bound to biometry"`.
  - **NET-004** (`def handler_findings(groups: Dict[str, List[Refs]]) ->
    Iterator[Tuple[str, str, str]]` yielding `(rule, function name, text)`;
    `analyze` groups functions by exact name): a name matching
    `(?i)didReceiveChallenge|didReceive\.completionHandler|willSendRequestForAuthenticationChallenge`,
    whose refs together send `credentialForTrust:` or `initWithTrust:` or call
    a callee containing `NSURLCredentialC5trust`, and call none of
    `_SecTrustEvaluate`, `_SecTrustEvaluateWithError`,
    `_SecTrustEvaluateAsync`, `_SecTrustEvaluateAsyncWithError`,
    `_SecTrustGetCertificateAtIndex`, `_SecTrustCopyCertificateChain`,
    `_SecTrustCopyKey`, `_SecTrustCopyPublicKey` →
    `"challenge handler trusts the server without SecTrustEvaluate"`.
  - `CALL_RULES` gains `ATH-003`, `NET-004`.

- [ ] **Step 1: Write the failing tests**

```python
class AuthChecksTest(unittest.TestCase):
    EVAL = [("adrp_ldr", 1, "sel", "evaluatePolicy:localizedReason:reply:"),
            ("bl", "_objc_msgSend")]

    def test_biometry_not_bound_to_keychain(self):
        self.assertEqual(_ids(self.EVAL), ["ATH-003"])
        self.assertEqual(_ids(self.EVAL, imports=["_SecAccessControlCreateWithFlags"]), [])
        self.assertEqual(_ids(self.EVAL, cls="FBSDKLogin"), [])

    def test_trust_all_challenge_handler(self):
        sel = "URLSession:didReceiveChallenge:completionHandler:"
        code = [("adrp_ldr", 1, "sel", "credentialForTrust:"), ("bl", "_objc_msgSend")]
        self.assertEqual(_ids(code, sel=sel), ["NET-004"])
        self.assertEqual(_ids(code + [("bl", "_SecTrustEvaluateWithError")], sel=sel), [])
        self.assertEqual(_ids(code, sel="other:"), [])
```

- [ ] **Step 2: Run them to see them fail**

Run: `python3 -m pytest tests/test_ioscode.py -k AuthChecksTest -q`
Expected: FAIL

- [ ] **Step 3: Implement**

- [ ] **Step 4: Run the full suite and the rule self-test**

Run: `python3 -m pytest -q 2>&1 | tail -3 && python3 -m masa rules --test | tail -2`
Expected: all pass; `0 failures`

- [ ] **Step 5: Commit**

```bash
git add masa/ioschecks.py masa/ioscode.py tests/test_ioscode.py
git commit -m "check biometric binding and trust challenge handlers on ios"
```

---

### Task 9: Measure, label and document

**Files:**
- Modify: `bench/truth/iGoat-Swift.json`, `bench/truth/DVIA-v2.json`,
  `bench/truth/UnCrackable-iOS-L1.json`, `bench/truth/UnCrackable-iOS-L2.json`
  (labels), `bench/metrics.json`, `bench/BENCHMARK.md`, `bench/LABELLING.md`,
  `README.md`, `ROADMAP.md`, `CHANGELOG.md`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Time the slowest iOS scan**

Run: `time python3 -m masa scan bench/apps/DVIA-v2.ipa` with the report
written to the scratchpad
Expected: under 60 s (DVIA-v2 carries the 16 MB Realm framework). If not,
profile and narrow `SINKS` prefiltering before going on.

- [ ] **Step 2: Run the benchmark in the background**

Run: `python3 bench/run.py > <scratchpad>/bench-s34.log 2>&1` (background)
Expected: `wrote bench/BENCHMARK.md`

- [ ] **Step 3: Label every new iOS finding**

Apply the method in `bench/LABELLING.md` to each finding without a label:
tp when the binary shows the claimed call with the claimed argument in the
named method; fp otherwise. Add a row to the criteria table for each new
rule-and-reason pair.

- [ ] **Step 4: Check the two documented entries the binaries contradict**

Verify on the binaries, not on masa's output:
- iGoat "Random key generation with random()" (NAT-004): the
  `RandomKeyGenerationExerciseVC` code derives its key from
  `identifierForVendor`; no app function calls `random`, `rand` or
  `arc4random`. If that holds, set `"rule": null` with that reason.
- DVIA "Touch ID / Face ID bypass" (ATH-003): `evaluatePolicy` is called in
  `TouchIDDetailsViewController` and `TouchIDAuthentication`, not in
  `TouchIDBypassViewController` (the menu screen). If that holds, change
  `where` to `TouchIDDetail` and say why.
Record both in the new LABELLING section as corrections from binary
evidence, made before reading the new findings for those rules.

- [ ] **Step 5: Check the numbers**

Run: `python3 bench/run.py --check` (after metrics are regenerated) and read
`bench/BENCHMARK.md`.
Expected: Android precision ≥ 87%; iOS precision ≥ 73%; documented recall
on iGoat-Swift and DVIA-v2 above stage 2's 1/14 and 2/13. Targets the
design expects to reach: iGoat NET-001 ×2, STO-004 ×4, STO-006, INP-001,
NET-018, LOG-001; DVIA STO-007, STO-006, STO-004 ×3, ATH-003, SEC-009,
NET-018, NET-001. Expected out of reach, to confirm or refute: iGoat STO-007
(a bundled plist copied, never written), iGoat CRY-008 (the key literal and
`CCCrypt` sit in different methods; cross-function Swift flow is a
non-goal), DVIA LOG-001 (the logged object crosses into a completion
closure) and DVIA CRY-003 (the PRF may arrive as a parameter).

- [ ] **Step 6: Write the LABELLING section "iOS code analysis, stages 3
  and 4 (2026-12-07)"**

The before/after table (as in the stage 2 section), each documented
weakness still missed with the reason it is out of reach, the two truth
corrections, and the new criteria rows.

- [ ] **Step 7: Update README, ROADMAP and CHANGELOG**

CHANGELOG `[Unreleased]`: the argument-level checks and rules they feed; the
note that iOS findings for STO-004, STO-006, STO-007, LOG-001, PRI-004,
NET-018, INP-001, CRY-001/004/005/006/008, ATH-003 and NET-004 now come
from code, so their fingerprints change and baselines show them as new.
ROADMAP: stages 3 and 4 done; what stays out of reach.

- [ ] **Step 8: Run the full suite once more and commit**

Run: `python3 -m pytest -q 2>&1 | tail -2 && python3 -m ruff check masa tests`
Expected: all pass; ruff clean

```bash
git add bench/ README.md ROADMAP.md CHANGELOG.md
git commit -m "measure ios argument checks on the benchmark"
```
