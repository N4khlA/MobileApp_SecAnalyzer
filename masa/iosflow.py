"""What each argument of each call may hold, inside one arm64 function.

One forward pass over the function's words (not per basic block: Swift
splits every optional unwrap with a branch, so clearing values at block
boundaries would lose almost every flow). A forward branch saves the state
for its target. There, the saved slots and callee-saved registers join the
path walked; code that only a jump reaches (after `b` or `ret`) starts from
the saved state instead. Each register and frame slot holds
a `Val`: the exact value when only constants built it, a set of labels saying
where it came from, and the id of the object it is (the pc of the call that
returned it). Labels are (kind, detail) pairs:

    ("str", text)       a literal C string, CFString or Swift string
    ("const", symbol)   an imported constant loaded from the GOT
    ("class", name)     a class reference
    ("sel", name)       a selector reference (never passed through calls)
    ("ret", callee)     the result of a call, e.g. ("ret", "text")
    ("entry", tag)      a parameter the caller gave us, e.g. a URL handler's

A call's result carries the labels of all its arguments, so input reaches a
sink through bridging, interpolation and formatting calls, and so does a
local whose address a call receives (Swift interpolation writes its buffer
that way). Storing into an object, or sending it a setter, adds the stored
labels to the object.
"""

import re
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Set, Tuple

from . import a64

Labels = FrozenSet[Tuple[str, str]]


class Val(NamedTuple):
    exact: Optional[int]
    labels: Labels
    obj: Optional[int]


class Site(NamedTuple):
    pc: int
    callee: str
    objc: bool
    args: Tuple[Val, ...]
    self_: Val
    stack: Labels


EMPTY = Val(None, frozenset(), None)
_MASK = 0xFFFFFFFFFFFFFFFF
_CAP = 64
_MSGSEND = {"_objc_msgSend", "_objc_msgSendSuper2"}
_MUTATORS = ("set", "add", "insert", "append", "replace")


INPUT_SELECTORS = {"text", "attributedText"}
OPEN_URL = re.compile(r"application:(?:open|handleOpen)URL:|scene:openURLContexts:"
                      r"|\.application\.open\.|\.scene\.openURLContexts")
_CLOSURE_REGS = tuple(range(8)) + (20,)
_CLOSURE_DEPTH = 4
_CTX = -1                  # obj of x20 in a closure whose context fields are known
_CTX_FIELDS = range(16, 16 + 8 * 32, 8)          # after the 16-byte header
# calls that hand a closure the bytes of the Data they are called on
_BYTES = re.compile(r"_\$s10Foundation4DataV\d+withUnsafe(?:Mutable)?Bytes")
# FixedWidthInteger.init<T: BinaryInteger>(_:), e.g. UInt32(kCCPRFHmacAlgSHA1)
_INT_INIT = re.compile(r"_\$s\w*FixedWidthInteger\w*xqd__cSzRd__lufC$")


# calls whose result is derived data (a hash, a key, ciphertext), not input
DERIVE = re.compile(r"_(?:CC_(?:MD[245]|SHA)|CCKeyDerivationPBKDF|CCCrypt|CCHmac"
                    r"|SecKeyCreateEncryptedData|SecKeyEncrypt)")


def is_input(labels: Labels) -> bool:
    """Does a value carry user input: a text field's text or a parameter of a
    URL handler?"""
    return any((k == "ret" and d in INPUT_SELECTORS) or k == "entry"
               for k, d in labels)


def swift_small(lo: int, hi: int) -> Optional[str]:
    """The text of a Swift small string held in a register pair, or None."""
    disc, count = hi >> 60, (hi >> 56) & 0xF
    if disc not in (0xE, 0xA) or count > 15:
        return None
    raw = (lo & _MASK).to_bytes(8, "little") + \
        (hi & 0x00FFFFFFFFFFFFFF).to_bytes(7, "little")
    if any(raw[count:]) or count == 0:
        return None
    text = raw[:count]
    if 0 in text:
        return None
    if disc == 0xE and any(b >= 0x80 for b in text):
        return None
    try:
        return text.decode("utf-8")
    except UnicodeDecodeError:
        return None


_RANK = {"entry": 0, "str": 1, "const": 2, "class": 3, "ret": 4, "sel": 5}
# calls that hand back the object they were given
_IDENTITY = {"_objc_retain", "_objc_retainAutoreleasedReturnValue",
             "_objc_unsafeClaimAutoreleasedReturnValue",
             "_objc_claimAutoreleasedReturnValue", "_objc_retainAutorelease",
             "_objc_autorelease", "_objc_autoreleaseReturnValue",
             "_objc_retainAutoreleaseReturnValue", "_swift_retain",
             "_swift_bridgeObjectRetain", "_swift_unknownObjectRetain",
             "_swift_getInitializedObjCClass", "_swift_getObjCClassMetadata"}


def _cap(labels: Labels) -> Labels:
    """At most 64 labels, keeping input, literals and constants first."""
    if len(labels) <= _CAP:
        return labels
    def key(lb):
        rank = _RANK.get(lb[0], 9)
        if lb[0] == "ret" and lb[1] in INPUT_SELECTORS:
            rank = 0
        return rank, lb
    return frozenset(sorted(labels, key=key)[:_CAP])


# Swift type metadata accessors (`...CMa`) return a type, not a value
_METADATA = re.compile(r"_\$s\w*Ma$")
# Swift's URL(string:) builds its result in the buffer x8 points at
_URL_INIT = re.compile(r"_\$s10Foundation3URLV6string\w*fC$")
_VARIADIC = re.compile(r"(?i)format|log|printf|WithObjects")


def _passed_on(labels: Labels) -> Labels:
    """What a call's result inherits from an argument: not selectors, and not
    the names of C or Swift functions that produced it (only messages)."""
    return frozenset(lb for lb in labels if lb[0] != "sel" and not (
        lb[0] == "ret" and (lb[1].startswith(("_", "sub_"))
                            or lb[1] in ("blr", "?"))))


def _no_sel(labels: Labels) -> Labels:
    return frozenset(lb for lb in labels if lb[0] != "sel")


def _meet(a: Val, b: Val) -> Val:
    """a, the value on the path just walked, joined with b from a branch.
    A selector comes from one side only: a's when it has one."""
    if a == b:
        return a
    bl = b.labels
    if any(k == "sel" for k, _ in a.labels):
        bl = _no_sel(bl)
    return Val(a.exact if a.exact == b.exact else None, _cap(a.labels | bl),
               a.obj if a.obj == b.obj else None)


def _merged(old: dict, new: dict) -> dict:
    out = dict(old)
    for k, v in new.items():
        out[k] = _meet(out[k], v) if k in out else v
    return out


def _starts(m):
    cache = getattr(m, "_flow_starts", None)
    if cache is None:
        cache = m._flow_starts = frozenset(m.function_starts)
    return cache


def _clobbered(w: int):
    """Registers an instruction this pass does not model may write: so a
    stale value is never mistaken for the new one."""
    if w & 0x0A000000 == 0x08000000:                # loads and stores
        if w & 0x00400000 and not w & 0x04000000:   # a load of a GPR
            regs = [w & 31]
            if w & 0x38000000 == 0x28000000:        # pair
                regs.append((w >> 10) & 31)
            return regs
        return []
    if w & 0x1C000000 == 0x10000000 or w & 0x0E000000 == 0x0A000000:
        return [w & 31]                             # data processing
    return []


def _returned(x0: Val, x1: Val) -> Set[Tuple[str, str]]:
    """The literals a function returns: x0's, and x1's when it is the other
    half of a Swift pair, not a call's result that x0 has moved away from
    (a C helper returning a status after a call)."""
    vals = (x0,) if x1.obj is not None and x1.obj != x0.obj else (x0, x1)
    return {lb for v in vals for lb in v.labels if lb[0] == "str"}


class _Pass:
    def __init__(self, m, fn, entry, entry_regs, derived=frozenset(),
                 returns=None, args=None, fields=None, ivars=None):
        from .ioscode import _cstring_starts
        self.m, self.fn = m, fn
        self.cstrs = _cstring_starts(m)
        self.starts = _starts(m)
        self.regs: Dict[int, Val] = {}
        for r in entry_regs:
            self.regs[r] = Val(None, frozenset(entry), None)
        for r, labels in (args or {}).items():  # what a caller passes
            self.regs[r] = Val(None, labels, None)
        self.fields = fields                    # a closure's context, by offset
        # instance variables: a register holding an ivar's offset variable's
        # value, or the field's address (self + offset); the literals stored
        # there by this function; and (var, offset) -> literals any app
        # method stores there
        self.ivar_var: Dict[int, int] = {}
        self.field: Dict[int, int] = {}
        self.ivar_puts: Dict[Tuple[int, int], Set[Tuple[str, str]]] = {}
        self.ivars = ivars
        if fields is not None:
            self.regs[20] = Val(None, frozenset(), _CTX)
        # a closure's context as it arrived: read when copied or loaded
        # from, not by every Swift call while it sits in x20
        self.context = self.regs.get(20)
        self.slots: Dict[object, Val] = {}
        self.obj_slots: Dict[int, Set[object]] = {}   # object -> its slots
        self.sp, self.fp = 0, None
        self.frame: Dict[int, int] = {}    # register -> the sp offset it holds
        self.spilled: Dict[object, int] = {}  # slot -> the local address it holds
        self.stack: Labels = frozenset()
        self.sites: List[Site] = []
        # closures made: target -> [creator's register labels, context
        # fields (None until linked), what the closure's x0 is given]
        self.made: Dict[int, list] = {}
        self.derived = derived             # starts of functions that hash or encrypt
        self.returns = returns             # start -> literals a function returns
        self.returned: Set[Tuple[str, str]] = set()   # literals this one returns

    # -- values -------------------------------------------------------------
    def get(self, r: int) -> Val:
        return self.regs.get(r, EMPTY)

    def set(self, r: int, v: Val):
        if r != 31:
            self.regs[r] = v
            self.frame.pop(r, None)
            self.ivar_var.pop(r, None)
            self.field.pop(r, None)

    def addr_labels(self, a: int) -> Labels:
        m = self.m
        if a >> 63:                                    # Swift large literal
            a2 = (a & 0x7FFFFFFFFFFFFFFF) + 0x20
            return frozenset([("str", self.cstrs[a2])]) if a2 in self.cstrs \
                else frozenset()
        if a in m.selrefs:
            return frozenset([("sel", m.selrefs[a])])
        if a in m.classrefs:
            return frozenset([("class", m.classrefs[a])])
        if a in m.cfstrings:
            return frozenset([("str", m.cfstrings[a])])
        if a in self.cstrs:
            return frozenset([("str", self.cstrs[a])])
        return frozenset()

    def exact(self, v: int, extra: Labels = frozenset()) -> Val:
        v &= _MASK
        return Val(v, _cap(extra | self.addr_labels(v)), None)

    def loaded(self, a: int) -> Labels:
        m = self.m
        if a in m.selrefs:
            return frozenset([("sel", m.selrefs[a])])
        if a in m.classrefs:
            return frozenset([("class", m.classrefs[a])])
        if a in m.got:
            return frozenset([("const", m.got[a])])
        return frozenset()

    def put_slot(self, k, v: Val):
        old = self.slots.get(k)
        if old is not None and old.obj is not None and old.obj != v.obj:
            self.obj_slots[old.obj].discard(k)
        self.slots[k] = v
        if v.obj is not None:
            self.obj_slots.setdefault(v.obj, set()).add(k)

    def label_obj(self, obj, base_reg, labels: Labels):
        """Add labels to every holder of obj (or to base_reg alone)."""
        if not labels:
            return
        if obj is None:                    # in place: base_reg still points there
            v = self.get(base_reg)
            self.regs[base_reg] = v._replace(labels=_cap(v.labels | labels))
            return
        for r, v in list(self.regs.items()):
            if v.obj == obj:
                self.regs[r] = v._replace(labels=_cap(v.labels | labels))
        for k in self.obj_slots.get(obj, ()):
            v = self.slots[k]
            self.slots[k] = v._replace(labels=_cap(v.labels | labels))

    def fill(self, to: Val, slot: Optional[int], labels: Labels):
        """A call wrote a value with these labels to the buffer to points
        at: a frame slot, or one taken off the stack at run time."""
        if slot is not None:
            self.put_slot(slot, self.slots.get(slot, EMPTY)._replace(
                labels=labels))
        elif to.obj is not None:
            self.label_obj(to.obj, 0, labels)

    def held(self) -> Labels:
        out = set()
        for r, v in self.regs.items():
            if r <= 28:
                out |= v.labels
        return _cap(_no_sel(frozenset(out)))

    def link(self, fn: Optional[int], r: int):
        """A closure value is the pair (function, context): when fn is a
        closure made here and register r holds the address of a local, the
        locals from there on are its context's fields."""
        if fn not in self.made or r not in self.frame or \
                self.made[fn][1] is not None:
            return
        base = self.frame[r]
        self.made[fn][1] = {off: Val(v.exact, v.labels, None)
                            for off in _CTX_FIELDS
                            for v in (self.slots.get(base + off),) if v is not None}

    @property
    def closures(self) -> List[Tuple[int, Labels, Optional[dict], Labels]]:
        return [(t, held, fields, given or frozenset())
                for t, (held, fields, given) in self.made.items()]

    def swift_pair(self, a: Val, b: Val) -> Labels:
        if a.exact is None or b.exact is None:
            return frozenset()
        text = swift_small(a.exact, b.exact)
        return frozenset([("str", text)]) if text else frozenset()

    # -- memory -------------------------------------------------------------
    def slot_key(self, base: int, off: int):
        if base == 31:
            return self.sp + off
        if base == 29:
            return self.fp + off if self.fp is not None else ("fp", off)
        if base in self.frame:
            return self.frame[base] + off
        return None

    def mem(self, op, regs, base, off, mode, width=8):
        access = 0 if mode == "post" else off

        def low(v: Val) -> Val:             # a w register: the low word
            if width == 4 and v.exact is not None:
                return v._replace(exact=v.exact & 0xFFFFFFFF)
            return v
        if base == 31 and mode != "offset":
            if mode == "pre":
                self.sp += off
                access = 0
        key = self.slot_key(base, access)
        if op == "stp":
            self.link(self.get(regs[0]).exact, regs[1])
        if op in ("str", "stp"):
            small = self.swift_pair(self.get(regs[0]), self.get(regs[1])) \
                if op == "stp" and 31 not in regs else frozenset()
            for k, r in enumerate(regs):
                v = low(self.get(r)) if r != 31 else EMPTY
                if small:
                    v = v._replace(labels=_cap(v.labels | small))
                if key is not None:
                    kk = key + 8 * k if isinstance(key, int) else \
                        ("fp", key[1] + 8 * k)
                    self.put_slot(kk, v)
                    if r in self.frame:
                        self.spilled[kk] = self.frame[r]
                    else:
                        self.spilled.pop(kk, None)
                    if (base == 31 and access >= 0) or (
                            base in self.frame and kk >= self.sp):  # -O0 varargs
                        self.stack = _cap(self.stack | _no_sel(v.labels))
                else:
                    b = self.get(base)
                    self.label_obj(b.obj, base, _no_sel(v.labels))
                    if base in self.field:         # self.ivar = a literal
                        self.ivar_puts.setdefault(
                            (self.field[base], access + 8 * k), set()).update(
                            lb for lb in v.labels if lb[0] == "str")
        else:
            b = self.get(base)
            for k, r in enumerate(regs):
                if key is not None:
                    kk = key + 8 * k if isinstance(key, int) else \
                        ("fp", key[1] + 8 * k)
                    self.set(r, low(self.slots.get(kk, EMPTY)))
                    if kk in self.spilled:        # a local's address, reloaded
                        self.frame[r] = self.spilled[kk]
                elif b.obj == _CTX and self.fields is not None:
                    self.set(r, low(self.fields.get(access + 8 * k, EMPTY)))
                elif base in self.field and self.ivars is not None:
                    self.set(r, Val(None, self.ivars(
                        self.field[base], access + 8 * k), None))
                elif b.exact is not None:
                    a = b.exact + access + 8 * k
                    self.set(r, Val(None, self.loaded(a), None))
                    if a in self.m.ivars:
                        self.ivar_var[r] = a
                else:
                    self.set(r, Val(None, _no_sel(b.labels), None))
        if mode == "post" and base == 31:
            self.sp += off
        elif mode != "offset" and base in self.frame:
            self.frame[base] += off
        elif mode != "offset" and base not in (29, 31):
            b = self.get(base)
            if b.exact is not None:
                self.set(base, Val((b.exact + off) & _MASK, b.labels, b.obj))

    # -- branches -----------------------------------------------------------
    def state(self):
        return dict(self.regs), dict(self.slots), dict(self.frame)

    def restore(self, saved):
        """Code only a jump reaches: start from the state saved there."""
        self.ivar_var, self.field = {}, {}
        regs, slots, frame = saved
        self.regs, self.frame = dict(regs), dict(frame)
        self.slots, self.obj_slots = {}, {}
        for k, v in slots.items():
            self.put_slot(k, v)

    def join(self, saved):
        """A branch target the walked path also reaches: add the saved slots
        and callee-saved registers (scratch ones rarely live across)."""
        regs, slots, _frame = saved
        for r, v in regs.items():
            if 19 <= r <= 28:
                cur = self.regs.get(r)
                self.regs[r] = Val(None, v.labels, None) if cur is None \
                    else _meet(cur, v)
        for k, v in slots.items():
            cur = self.slots.get(k)
            self.put_slot(k, Val(None, v.labels, None) if cur is None
                          else _meet(cur, v))

    # -- calls --------------------------------------------------------------
    def call(self, pc: int, callee: str, objc: bool):
        for r in range(7):
            small = self.swift_pair(self.get(r), self.get(r + 1))
            if small:
                for q in (r, r + 1):
                    v = self.get(q)
                    self.set(q, v._replace(labels=_cap(v.labels | small)))
        args = tuple(self.get(r) for r in range(8))
        for r in range(7):                 # a closure passed as (fn, context)
            self.link(args[r].exact, r + 1)
        if _BYTES.match(callee):           # its closures get the Data's bytes
            data = args[2].labels | args[3].labels
            if 20 in self.frame:            # mutating: the Data by address
                for off in (0, 8):
                    data |= self.slots.get(self.frame[20] + off, EMPTY).labels
            for made in self.made.values():
                if made[2] is None:
                    made[2] = _no_sel(data)
        if objc and callee in _MSGSEND:
            sels = sorted(d for k, d in args[1].labels if k == "sel")
            callee = sels[0] if sels else "?"
        # only a variadic callee reads stack arguments; elsewhere [sp, #n]
        # holds a debug build's locals
        stack = self.stack if _VARIADIC.search(callee) else frozenset()
        site = Site(pc, callee, objc, args, self.get(20), stack)
        self.sites.append(site)
        if objc and callee.startswith(_MUTATORS):
            put = set(stack)
            for v in args[2:]:
                put |= v.labels
            self.label_obj(args[0].obj, 0, _no_sel(frozenset(put)))
            args = tuple(self.get(r) for r in range(8))
        if callee in _IDENTITY:
            result = args[0]
        elif _METADATA.match(callee):            # a type, never data
            result = Val(None, frozenset([("ret", callee)]), pc)
        else:
            labels = set(stack)
            # x20 is Swift's self or context: only Swift code reads it
            swift = callee.startswith(("_$s", "sub_")) or callee == "blr"
            reads20 = swift and self.get(20) != self.context
            for v in args + ((self.get(20),) if reads20 else ()):
                labels |= v.labels
            # a local passed by address (Swift generics take values so)
            for r in tuple(range(8)) + ((20,) if reads20 else ()):
                if r in self.frame:
                    for off in (0, 8):
                        labels |= self.slots.get(self.frame[r] + off,
                                                 EMPTY).labels
            labels = _passed_on(frozenset(labels)) | {("ret", callee)}
            if DERIVE.match(callee) or (callee.startswith("sub_") and
                                        int(callee[4:], 16) in self.derived):
                labels = frozenset(lb for lb in labels
                                   if not is_input(frozenset([lb])))
            if self.returns is not None and callee.startswith("sub_"):
                labels |= self.returns(int(callee[4:], 16))
            result = Val(None, _cap(frozenset(labels)), pc)
            if _INT_INIT.match(callee) and 0 in self.frame and 8 in self.frame:
                # UInt32(x): the value by address in, the result through x8
                v = self.slots.get(self.frame[0], EMPTY)
                self.put_slot(self.frame[8], Val(v.exact, v.labels, None))
            if _URL_INIT.match(callee):
                self.fill(self.get(8), self.frame.get(8), result.labels)
            elif callee == "blr" and any(
                    k == "ret" and _METADATA.match(d)
                    for k, d in args[2].labels):
                # a value witness, initializeWithTake(to, from, type)
                self.fill(args[0], self.frame.get(0), args[1].labels)
            for r in _CLOSURE_REGS:          # a local it is given the address of
                if r in self.frame:
                    for off in (0, 8):
                        k = self.frame[r] + off
                        v = self.slots.get(k, EMPTY)
                        self.put_slot(k, v._replace(
                            labels=_cap(v.labels | result.labels)))
        for r in list(range(0, 19)) + [30]:
            if r:
                self.regs.pop(r, None)
            self.frame.pop(r, None)
            self.ivar_var.pop(r, None)
            self.field.pop(r, None)
        self.regs[0] = result
        if callee not in _IDENTITY:
            self.regs[1] = result
        self.stack = frozenset()

    # -- the pass -----------------------------------------------------------
    def run(self, words):
        m, fn = self.m, self.fn
        pending: Dict[int, tuple] = {}     # branch target -> saved state
        dead = False                       # the previous word never falls through
        for i, w in enumerate(words):
            pc = fn.start + 4 * i
            saved = pending.pop(pc, None)
            if saved is not None and dead:
                self.restore(saved)
            elif saved is not None:
                self.join(saved)
            br = a64.branch_reg(w)
            jump = a64.b_target(w, pc)
            dead = jump is not None or (br is not None and br[0] != "blr")
            target = jump if jump is not None else a64.cond_target(w, pc)
            if target is not None and pc < target < fn.end:
                old = pending.get(target)
                pending[target] = self.state() if old is None else (
                    _merged(old[0], self.regs), _merged(old[1], self.slots),
                    {**old[2], **self.frame})
            t = a64.bl_target(w, pc)
            if t is not None:
                if t in m.stubs:
                    name = m.stubs[t]
                    self.call(pc, name, name in _MSGSEND)
                elif t in m.objc_stubs:
                    self.call(pc, m.objc_stubs[t], True)
                else:
                    self.call(pc, "sub_%x" % t, False)
                continue
            if br is not None:
                if br[0] == "blr":
                    self.call(pc, "blr", False)
                elif br[0] == "ret":
                    self.returned |= _returned(self.get(0), self.get(1))
                continue
            if jump is not None:
                continue
            p = a64.adrp(w, pc)
            if p is not None:
                self.set(p[0], Val(p[1], frozenset(), None))
                continue
            a = a64.adr(w, pc)
            if a is not None:
                if a[1] in self.starts:
                    self.made.setdefault(a[1], [self.held(), None, None])
                    self.set(a[0], Val(a[1], frozenset(), None))
                else:
                    self.set(a[0], self.exact(a[1]))
                continue
            mr = a64.mov_reg(w)
            if mr is not None:
                d, s = mr
                if s == 31:                       # from sp
                    if d == 29:
                        self.fp = self.sp
                    self.set(d, EMPTY)
                    if d != 29:
                        self.frame[d] = self.sp   # a frame base (-Onone)
                elif d == 31:                     # to sp
                    if s == 29 and self.fp is not None:
                        self.sp = self.fp
                else:
                    self.set(d, self.get(s))
                    if s in self.frame:           # a local's address, copied
                        self.frame[d] = self.frame[s]
                continue
            op = a64.add_imm(w)
            sub = op is None
            if sub:
                op = a64.sub_imm(w)
            if op is not None:
                d, n, imm = op
                imm = -imm if sub else imm
                if n == 31:
                    if d == 31:
                        self.sp += imm
                    elif d == 29:
                        self.fp = self.sp + imm
                        self.set(d, EMPTY)
                    else:
                        self.set(d, EMPTY)
                        self.frame[d] = self.sp + imm
                elif n == 29 and self.fp is not None:     # a local below fp
                    self.set(d, EMPTY)
                    self.frame[d] = self.fp + imm
                elif n in self.frame:
                    base = self.frame[n] + imm
                    self.set(d, EMPTY)
                    self.frame[d] = base
                else:
                    src = self.get(n)
                    if src.exact is not None and not sub and \
                            src.exact + imm in self.starts:
                        self.made.setdefault(src.exact + imm,
                                             [self.held(), None, None])
                        self.set(d, Val(src.exact + imm, frozenset(), None))
                    else:
                        self.set(d, self.exact(src.exact + imm, src.labels)
                                 if src.exact is not None
                                 else Val(None, src.labels, src.obj))
                continue
            mw = a64.mov_wide32(w)
            if mw is not None:
                d, kind, imm, shift = mw
                if kind == "z":
                    self.set(d, self.exact(imm << shift))
                elif kind == "n":
                    self.set(d, self.exact(~(imm << shift) & 0xFFFFFFFF))
                else:
                    old = self.get(d).exact
                    self.set(d, EMPTY if old is None else self.exact(
                        ((old & ~(0xFFFF << shift)) | imm << shift) & 0xFFFFFFFF))
                continue
            mw = a64.mov_wide(w)
            if mw is not None:
                d, kind, imm, shift = mw
                if kind == "z":
                    self.set(d, self.exact(imm << shift))
                elif kind == "n":
                    self.set(d, self.exact(~(imm << shift)))
                else:
                    old = self.get(d).exact
                    self.set(d, EMPTY if old is None else self.exact(
                        (old & ~(0xFFFF << shift)) | imm << shift))
                continue
            oi = a64.orr_imm(w)
            if oi is not None:
                d, n, imm = oi
                src = Val(0, frozenset(), None) if n == 31 else self.get(n)
                self.set(d, self.exact(src.exact | imm, src.labels)
                         if src.exact is not None
                         else Val(None, src.labels, src.obj))
                continue
            mm = a64.mem64(w)
            if mm is not None:
                self.mem(*mm)
                continue
            if a64.ldr_imm64(w) is not None:      # covered by mem64
                continue
            ar = a64.add_reg(w)
            if ar is not None:
                d, n, mreg = ar
                var = self.ivar_var.get(mreg, self.ivar_var.get(n))
                if var is not None:               # self + an ivar's offset
                    self.set(d, EMPTY)
                    self.field[d] = var
                    continue
            mm = a64.mem32(w)
            if mm is not None:
                self.mem(*mm, width=4)
                continue
            if w & 0xFFE00000 == 0xCB000000 and (w >> 5) & 31 in self.frame:
                # sub xd, <copy of sp>, xm: a buffer sized at run time
                self.set(w & 31, Val(None, frozenset(), pc))
                continue
            for r in _clobbered(w):
                self.regs.pop(r, None)


def track(m, fn, entry: Labels = frozenset(), entry_regs: Iterable[int] = (),
          derived: FrozenSet[int] = frozenset(), returns=None, args=None,
          fields=None, ivars=None) -> Tuple[List[Site], list]:
    """The call sites of fn, with what each argument may hold, and the
    closures fn creates: (target address, labels its registers hold when it
    does, the context's fields if fn builds it on its stack, else None, and
    what withUnsafeBytes hands the closure in x0). A call to a function in
    derived (it hashes or encrypts) returns derived data, not input.
    returns, if given, maps a function's start to the literals it returns,
    added to a call's result. args gives registers' labels on entry (what a
    caller passes); fields, a closure's context read per field from x20;
    ivars maps (offset variable, offset) to the literals stored there."""
    from .ioscode import _words
    p = _Pass(m, fn, entry, entry_regs, derived, returns, args, fields, ivars)
    p.run(_words(m, fn.start, fn.end))
    return p.sites, p.closures


def _entry(fn):
    """Entry labels and registers for a URL handler, else nothing."""
    if not fn.name or not OPEN_URL.search(fn.name):
        return frozenset(), ()
    regs = tuple(range(2, 8)) if " -" in fn.name or " +" in fn.name \
        else _CLOSURE_REGS
    return frozenset([("entry", "openURL")]), regs


def _capture_regs(fn) -> Tuple[int, ...]:
    """Where a closure's captures arrive: a block's in x0 (the block), a
    Swift closure's in x20 (its context), while the other registers are its
    own parameters (a completion handler's data, response, error). A C
    callback or a function without a name keeps all of x0-x7 and x20."""
    name = fn.name or ""
    if "block_invoke" in name:
        return (0,)
    if "." in name and " " not in name and not name.startswith(("_", "sub_")):
        return (20,)
    return _CLOSURE_REGS


def flow(m, fns, wanted: Set[int], derived: FrozenSet[int] = frozenset(),
         found=None) -> Dict[int, List[Site]]:
    """Call sites of the wanted functions, by function start. A closure that a
    tracked function creates is tracked again (depth 4, once per creator and
    closure): with its context's fields when the creator builds the context
    on its stack, else with the labels its creator's registers hold, on the
    registers its captures arrive in. A wanted function is also tracked with
    the literals each caller passes it (one level). A call to a function of
    the binary gets the literals that function returns (one level: a helper
    building a URL), and a load from an instance variable the literals any
    function of the binary stores there (iGoat's init sets the key). found,
    the (function, refs) pairs, says which functions use which ivar."""
    from .ioscode import _words
    by_start = {f.start: f for f in fns}
    out: Dict[int, List[Site]] = {}
    seen = set()
    returned: Dict[int, Labels] = {}
    users: Dict[int, list] = {}            # ivar offset variable -> functions
    puts: Dict[int, dict] = {}             # function start -> its ivar stores
    if getattr(m, "ivars", None):
        from .ioscode import refs as _refs
        for f, r in (found or [(f, _refs(m, f)) for f in fns]):
            for v in r.ivars:
                users.setdefault(v, []).append(f)

    def ivars(var, off) -> Labels:
        out: Set[Tuple[str, str]] = set()
        for f in users.get(var, ()):
            if f.start not in puts:
                p = _Pass(m, f, frozenset(), (), derived)
                p.run(_words(m, f.start, f.end))
                puts[f.start] = p.ivar_puts
            out |= puts[f.start].get((var, off), set())
        return frozenset(out)

    def returns(start) -> Labels:
        if start not in returned:
            fn = by_start.get(start)
            if fn is None:
                returned[start] = frozenset()
            else:
                p = _Pass(m, fn, frozenset(), (), derived)
                p.run(_words(m, fn.start, fn.end))
                returned[start] = frozenset(p.returned)
        return returned[start]

    def run(fn, entry, regs, depth, args=None, fields=None, called=False):
        sites, closures = track(m, fn, entry, regs, derived, returns, args,
                                fields, ivars if users else None)
        out.setdefault(fn.start, []).extend(sites)
        if not called:                   # literals a call passes a helper
            for s in sites:
                if not s.callee.startswith("sub_"):
                    continue
                t = int(s.callee[4:], 16)
                given = {r: frozenset(lb for lb in v.labels if lb[0] == "str")
                         for r, v in enumerate(s.args)}
                given = {r: g for r, g in given.items() if g}
                if given and t in wanted and t in by_start and \
                        t != fn.start and (fn.start, t, "call") not in seen:
                    seen.add((fn.start, t, "call"))
                    run(by_start[t], frozenset(), (), depth, given,
                        called=True)
        if depth >= _CLOSURE_DEPTH:
            return
        for target, labels, ctx, given in closures:
            if target not in wanted or target not in by_start or \
                    (fn.start, target) in seen:
                continue
            if ctx is not None:
                if not given and not any(v.labels for v in ctx.values()):
                    continue
                seen.add((fn.start, target))
                run(by_start[target], frozenset(), (), depth + 1,
                    {0: given} if given else None, ctx, called)
            elif labels:
                seen.add((fn.start, target))
                run(by_start[target], labels,
                    _capture_regs(by_start[target]), depth + 1, called=called)

    for f in fns:
        if f.start in wanted:
            run(f, *_entry(f), 0)
    return out
