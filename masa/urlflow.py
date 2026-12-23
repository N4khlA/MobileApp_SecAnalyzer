"""Where the http:// URLs in a dex end up.

A URL in the string table says little: many are homepages the app opens in
the browser, identifiers it compares, or library constants nobody reads.
not_requested() names the URLs whose every use is one of those. Anything it
does not recognise counts as a possible request, so the finding stays."""

import struct

from .dex import _uleb128
from .dexcode import _STATIC_INVOKES, _WRITES_A4, _WRITES_AA, Dex, _blocks, _invoke_regs, _probe

_STR = "Ljava/lang/String;"
_URI = "Landroid/net/Uri;"
_INTENT = "Landroid/content/Intent;"
_VIEW = "android.intent.action.VIEW"

_URL, _PARSED = "url", "uri"          # what a register holds
_RESULT = -1                          # pseudo register: the last call's result
_COMPARE = {"equals", "equalsIgnoreCase", "startsWith", "endsWith",
            "contains", "indexOf", "compareTo", "hashCode", "length",
            "isEmpty"}
_SAME_URL = {"concat", "toString", "trim", "intern"}
_XML = {"Landroid/util/AttributeSet;", "Lorg/xmlpull/v1/XmlPullParser;",
        "Lorg/xmlpull/v1/XmlSerializer;",
        "Landroid/content/res/XmlResourceParser;"}
_MAX_DEPTH = 3                        # helper calls followed


def _harmless_call(ref, at, kind):
    """What a call does with the URL held by its argument number at (the
    receiver is number 0 of an instance call): None for anything that may
    request or keep it, else the kind of its result ("" for no URL)."""
    cls, name, _shorty, _ret = ref
    if cls == "Lkotlin/jvm/internal/Intrinsics;":
        return ""
    if cls == "Landroidx/browser/customtabs/CustomTabsIntent;" and \
            name == "launchUrl":
        return ""
    if kind == _PARSED:
        return None
    if cls == _STR and name in _COMPARE:
        return ""
    if cls == _STR and name in _SAME_URL:
        return _URL
    if cls.startswith("Lkotlin/text/StringsKt") and \
            name.split("$")[0] in _COMPARE:
        return ""
    if cls.startswith("Ljava/util/") and name in ("contains", "containsKey"):
        return ""
    if cls in _XML and at == 1:       # the namespace
        return ""
    if cls == "Landroid/util/Log;" or name == "<init>" and \
            cls.endswith(("Exception;", "Error;")):
        return ""
    if cls == _URI and name == "parse":
        return _PARSED
    if cls == "Landroidx/compose/ui/platform/UriHandler;" and \
            name == "openUri":
        return ""
    return None


class _Method:
    """One method's code, with the successors of each instruction."""

    def __init__(self, dex, code):
        self.n_regs, self.n_ins, self.ins = dex.insns(code)
        handlers = dex.handlers(code)
        self.pcs, self.next = [], {}
        for _start, body, succ in _blocks(self.ins, handlers):
            self.pcs += body
            for pc, after in zip(body, body[1:]):
                self.next[pc] = [after]
            self.next[body[-1]] = list(succ)
        for addr, ranges in handlers.items():
            for pc in self.pcs:
                if any(a <= pc < b for a, b in ranges):
                    self.next[pc].append(addr)

    def loads(self, dex):
        """(pc, register, string index) of every const-string."""
        for pc in self.pcs:
            op = self.ins[pc] & 0xff
            if op in (0x1a, 0x1b):
                yield pc, self.ins[pc] >> 8, self.ins[pc + 1] | (
                    self.ins[pc + 2] << 16 if op == 0x1b else 0)


class _Flow:
    def __init__(self, dex):
        self.dex = dex
        self._code = None             # method index -> code offset

    def _opens_browser(self, method, pc, regs, ref):
        """The call at pc gives a Uri to an Intent that only a browser (or
        another app) gets: its action is VIEW and nothing in the method
        names the app's own class for it."""
        dex, ins = self.dex, method.ins
        loads = [(at, reg, dex.string(i)) for at, reg, i in method.loads(dex)]
        if ref[1] == "<init>":        # new Intent(action, uri)
            if len(regs) != 3:
                return False
            action = [s for at, reg, s in loads if at < pc and reg == regs[1]]
            if not action or action[-1] != _VIEW:
                return False
        elif ref[1] not in ("setData", "setDataAndNormalize"):
            return False
        for at in method.pcs:
            op = ins[at] & 0xff
            if not (0x6e <= op <= 0x78 and op != 0x73):
                continue
            cls, name, _shorty, _ret = dex.method(ins[at + 1])
            if cls != _INTENT:
                continue
            if name.startswith("setClass") or name == "setComponent":
                return False
            if name == "<init>" and ref[1] != "<init>":
                r = _invoke_regs(ins[at], ins, at)
                action = [s for a, reg, s in loads
                          if a < at and len(r) == 2 and reg == r[1]]
                if not action or action[-1] != _VIEW:
                    return False
        # an Intent from elsewhere may have any action
        return ref[1] == "<init>" or any(s == _VIEW for _a, _r, s in loads)

    def _helper(self, index, at, kind, depth):
        """The same question for a static or private method of this dex."""
        if depth >= _MAX_DEPTH:
            return False
        if self._code is None:
            self._code = {m: code for _c, m, _a, code in self.dex.methods()}
        code = self._code.get(index)
        if code is None:
            return False
        method = _Method(self.dex, code)
        reg = method.n_regs - method.n_ins + at
        return self.harmless(method, 0, reg, kind, depth + 1)

    def harmless(self, method, start, reg, kind=_URL, depth=0):
        """True if nothing the URL in reg reaches, from start on, can
        request or keep it."""
        todo, seen = [(start, frozenset({(reg, kind)}))], set()
        while todo:
            state = todo.pop()
            if state in seen:
                continue
            seen.add(state)
            pc, held = state
            after = self._step(method, pc, dict(held), depth)
            if after is None:
                return False
            if after:
                out = frozenset(after.items())
                todo += [(n, out) for n in method.next[pc]]
        return True

    def _step(self, method, pc, held, depth):
        """The registers holding the URL after one instruction, None when
        it goes somewhere unknown."""
        ins = method.ins
        w = ins[pc]
        op, a4, b4, aa = w & 0xff, (w >> 8) & 0xf, w >> 12, w >> 8
        result = held.pop(_RESULT, None)
        if 0x01 <= op <= 0x09:                        # move
            dst, src = (a4, b4) if op in (1, 4, 7) else \
                (aa, ins[pc + 1]) if op in (2, 5, 8) else \
                (ins[pc + 1], ins[pc + 2])
            held.pop(dst, None) if src not in held else \
                held.update({dst: held[src]})
        elif 0x0a <= op <= 0x0c:                      # move-result
            held.pop(aa, None)
            if result:
                held[aa] = result
        elif 0x6e <= op <= 0x78 and op != 0x73:       # invoke
            return self._invoke(method, pc, held, depth)
        elif op in (0x24, 0x25) or 0xfa <= op <= 0xfd:
            return None                # into an array, or a dynamic call
        elif op in (0x11, 0x4d, 0x69) and aa in held or \
                op == 0x5b and a4 in held:
            return None                # returned, or stored
        elif op in _WRITES_A4 or op in (0x12, 0x23) or 0x52 <= op <= 0x58:
            held.pop(a4, None)
        elif op in _WRITES_AA or 0x13 <= op <= 0x1c or op == 0x22 or \
                0x60 <= op <= 0x66:
            held.pop(aa, None)
        return held

    def _invoke(self, method, pc, held, depth):
        ins = method.ins
        regs = _invoke_regs(ins[pc], ins, pc)
        ref = self.dex.method(ins[pc + 1])
        op = ins[pc] & 0xff
        for at, reg in enumerate(regs):
            kind = held.get(reg)
            if kind is None:
                continue
            result = _harmless_call(ref, at, kind)
            if result is None and kind == _PARSED and ref[0] == _INTENT and \
                    self._opens_browser(method, pc, regs, ref):
                result = ""
            if result is None and op in _STATIC_INVOKES | {0x70, 0x76} and \
                    self._helper(ins[pc + 1], at, kind, depth):
                result = ""
            if result is None:
                return None
            if result:
                held[_RESULT] = result
        return held


def _constants(dex, wanted):
    """{string index: {field name}} for the static fields that start out as
    one of the wanted strings."""
    d, out = dex.data, {}
    for c in range(dex.n_class):
        data_off, values = struct.unpack_from("<2I", d,
                                              dex.class_off + 32 * c + 24)
        if not (data_off and values):
            continue
        pos, sizes = data_off, []
        for _ in range(4):
            n, pos = _uleb128(d, pos)
            sizes.append(n)
        fields, idx = [], 0
        for _ in range(sizes[0]):
            diff, pos = _uleb128(d, pos)
            _acc, pos = _uleb128(d, pos)
            idx += diff
            fields.append(idx)
        count, pos = _uleb128(d, values)
        for f in fields[:count]:
            head = d[pos]
            typ, size = head & 0x1f, (head >> 5) + 1
            pos += 1
            if typ in (0x1c, 0x1d):    # array, annotation: not a plain value
                break
            if typ in (0x1e, 0x1f):    # null, boolean: no bytes follow
                continue
            if typ == 0x17:
                i = int.from_bytes(d[pos:pos + size], "little")
                if i in wanted:
                    out.setdefault(i, set()).add(dex.field(f)[1])
            pos += size
    return out


def _read_fields(dex, names):
    """The names, of those given, that some code reads a static field by."""
    ids = {}
    for f in range(dex.n_field):
        name = dex.field(f)[1]
        if name in names:
            ids[f] = name
    out = set()
    for method in _methods(dex, ids):
        for pc in method.pcs:
            if method.ins[pc] & 0xff == 0x62:        # sget-object
                out.add(ids.get(method.ins[pc + 1]))
    return out - {None}


def _methods(dex, indices):
    """The methods whose code holds one of these string or field indices (or
    a number that looks like one)."""
    if not indices:
        return
    # a const-string/jumbo index past 0xffff shows its low unit first
    probe = _probe({i & 0xffff for i in indices})
    for _cls, _m, _acc, code in dex.methods():
        try:
            n = struct.unpack_from("<I", dex.data, code + 12)[0]
            if probe.search(dex.data, code + 16, code + 16 + 2 * n):
                yield _Method(dex, code)
        except (IndexError, struct.error, ValueError):
            continue                  # truncated or odd method


def not_requested(data, urls, others=()):
    """Which of urls (strings of the dex file data) the code only compares,
    opens in the browser, logs or keeps in a constant nothing reads. others:
    the app's other dex files, which may read that constant. A URL found in
    neither code nor constants (an annotation's value) is not one."""
    try:
        dex = Dex(data)
        wanted = {i for i in range(dex.n_str) if dex.string(i) in urls}
        flow, seen, kept = _Flow(dex), set(), set()
        for method in _methods(dex, wanted):
            for pc, reg, i in method.loads(dex):
                if i in wanted and i not in kept:
                    seen.add(i)
                    if not flow.harmless(method, method.next[pc][0], reg):
                        kept.add(i)
        constants = _constants(dex, wanted - kept)
        names = set().union(*constants.values())
        read = _read_fields(dex, names)
        for other in others if names - read else ():
            read |= _read_fields(Dex(other), names)
    except (IndexError, struct.error, ValueError):
        return set()                  # damaged file: drop nothing
    kept |= {i for i, fields in constants.items() if fields & read}
    return {dex.string(i) for i in (seen | set(constants)) - kept}
