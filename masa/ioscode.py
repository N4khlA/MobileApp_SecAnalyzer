"""Code-level checks for iOS binaries, read from the arm64 Mach-O: which
function calls or references which import, selector, class, constant or
literal, attributed to `Class -method` or a function symbol.

Mirrors dexcode.py for Android. Functions come from LC_FUNCTION_STARTS;
names from Objective-C method lists, then symbols, then the class of the
named function that calls them (a stripped Swift method behind its @objc
thunk), else `sub_<hex>`.
"""

import itertools
import re
import struct
from collections import namedtuple
from typing import List

from . import a64, ioschecks, iosflow, macho

Function = namedtuple("Function", "start end name")
Refs = namedtuple("Refs", "calls selectors classes constants strings ivars")

LIBRARY_PREFIXES = ("AF", "SD", "FIR", "GUL", "GTM", "RLM", "PF", "BF", "FB",
                    "AWS", "GPB", "MB", "YY", "Realm", "Parse", "Bolts",
                    "PodsDummy_", "Flurry", "Yap", "YDB", "CBL", "DD", "FM",
                    "RN", "GAI")

_SWIFT_CLASS = re.compile(r"_TtC+(\d+)")
_BLOCK = re.compile(r"[-+]\[([^\s(\]]+)")   # ___22-[Cls sel]_block_invoke
_ADDR_WINDOW = 4          # adrp may be up to 4 instructions before its add/ldr


def swift_class_name(objc_name: str) -> str:
    """`_TtC11iGoat_Swift7LoginVC` -> `iGoat_Swift.LoginVC`; others unchanged."""
    parts = _mangled_parts(objc_name)
    return ".".join(parts) if len(parts) >= 2 else objc_name


def _mangled_parts(name):
    m = _SWIFT_CLASS.match(name)
    if not m:
        return []
    parts, i = [], m.start(1)
    while i < len(name) and name[i].isdigit() and name[i] != "0":
        j = i
        while j < len(name) and name[j].isdigit():
            j += 1
        n = int(name[i:j])
        if j + n > len(name):
            break
        parts.append(name[j:j + n])
        i = j + n
        if name[i:i + 1] == "P":          # private discriminator P33_<hash>
            break
    return parts


def module_of(name: str):
    """The Swift module of a class name, or None for an Objective-C class."""
    parts = _mangled_parts(name)
    if parts:
        return parts[0]
    if "." in name:
        return name.split(".", 1)[0]
    return None


def is_app_class(name: str, app_module: str) -> bool:
    module = module_of(name)
    if module is not None:
        return module == app_module
    for p in LIBRARY_PREFIXES:
        if name.startswith(p):
            rest = name[len(p):]
            if len(p) > 3 or not rest or rest[0].isupper() or rest[0] == "_":
                return False
    return True


def demangle(symbol: str) -> str:
    """Module.Type.method for a simple Swift symbol; others unchanged."""
    if not symbol.startswith(("_$s", "$s")):
        return symbol
    i = symbol.index("$s") + 2
    parts = []
    while i < len(symbol) and symbol[i].isdigit() and symbol[i] != "0":
        j = i
        while j < len(symbol) and symbol[j].isdigit():
            j += 1
        n = int(symbol[i:j])
        if j + n > len(symbol):
            break
        parts.append(symbol[j:j + n])
        i = j + n
        if i < len(symbol) and symbol[i] in "CVO":
            i += 1
    return ".".join(parts) if len(parts) >= 2 else symbol


def _text(m):
    sec = m.sections.get("__TEXT,__text")
    return (sec.addr, sec.addr + sec.size) if sec else (0, 0)


def _words(m, start, end):
    raw = m.read(start, end - start)
    return struct.unpack("<%dI" % (len(raw) // 4), raw[:len(raw) // 4 * 4])


def functions(m) -> List[Function]:
    lo, hi = _text(m)
    starts = [a for a in m.function_starts if lo <= a < hi]
    if lo and (not starts or starts[0] != lo):
        starts.insert(0, lo)
    names = {}
    for cls in m.classes:
        cname = swift_class_name(cls.name)
        for sel, imp, is_class in cls.methods:
            names.setdefault(imp, "%s %s%s" % (cname, "+" if is_class else "-",
                                               sel))
    for addr, sym in m.symbols.items():
        if lo <= addr < hi:
            names.setdefault(addr, demangle(sym))
    fns = [Function(s, starts[k + 1] if k + 1 < len(starts) else hi,
                    names.get(s)) for k, s in enumerate(starts)]
    _attribute_callees(m, fns)
    return [f if f.name else f._replace(name="sub_%x" % f.start) for f in fns]


def _owner(name):
    """The class part of a function name, or None."""
    if not name:
        return None
    block = _BLOCK.search(name)
    if block:
        return block.group(1)
    if " " in name:
        return name.split(" ", 1)[0]
    if name.count(".") >= 2:
        return name.rsplit(".", 1)[0]
    if name.count(".") == 1:
        return name
    return None


_ATTRIBUTION_DEPTH = 8  # closures nest: method, closure, closure of closure…
_THUNK_WORDS = 4      # a named function this short that ends in a `b` and
                      # makes no call only forwards to another


def _attribute_callees(m, fns):
    """Name each unnamed function: first the target of an `@objc` thunk takes
    the thunk's own name; then a function reached by `bl`, `b`, `adr` or
    `adrp`+`add` (a closure) takes the class of its named callers, when they agree; repeat so
    a helper of a helper is reached too."""
    index = {f.start: k for k, f in enumerate(fns)}
    callees, thunk_of = {}, {}
    m._closure_edges = {}                 # creator start -> closure starts
    m._jump_edges = {}                    # function start -> tail-jump targets
    m._call_edges = {}                    # function start -> bl targets
    for k, f in enumerate(fns):
        targets, adrs, bs, calls, bls = set(), [], [], False, set()
        pages = {}                                  # reg -> page from adrp
        words = _words(m, f.start, f.end)
        for i, w in enumerate(words):
            pc = f.start + 4 * i
            t = a64.bl_target(w, pc)
            calls = calls or t is not None
            if t is not None and t in index:
                bls.add(t)
            if t is None:
                t = a64.b_target(w, pc)
                if t is not None:
                    bs.append(t)
            if t is None:
                a = a64.adr(w, pc)
                if a is not None:
                    t = a[1]
                    adrs.append(t)
            if t is None:
                p = a64.adrp(w, pc)
                if p is not None:
                    pages[p[0]] = p[1]
                    continue
                op = a64.add_imm(w)
                if op is not None and op[1] in pages:
                    t = pages[op[1]] + op[2]
                    if t in index:
                        adrs.append(t)
            if t in index and t != f.start:
                targets.add(index[t])
        callees[k] = targets
        made = {a for a in adrs if a in index and a != f.start}
        if made:
            m._closure_edges[f.start] = made
        jumps = {b for b in bs if b in index and not f.start <= b < f.end}
        if jumps:
            m._jump_edges[f.start] = jumps
        if bls:
            m._call_edges[f.start] = bls
        if f.name and len(words) <= _THUNK_WORDS and bs and not calls:
            for t in [a for a in adrs if a in index] or \
                    [b for b in bs if b in index]:
                if t != f.start:
                    thunk_of.setdefault(index[t], set()).add(f.name)
                break
    for t, names in thunk_of.items():
        if len(names) == 1 and fns[t].name is None:
            fns[t] = fns[t]._replace(name=next(iter(names)))
    for _ in range(_ATTRIBUTION_DEPTH):
        owners = {}
        for k, targets in callees.items():
            owner = _owner(fns[k].name)
            if owner is None:
                continue
            for t in targets:
                if fns[t].name is None:
                    owners.setdefault(t, set()).add(owner)
        changed = False
        for t, os_ in owners.items():
            if len(os_) == 1:
                fns[t] = fns[t]._replace(
                    name="%s sub_%x" % (next(iter(os_)), fns[t].start))
                changed = True
        if not changed:
            break


def _cstring_starts(m):
    cache = getattr(m, "_cstring_starts", None)
    if cache is None:
        cache = {}
        for key, sec in m.sections.items():
            if key.endswith(",__cstring"):
                data, pos = m.read(sec.addr, sec.size), 0
                for part in data.split(b"\0"):
                    if part:
                        cache[sec.addr + pos] = part.decode("utf-8", "replace")
                    pos += len(part) + 1
        m._cstring_starts = cache
    return cache


def refs(m, fn: Function) -> Refs:
    calls, selectors, classes, constants, strings, ivars = set(), set(), \
        set(), set(), set(), set()
    ivar_vars = getattr(m, "ivars", {})
    cstrs = _cstring_starts(m)
    pages = {}                                  # reg -> (page, index)

    def address(a):
        if a in m.selrefs:
            selectors.add(m.selrefs[a])
        elif a in m.classrefs:
            classes.add(m.classrefs[a])
        elif a in m.got:
            constants.add(m.got[a])
        elif a in m.cfstrings:
            strings.add(m.cfstrings[a])
        elif a in cstrs:
            strings.add(cstrs[a])
        elif a + 0x20 in cstrs:                 # Swift literal: address - 32
            strings.add(cstrs[a + 0x20])
        elif a in ivar_vars:
            ivars.add(a)

    for i, w in enumerate(_words(m, fn.start, fn.end)):
        pc = fn.start + 4 * i
        t = a64.bl_target(w, pc)
        if t is not None:
            if t in m.stubs:
                calls.add(m.stubs[t])
            elif t in m.objc_stubs:
                selectors.add(m.objc_stubs[t])
            continue
        p = a64.adrp(w, pc)
        if p is not None:
            pages[p[0]] = (p[1], i)
            continue
        a = a64.adr(w, pc)
        if a is not None:
            address(a[1])
            pages.pop(a[0], None)
            continue
        op = a64.add_imm(w) or a64.ldr_imm64(w)
        if op is not None:
            dst, src, imm = op
            base = pages.get(src)
            if base is not None and i - base[1] <= _ADDR_WINDOW:
                address(base[0] + imm)
            pages.pop(dst, None)               # dst now holds something else
    return Refs(calls, selectors, classes, constants, strings, ivars)


# -- checks -------------------------------------------------------------------

CALL_RULES = {"CRY-002", "CRY-003", "STO-008", "STO-009", "NET-020",
              "STO-004", "STO-006", "STO-007", "PRI-004",
              "CRY-001", "CRY-004", "CRY-005", "CRY-006", "CRY-008",
              "LOG-001", "NET-018", "INP-001", "ATH-003", "NET-004"}

def _hash_call(calls, c_name, swift_mark):
    """The one-shot or streaming CommonCrypto call, or CryptoKit's."""
    names = {c_name} | {c_name + s for s in ("_Init", "_Update", "_Final")}
    for c in sorted(calls):
        if c in names or swift_mark in c:
            return c
    return None


def _checks(r):
    """(rule id, what the snippet names) for one function's references."""
    md5 = _hash_call(r.calls, "_CC_MD5", "8InsecureO3MD5V")
    if md5:
        yield "CRY-002", md5.lstrip("_") if md5.startswith("_CC_") \
            else "Insecure.MD5"
    sha1 = _hash_call(r.calls, "_CC_SHA1", "8InsecureO4SHA1V")
    if sha1:
        yield "CRY-003", sha1.lstrip("_") if sha1.startswith("_CC_") \
            else "Insecure.SHA1"
    if "UIWebView" in r.classes:
        yield "NET-020", "UIWebView"


def _is_app(name, app_module):
    owner = _owner(name)
    return owner is not None and is_app_class(owner, app_module)


def _url_rule(rules):
    rule = rules.get("NET-001")
    try:
        return re.compile(rule.pattern) if rule is not None and rule.pattern \
            else None
    except re.error:
        return None


def _wanted(m, found):
    """Functions worth tracking: those whose references name a sink, and the
    functions that create them as closures (four levels up)."""
    wanted = {fn.start for fn, r in found if ioschecks.wants(r)}
    edges = getattr(m, "_closure_edges", {})
    for _ in range(4):
        more = {c for c, made in edges.items() if made & wanted} - wanted
        if not more:
            break
        wanted |= more
    return wanted


def _derived(m, found):
    """Functions that hash, derive a key or encrypt: they call such an
    import, or reach a function that does through the closures they create,
    their tail jumps, and the calls a closure makes (up to four steps, as
    Swift's pbkdf2 -> closure thunk -> helper -> withUnsafeBytes closure).
    A function's own calls are not followed, so a method that merely calls
    a hashing helper somewhere is not one."""
    out = {fn.start for fn, r in found
           if any(iosflow.DERIVE.match(c) for c in r.calls)}
    closures = set().union(*m._closure_edges.values()) if m._closure_edges \
        else set()
    edges = {}
    for table in (m._closure_edges, m._jump_edges):
        for s, t in table.items():
            edges.setdefault(s, set()).update(t)
    for s, t in m._call_edges.items():
        if s in closures:
            edges.setdefault(s, set()).update(t)
    for _ in range(4):
        more = {s for s, t in edges.items() if t & out} - out
        if not more:
            break
        out |= more
    return frozenset(out)


def analyze(data, filename, rules, app_module, opened=None):
    """Findings and positive-practice evidence from one Mach-O. Returns
    (findings, evidence_keys, analysed); analysed is False when the binary
    is not an arm64 Mach-O, is encrypted, has no function starts or does not
    parse. opened, a set, gets the http:// literals that every function using
    them only opens in the browser."""
    from .ipa import EVIDENCE
    from .models import Finding
    try:
        m = macho.parse(data)
        if m is None or m.encrypted or "__TEXT,__text" not in m.sections \
                or not m.function_starts:
            return [], set(), False
        fns = functions(m)
        found = [(fn, refs(m, fn)) for fn in fns]
        app = {fn.start: _is_app(fn.name, app_module) for fn in fns}
        ctx = ioschecks.Ctx(
            False, frozenset(m.stubs.values()) | frozenset(m.got.values()),
            frozenset(s for fn, r in found if app[fn.start]
                      for s in r.selectors),
            _url_rule(rules))
        sites = iosflow.flow(m, fns, _wanted(m, found), _derived(m, found),
                             found)
    except (ValueError, MemoryError, RecursionError):
        return [], set(), False
    if opened is not None:
        users = {}
        for fn, r in found:
            for s in r.strings:
                if s.lower().startswith("http://"):
                    users.setdefault(s, []).append(sites.get(fn.start, []))
        opened |= {s for s, used in users.items()
                   if all(ioschecks.only_opened(s, one) for one in used)}
    findings, seen = [], set()
    for fn, r in found:
        fctx = ctx._replace(app=app[fn.start],
                            owned=_owner(fn.name) is not None)
        for item in itertools.chain(
                _checks(r), ioschecks.ref_findings(r, fctx),
                ioschecks.site_findings(sites.get(fn.start, []), fctx)):
            rid, text = item[:2]
            if rid not in rules or (rid, fn.start) in seen:
                continue
            seen.add((rid, fn.start))
            findings.append(Finding(
                rules[rid], file=filename, snippet="%s: %s" % (fn.name, text),
                match=item[2] if len(item) > 2 else text,
                evidence_type="binary", extra={"method": fn.name}))
    groups = {}
    for fn, r in found:
        if fn.name:
            groups.setdefault(fn.name, []).append(r)
    for rid, name, text in ioschecks.handler_findings(groups):
        if rid in rules:
            findings.append(Finding(
                rules[rid], file=filename, snippet="%s: %s" % (name, text),
                match=text, evidence_type="binary", extra={"method": name}))
    keys = set()
    root = re.compile(EVIDENCE["root_detection"])
    app_classes = [c for c in m.classes if is_app_class(c.name, app_module)]
    for c in app_classes:
        if root.search(c.name) or any(sel and root.search(sel)
                                      for sel, _imp, _cm in c.methods):
            keys.add("root_detection")
    for fn, r in found:
        owner = _owner(fn.name)
        if owner is None or not is_app_class(owner, app_module):
            continue
        if any(root.search(s) for s in r.selectors | r.strings):
            keys.add("root_detection")
    short = [c for c in app_classes
             if len(swift_class_name(c.name).rsplit(".", 1)[-1]) <= 2]
    if len(short) >= 3:
        keys.add("obfuscation")
    return findings, keys, True
