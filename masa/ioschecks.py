"""iOS checks that judge what a call receives (stages 3 and 4).

`site_findings` reads the call sites `iosflow` recorded for one function;
`ref_findings` reads the function's references. Both yield (rule id, the
text that follows the function name in the snippet).
"""

import re
from typing import FrozenSet, Iterator, List, NamedTuple, Optional, Pattern, Tuple

from .dexcode import _CLIP_SECRET, _SECRET
from .iosflow import Site, is_input


class Ctx(NamedTuple):
    app: bool                       # the function is the app's own code
    imports: FrozenSet[str]         # every imported symbol of the binary
    app_selectors: FrozenSet[str]   # selectors referenced by app-code functions
    url_rule: Optional[Pattern]     # NET-001's pattern, None if absent


SECRET = re.compile(_SECRET.pattern + r"|\bpin\b")

# -- storage ------------------------------------------------------------------

_ALWAYS = {"_kSecAttrAccessibleAlways", "_kSecAttrAccessibleAlwaysThisDeviceOnly"}
_PROTECTION_NONE = {"_NSFileProtectionNone", "_NSURLFileProtectionNone"}
_PROTECTION_WRITE = {
    "setAttributes:ofItemAtPath:error:", "createFileAtPath:contents:attributes:",
    "createDirectoryAtPath:withIntermediateDirectories:attributes:error:",
    "createDirectoryAtURL:withIntermediateDirectories:attributes:error:",
    "setResourceValue:forKey:error:", "setResourceValues:error:"}
_WRITE_OPTIONS = {"writeToFile:options:error:", "writeToURL:options:error:"}
_NO_PROTECTION_OPTION = 0x10000000              # NSDataWritingFileProtectionNone
_DEFAULTS_SET = {"setObject:forKey:", "setValue:forKey:", "setBool:forKey:",
                 "setInteger:forKey:"}
_DEFAULTS = {("ret", "standardUserDefaults"), ("class", "NSUserDefaults"),
             ("ret", "initWithSuiteName:")}
_FILE_WRITE = {"writeToFile:atomically:", "writeToFile:options:error:",
               "writeToURL:atomically:", "writeToURL:options:error:",
               "writeToFile:atomically:encoding:error:",
               "writeToURL:atomically:encoding:error:"}
_SWIFT_WRITE = ("_$s10Foundation4DataV5write2to", "_$sSS10FoundationE5write",
                "_$sSy10FoundationE5write")
_PASTE_SET = {"setString:", "setStrings:", "setItems:", "addItems:",
              "setValue:forPasteboardType:", "setData:forPasteboardType:"}
_PASTEBOARD = {("ret", "generalPasteboard"), ("class", "UIPasteboard")}
_CORE_DATA_NEW = "insertNewObjectForEntityForName:inManagedObjectContext:"
_SQLITE_OPEN = {"_sqlite3_open", "_sqlite3_open_v2", "_sqlite3_open16"}
_SQLITE_KEY = {"_sqlite3_key", "_sqlite3_key_v2"}
_SQL = re.compile(r"(?i)^\s*(?:CREATE|INSERT|SELECT|UPDATE)\b")

SINKS: FrozenSet[str] = frozenset(
    {"_SecItemAdd", "_SecItemUpdate", _CORE_DATA_NEW}
    | _PROTECTION_WRITE | _WRITE_OPTIONS | _DEFAULTS_SET | _FILE_WRITE
    | _PASTE_SET)
SINK_PREFIXES: Tuple[str, ...] = _SWIFT_WRITE
_PASSWORD_SEL = re.compile(r"(?i)password:")


_CRYPTO_CALLS = {"_CCCrypt", "_CCCryptorCreate", "_CCCryptorCreateWithMode",
                 "_CCKeyDerivationPBKDF"}


def wants(r) -> bool:
    """Does a function's reference list name something a site check reads?"""
    names = r.calls | r.selectors
    return bool(names & (SINKS | _CRYPTO_CALLS)) or \
        any(c.startswith(SINK_PREFIXES) for c in r.calls) or \
        any(_PASSWORD_SEL.search(n) for n in r.selectors)


def _strs(labels):
    return sorted(d for k, d in labels if k == "str")


def _secret_str(labels, pattern=SECRET):
    return next((s for s in _strs(labels) if pattern.search(s)), None)


def _all(site: Site):
    out = set(site.stack) | set(site.self_.labels)
    for v in site.args:
        out |= v.labels
    return frozenset(out)


def _what(labels, pattern=SECRET):
    if is_input(labels):
        return "text-field input"
    s = _secret_str(labels, pattern)
    return '"%s"' % s[:40] if s else None


def _storage(s: Site, ctx: Ctx):
    a = s.args
    if s.callee in ("_SecItemAdd", "_SecItemUpdate"):
        held = a[0].labels | (a[1].labels if s.callee == "_SecItemUpdate"
                              else frozenset())
        always = sorted(d for k, d in held if k == "const" and d in _ALWAYS)
        if always:
            yield "STO-008", "%s in %s" % (always[0].lstrip("_"),
                                           s.callee.lstrip("_"))
    if s.callee in _PROTECTION_WRITE or s.callee in _WRITE_OPTIONS:
        # set, not compared or picked from several (a library mapping one)
        classes = {d for k, d in _all(s) if k == "const"
                   and d.startswith(("_NSFileProtection", "_NSURLFileProtection"))
                   and not d.endswith("ProtectionKey")}
        if s.callee in _PROTECTION_WRITE and classes and \
                classes <= _PROTECTION_NONE:
            yield "STO-009", "NSFileProtectionNone in %s" % s.callee
        elif s.callee in _WRITE_OPTIONS and a[3].exact is not None and \
                a[3].exact & _NO_PROTECTION_OPTION:
            yield "STO-009", "NSFileProtectionNone in %s" % s.callee
    if s.objc and s.callee in _DEFAULTS_SET and a[0].labels & _DEFAULTS:
        names = _strs(a[3].labels)     # a key is one literal; more is smear
        key = names[0] if len(names) == 1 and SECRET.search(names[0]) else None
        if key:
            yield "STO-006", 'NSUserDefaults %s with key "%s"' % (s.callee, key[:40])
        elif is_input(a[2].labels):
            yield "STO-006", "NSUserDefaults %s with text-field input" % s.callee
    if (s.objc and s.callee in _FILE_WRITE) or \
            (not s.objc and s.callee.startswith(_SWIFT_WRITE)):
        what = _what(_all(s))
        if what:
            yield "STO-007", "%s of %s" % (s.callee.lstrip("_"), what)
    if s.objc and s.callee in _PASTE_SET and a[0].labels & _PASTEBOARD:
        what = _what(a[2].labels | s.stack, _CLIP_SECRET)
        if what:
            yield "PRI-004", "UIPasteboard %s with %s" % (s.callee, what)
    if ctx.app and s.objc and s.callee.startswith("set") and \
            SECRET.search(s.callee) and ("ret", _CORE_DATA_NEW) in a[0].labels:
        yield "STO-004", "Core Data object given %s (store not encrypted)" % s.callee


# -- crypto -------------------------------------------------------------------

_ALGORITHMS = {1: ("CRY-001", "kCCAlgorithmDES"), 2: ("CRY-001", "kCCAlgorithm3DES"),
               4: ("CRY-004", "kCCAlgorithmRC4")}
_ECB_OPTION = 2                                  # kCCOptionECBMode
_ECB_MODE = 1                                    # kCCModeECB
_PRF_SHA1 = 1                                    # kCCPRFHmacAlgSHA1
_PASSWORD_PART = re.compile(r"(?i)password$")


def _literal(labels):
    """The first string of 4+ characters a value carries, unless it holds input."""
    if is_input(labels):
        return None
    return next((s for s in _strs(labels) if len(s) >= 4), None)


def _cipher(s: Site):
    a = s.args
    if s.callee in ("_CCCrypt", "_CCCryptorCreate"):
        name = s.callee.lstrip("_")
        alg, key, iv, ecb = a[1], a[3], a[5], \
            a[2].exact is not None and a[2].exact & _ECB_OPTION
    elif s.callee == "_CCCryptorCreateWithMode":
        name = "CCCryptorCreateWithMode"
        alg, key, iv, ecb = a[2], a[5], a[4], a[1].exact == _ECB_MODE
    else:
        return
    if alg.exact in _ALGORITHMS:
        rid, what = _ALGORITHMS[alg.exact]
        yield rid, "%s with %s" % (name, what)
    if ecb:
        yield "CRY-005", "%s with kCCOptionECBMode" % name
    literal = _literal(key.labels)
    if literal:
        yield "CRY-008", '%s key from the literal "%s"' % (name, literal[:16])
    if _strs(iv.labels):
        yield "CRY-006", "%s IV from a literal" % name


def _crypto(s: Site, ctx: Ctx):
    yield from _cipher(s)
    if s.callee == "_CCKeyDerivationPBKDF":
        if s.args[5].exact == _PRF_SHA1:
            yield "CRY-003", "CCKeyDerivationPBKDF with HMAC-SHA1"
        if ctx.app and _literal(s.args[1].labels):
            yield "SEC-009", "hardcoded password passed to CCKeyDerivationPBKDF"
    if ctx.app and s.objc and ":" in s.callee:  # libraries mask ("*****")
        parts = s.callee.split(":")[:-1]
        for i, part in enumerate(parts[:6]):
            if _PASSWORD_PART.search(part) and _literal(s.args[2 + i].labels):
                yield "SEC-009", "hardcoded password passed to %s" % s.callee
                break


def site_findings(sites: List[Site], ctx: Ctx) -> Iterator[Tuple[str, str]]:
    for s in sites:
        yield from _storage(s, ctx)
        yield from _crypto(s, ctx)


def ref_findings(r, ctx: Ctx) -> Iterator[Tuple[str, str]]:
    if not ctx.app:
        return
    if r.calls & _SQLITE_OPEN and not ctx.imports & _SQLITE_KEY:
        sql = next((s for s in sorted(r.strings) if _SQL.match(s)), None)
        yield "STO-004", "sqlite3_open with no sqlite3_key" + \
            ("; %s" % sql[:80] if sql else "")
    if (("initWithPath:" in r.selectors and "YapDatabase" in r.classes)
            or "setObject:forKey:inCollection:" in r.selectors) and \
            "setCipherKeyBlock:" not in ctx.app_selectors:
        yield "STO-004", "YapDatabase with no cipher key"
    if r.selectors & {"databaseNamed:error:", "existingDatabaseNamed:error:"} \
            and "setEncryptionKey:" not in ctx.app_selectors:
        yield "STO-004", "Couchbase Lite database with no encryption key"
