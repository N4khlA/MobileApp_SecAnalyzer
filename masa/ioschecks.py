"""iOS checks that judge what a call receives (stages 3 and 4).

`site_findings` reads the call sites `iosflow` recorded for one function;
`ref_findings` reads the function's references. Both yield (rule id, the
text that follows the function name in the snippet).
"""

import re
from typing import Dict, FrozenSet, Iterator, List, NamedTuple, Optional, Pattern, Tuple

from .dexcode import _CLIP_SECRET, _LOG_SECRET, _SECRET
from .iosflow import Site, is_input


class Ctx(NamedTuple):
    app: bool                       # the function is the app's own code
    imports: FrozenSet[str]         # every imported symbol of the binary
    app_selectors: FrozenSet[str]   # selectors referenced by app-code functions
    url_rule: Optional[Pattern]     # NET-001's pattern, None if absent
    owned: bool = True              # the function belongs to a known class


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
_PROTECTION_MASK = 0xF0000000                   # the protection class bits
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
    return bool(names & (SINKS | _CRYPTO_CALLS | _FLOW_SINKS)) or \
        any(c.startswith(SINK_PREFIXES + _FLOW_PREFIXES) for c in r.calls) or \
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


# an error message that names a secret ("Error reading password ...") does
# not log the secret
_ERROR_TEXT = re.compile(r"(?i)\s*(?:error|failed|failure|unable|cannot|could ?not)\b")


# the result of an encryption call (RNCryptor, CryptoKit's seal) is
# ciphertext, though in a may-analysis it keeps its input's labels
_SEALED = re.compile(r"(?i)^(?!.*decrypt).*encrypt|^_\$s9CryptoKit\w*4seal")


def _sealed(labels):
    return any(k == "ret" and _SEALED.search(d) for k, d in labels)


def _what(labels, pattern=SECRET):
    if _sealed(labels):
        return None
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
                a[3].exact & _PROTECTION_MASK == _NO_PROTECTION_OPTION:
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


# a message that reads a value *by* a literal name (a key from the defaults,
# a file or a resource) does not pass the literal on as the value
_LOOKUP = re.compile(r"(?i)forkey|contentsof|fromfile|named:|forresource|"
                     r"copymatching|keychain")


def _literal(labels):
    """The first string of 4+ characters a value carries, unless it holds input
    or was read by a literal name."""
    if is_input(labels) or any(k == "ret" and _LOOKUP.search(d) for k, d in labels):
        return None
    return next((s for s in _strs(labels) if len(s) >= 4), None)


_MASK_TEXT = re.compile(r"[*\u2022xX.#-]+")


def _password(labels):
    """A literal password, but not a mask such as "*****"."""
    text = _literal(labels)
    return None if text is None or _MASK_TEXT.fullmatch(text) else text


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
        if (ctx.app or not ctx.owned) and _password(s.args[1].labels):
            yield "SEC-009", "hardcoded password passed to CCKeyDerivationPBKDF"
    if (ctx.app or not ctx.owned) and s.objc and ":" in s.callee:
        parts = s.callee.split(":")[:-1]
        for i, part in enumerate(parts[:6]):
            if _PASSWORD_PART.search(part) and _password(s.args[2 + i].labels):
                yield "SEC-009", "hardcoded password passed to %s" % s.callee
                break


# -- input, logs and URLs -----------------------------------------------------

_LOGS = {"_NSLog", "_NSLogv", "_os_log_impl", "_os_log_error_impl",
         "_os_log_debug_impl", "_syslog", "_printf"}
_SWIFT_LOGS = ("_$s10Foundation5NSLog", "_$s2os0A4_log", "_$ss5print_",
               "_$ss10debugPrint_", "_$ss4dump_")
_WEB = {"loadHTMLString:baseURL:", "evaluateJavaScript:completionHandler:",
        "stringByEvaluatingJavaScriptFromString:", "loadRequest:"}
_SQL_C = {"_sqlite3_exec", "_sqlite3_prepare", "_sqlite3_prepare_v2",
          "_sqlite3_prepare_v3"}
_SQL_OBJC = {"executeQuery:", "executeUpdate:"}
_URL_OBJC = {"URLWithString:", "URLWithString:relativeToURL:", "requestWithURL:"}
_SWIFT_URL = "_$s10Foundation3URLV6string"
_HTTP = re.compile(r"(?i)^http://")
_FLOW_SINKS = _LOGS | _WEB | _SQL_C | _SQL_OBJC | _URL_OBJC | {"initWithString:"}
_FLOW_PREFIXES = _SWIFT_LOGS + (_SWIFT_URL,)


# what an app does with a link it never requests: the browser opens it, or its
# cookies are looked up
_OPENERS = {"openURL:", "openURL:options:completionHandler:", "canOpenURL:",
            "cookiesForURL:"}
# anything that may fetch: a function calling one is not judged
_REQUEST = re.compile(r"(?i)request|dataTask|downloadTask|uploadTask|"
                      r"contentsOf|loadHTML|initWithURL")
# calls that only build, bridge, copy or free the URL and its text
_CARRIES = re.compile(r"_objc_|_swift_|_\$s\w*Ma$|_\$s10Foundation3URLV(?!10)|"
                      r"_\$sSS|URLWithString:|string(?:ByAppending|WithFormat)")


def only_opened(text: str, sites: List[Site]) -> bool:
    """Does the function with these call sites use the URL text for nothing
    but opening it in the browser (or reading its cookies)? A call it does
    not know that gets the URL counts as a request."""
    label, opened = ("str", text), False
    done = {("ret", o) for o in _OPENERS}
    for s in sites:
        if _REQUEST.search(s.callee):
            return False
        # x20 is self, but not for a static method or an initializer
        swift = s.callee.startswith(("_$s", "sub_")) and \
            not s.callee.endswith(("FZ", "fC")) or s.callee == "blr"
        # a message has the receiver, the selector and one per colon
        vals = s.args[:2 + s.callee.count(":")] if s.objc else \
            s.args + ((s.self_,) if swift else ())
        # an opener's result still names the URL, but is not one
        if label not in s.stack and not any(
                label in v.labels and not done & v.labels for v in vals):
            continue
        if s.objc and s.callee in _OPENERS:
            opened = opened or label in s.args[2].labels
        elif s.callee == "blr":
            # a value witness: copy(to, from, type) or destroy(value, type)
            if not any(k == "ret" and d.endswith("Ma")
                       for k, d in s.args[1].labels | s.args[2].labels):
                return False
        elif not _CARRIES.match(s.callee):
            return False
    return opened


def _input_kind(labels):
    if any(k == "entry" for k, _ in labels):
        return "URL-scheme"
    return "text-field" if is_input(labels) else None


def _flow(s: Site, ctx: Ctx, sites: List[Site]):
    a = s.args
    if ctx.app and ((not s.objc and s.callee in _LOGS)
                    or s.callee.startswith(_SWIFT_LOGS)):  # an SDK's own logs aside
        # what is logged: arguments and stack, not x20 (the log functions
        # are global and never read it)
        logged = set(s.stack)
        for v in s.args:
            logged |= v.labels
        labels = frozenset(lb for lb in logged if not (
            lb[0] == "str" and _ERROR_TEXT.match(lb[1])))
        what = _what(labels, _LOG_SECRET)
        if what:
            yield "LOG-001", "%s of %s" % (s.callee.lstrip("_"), what)
    if s.objc and s.callee in _WEB:
        kind = _input_kind(a[2].labels)
        if kind:
            yield "NET-018", "%s with %s input (JavaScript on by default)" % (
                s.callee, kind)
    sql = a[1] if not s.objc and s.callee in _SQL_C else \
        a[2] if s.objc and s.callee in _SQL_OBJC else None
    if sql is not None and is_input(sql.labels):
        text = next((t for t in _strs(sql.labels) if _SQL.match(t)), None)
        yield "INP-001", "%s with input in the SQL" % s.callee.lstrip("_") + \
            ("; %s" % text[:80] if text else "")
    url = None
    if s.objc and (s.callee in _URL_OBJC or (
            s.callee == "initWithString:" and ("class", "NSURL") in a[0].labels)):
        url = a[2].labels
    elif not s.objc and s.callee.startswith(_SWIFT_URL):
        url = a[0].labels | a[1].labels
    if url:
        for text in _strs(url):
            if _HTTP.match(text) and (ctx.app or (
                    ctx.url_rule is not None and ctx.url_rule.search(text))):
                if only_opened(text, sites):
                    continue
                name = "URL(string:)" if s.callee.startswith("_$s") else s.callee
                yield "NET-001", "%s with %s" % (name, text[:120]), text
                break


def site_findings(sites: List[Site], ctx: Ctx) -> Iterator[tuple]:
    """(rule id, text) pairs; NET-001 adds the URL as a third item, its match."""
    for s in sites:
        yield from _storage(s, ctx)
        yield from _crypto(s, ctx)
        yield from _flow(s, ctx, sites)


# Realm.init, any form but Realm.Configuration's; and Realm.Configuration's encryptionKey, by its setter
# or the initializer that takes it
_REALM_OPEN = re.compile(r"_\$s10RealmSwift0A0V(?!13Config)\w*fC$")
_REALM_KEY = re.compile(r"_\$s10RealmSwift\w*13encryptionKey")
_RLM_OPEN = {"defaultRealm", "realmWithConfiguration:error:", "realmWithURL:"}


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
    if (any(_REALM_OPEN.match(c) for c in r.calls) or
            ("RLMRealm" in r.classes and r.selectors & _RLM_OPEN)) and \
            "setEncryptionKey:" not in ctx.app_selectors and \
            not any(_REALM_KEY.match(i) for i in ctx.imports):
        yield "STO-004", "Realm opened with no encryption key"
    trust_any = sorted(r.selectors & {"setAllowsAnyHTTPSCertificate:forHost:"}) + \
        sorted(c.lstrip("_") for c in r.constants if c == "_kCFStreamSSLAllowsAnyRoot")
    if trust_any:
        yield "NET-004", "%s accepts any server certificate" % trust_any[0]
    if _EVALUATE_POLICY in r.selectors and _ACCESS_CONTROL not in ctx.imports:
        yield "ATH-003", "%s with no keychain item bound to biometry" % \
            _EVALUATE_POLICY


# -- authentication -----------------------------------------------------------

_EVALUATE_POLICY = "evaluatePolicy:localizedReason:reply:"
_ACCESS_CONTROL = "_SecAccessControlCreateWithFlags"
_HANDLER = re.compile(r"(?i)didReceiveChallenge|didReceive\.completionHandler|"
                      r"willSendRequestForAuthenticationChallenge")
_TRUST_SELECTORS = {"credentialForTrust:", "initWithTrust:"}
_TRUST_CHECKS = {"_SecTrustEvaluate", "_SecTrustEvaluateWithError",
                 "_SecTrustEvaluateAsync", "_SecTrustEvaluateAsyncWithError",
                 "_SecTrustGetCertificateAtIndex", "_SecTrustCopyCertificateChain",
                 "_SecTrustCopyKey", "_SecTrustCopyPublicKey"}


_TRUST_HELPER = re.compile(r"(?i)(?:check|validat|evaluat|verif)\w*trust|"
                           r"trust\w*(?:check|valid|evaluat|verif)")   # own helper


def handler_findings(groups: Dict[str, list]) -> Iterator[Tuple[str, str, str]]:
    """(rule, function name, text) for a challenge handler, read across every
    function of that name, that trusts the server without evaluating it."""
    for name in sorted(groups):
        if not _HANDLER.search(name):
            continue
        refs = groups[name]
        calls = set().union(*(r.calls for r in refs))
        sels = set().union(*(r.selectors for r in refs))
        trusts = sels & _TRUST_SELECTORS or any(
            "NSURLCredentialC5trust" in c for c in calls)
        helper = any(_TRUST_HELPER.search(x) for x in sels)
        if trusts and not calls & _TRUST_CHECKS and not helper:
            yield ("NET-004", name,
                   "challenge handler trusts the server without SecTrustEvaluate")
