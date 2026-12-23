"""Dalvik bytecode reader and per-method value tracking (no decompiler).

The string-table scan in masa.dex can see that "AES" or "setJavaScriptEnabled"
exists somewhere in an app. This module decodes each method's instructions and
follows literals, fields and call results through registers, so a check can
ask what actually reaches a call: a literal key, an all-zero IV, a password
field passed to Log.d. Only methods that call one of the checked APIs are
decoded, which keeps a large dex to a few seconds.
"""

import bisect
import re
import struct
import sys
from array import array

from . import scanner
from .dex import MAGIC, _uleb128
from .models import Finding

# instruction size in 16-bit units, by opcode (first digit of its format)
_UNITS = [1] * 256
for _lo, _hi, _n in ((0x02, 0x02, 2), (0x03, 0x03, 3), (0x05, 0x05, 2),
                     (0x06, 0x06, 3), (0x08, 0x08, 2), (0x09, 0x09, 3),
                     (0x13, 0x13, 2), (0x14, 0x14, 3), (0x15, 0x16, 2),
                     (0x17, 0x17, 3), (0x18, 0x18, 5), (0x19, 0x1a, 2),
                     (0x1b, 0x1b, 3), (0x1c, 0x1c, 2), (0x1f, 0x20, 2),
                     (0x22, 0x23, 2), (0x24, 0x26, 3), (0x29, 0x29, 2),
                     (0x2a, 0x2c, 3), (0x2d, 0x3d, 2), (0x44, 0x6d, 2),
                     (0x6e, 0x72, 3), (0x74, 0x78, 3), (0x90, 0xaf, 2),
                     (0xd0, 0xe2, 2), (0xfa, 0xfb, 4), (0xfc, 0xfd, 3),
                     (0xfe, 0xff, 2)):
    for _op in range(_lo, _hi + 1):
        _UNITS[_op] = _n

# opcodes that only write a primitive into vA (A = 4 bits) or vAA (8 bits)
_WRITES_A4 = set(range(0x7b, 0x90)) | set(range(0xb0, 0xd8)) | {0x20, 0x21}
_WRITES_AA = (set(range(0x2d, 0x32)) | set(range(0x44, 0x4b)) |
              set(range(0x90, 0xb0)) | set(range(0xd8, 0xe3)) |
              {0x0d, 0x1c, 0xfe, 0xff, 0x16, 0x17, 0x18, 0x19})
_STATIC_INVOKES = {0x71, 0x77}


class Arr:
    """A new-array; const until code we cannot follow may have written it."""

    def __init__(self, data=None):
        self.data = data          # fill-array-data bytes, None = all zeros
        self.const = True


class Builder:
    """A StringBuilder/StringBuffer: the parts appended so far."""

    def __init__(self):
        self.parts = []


class Str(str):
    pass


class Const(int):
    pass


class Field(tuple):           # (class descriptor, name, static)
    pass


class Ret(tuple):             # (class descriptor, method name, recv, args)
    pass


class Concat(tuple):          # parts of a built string
    pass


class Param(int):             # the method's own parameter number k
    pass


class Type(str):              # a class constant (const-class)
    pass


class Obj(tuple):             # new X() of a class whose toString() reads
    pass                      # a secret field: (class descriptor, field)


class NewIntent:
    """A new Intent; target is the class of new Intent(ctx, X.class)."""

    def __init__(self):
        self.target = None


class Source(str):            # data an exported component was sent
    pass


class Phi(tuple):             # one of several values, by path
    pass


_BUILDERS = {"Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;"}
_SECRET = re.compile(r"(?i)pass(?:word|wd|phrase|code)|pwd|secret|"
                     r"token(?!iz)|api_?key|credential")
# logs: credentials only; session, push and media tokens are routinely logged
_LOG_SECRET = re.compile(r"(?i)pass(?:word|wd|phrase)|pwd|secret|api_?key|"
                         r"private_?key|(?:access|auth|refresh)_?token|"
                         r"\bjwt\b|bearer")
_CLIP_SECRET = re.compile(r"(?i)pass(?:word|wd|code)|\bpin\b|\botp\b|token|secret|"
                          r"\bcard\b|\bcc\b|cvv|iban|seed|mnemonic|private.?key")
_CRED_METHOD = re.compile(r"(?i)cred|passw|login|account")
# a literal label for a credential, right before the text the user typed
_TYPED_SECRET = re.compile(r"(?i)\b(?:password|passwd|passcode|pin|otp)\b\W*$")
_LOG = {"d", "v", "i", "w", "e", "wtf"}
_DB = "Landroid/database/sqlite/SQLiteDatabase;"
_DB_OPEN = {"getWritableDatabase", "getReadableDatabase",
            "openOrCreateDatabase", "openDatabase", "create"}
_IV = {"Ljavax/crypto/spec/IvParameterSpec;",
       "Ljavax/crypto/spec/GCMParameterSpec;"}
_KEY = "Ljavax/crypto/spec/SecretKeySpec;"
_FILE = "Ljava/io/File;"
_FILTER = "Landroid/content/IntentFilter;"
_INTENT = "Landroid/content/Intent;"
_WINDOW = "Landroid/view/Window;"
_FLAG_SECURE = 0x2000
_EXPLICIT = {"setPackage", "setComponent", "setClass", "setClassName",
             "setSelector"}
_LAUNCH = {"startActivity", "startActivityForResult", "startService",
           "startForegroundService", "sendBroadcast", "bindService"}
_SQL = {"rawQuery", "execSQL"}
_SQL_WHERE = {"query", "queryWithFactory", "update", "delete"}
# ContentProvider methods: shorty -> the parameters that are raw SQL from
# the caller (projection, selection, sortOrder; never selectionArgs)
_PROVIDER = {("query", "LLLLLL"): (1, 2, 4), ("update", "ILLLL"): (2,),
             ("delete", "ILLL"): (1,),
             # the caller's URI is the file path these open
             ("openFile", "LLL"): (0,), ("openAssetFile", "LLL"): (0,),
             ("openTypedAssetFile", "LLLL"): (0,)}
_NESTED = {"getParcelableExtra", "getParcelable", "parseUri"}
# entry points whose Intent parameter comes from the sender: name -> index
_ENTRY = {"onReceive": 1, "onNewIntent": 0, "onStartCommand": 0,
          "onBind": 0, "onRebind": 0, "onHandleIntent": 0}
_WEB_FILE = {"setAllowFileAccess": "NET-012", "setAllowContentAccess": "NET-012",
             "setAllowFileAccessFromFileURLs": "NET-013",
             "setAllowUniversalAccessFromFileURLs": "NET-013"}
# what a picker answers: onActivityResult(request, result, Intent), or the
# Activity Result API's onActivityResult(result)
_RESULT = {"VIIL": 2, "VL": 0}
# asking in a way any app can answer; ACTION_OPEN_DOCUMENT is the system's
_ASKS = {"android.intent.action.PICK", "android.intent.action.GET_CONTENT"}
_ASK_CONTRACTS = {
    "Landroidx/activity/result/contract/ActivityResultContracts$GetContent;",
    "Landroidx/activity/result/contract/ActivityResultContracts$"
    "GetMultipleContents;"}
_SHARED_DIRS = {"getExternalCacheDir", "getExternalCacheDirs",
                "getExternalFilesDir", "getExternalFilesDirs",
                "getExternalMediaDirs", "getExternalStorageDirectory",
                "getExternalStoragePublicDirectory"}
_URI_CHECKS = {"getScheme", "getAuthority", "getHost", "getCanonicalPath",
               "getCanonicalFile"}
_FRAMEWORK_BIOMETRIC = "Landroid/hardware/biometrics/BiometricPrompt;"
_BIOMETRIC = {"Landroidx/biometric/BiometricPrompt;": "VL",       # no CryptoObject
              _FRAMEWORK_BIOMETRIC: "VLLL"}
_SINK_NAMES = (_LOG | _DB_OPEN | _LAUNCH | _SQL | _SQL_WHERE | set(_WEB_FILE) |
               {"putString", "setJavaScriptEnabled", "<init>", "loadUrl",
                "proceed", "setWebContentsDebuggingEnabled",
                "getInstance", "authenticate", "createPackageContext",
                "loadClass", "charAt", "newPlainText", "newHtmlText",
                "registerReceiver", "addAction", "put", "setReadable",
                "setWritable", "putExtra", "setPackage", "setComponent",
                "setClass", "setClassName", "setSelector", "setResult",
                "addFlags", "setFlags", "openInputStream",
                "openFileDescriptor"})


def _short(desc):
    """'Lcom/x/DoLogin;' -> 'DoLogin'."""
    return desc.rstrip(";").rsplit("/", 1)[-1]


def describe(v, depth=0):
    """Human-readable rendering of a tracked value, for evidence snippets."""
    if depth > 4:
        return "…"
    if isinstance(v, Source):
        return str(v)
    if isinstance(v, Phi):
        return " | ".join(describe(x, depth + 1) for x in v
                          if x is not None) or "?"
    if isinstance(v, Str):
        return '"%s"' % (v if len(v) <= 40 else v[:37] + "...")
    if isinstance(v, Param):
        return "parameter %d" % (int(v) + 1)
    if isinstance(v, Const):
        return str(int(v))
    if isinstance(v, Field):
        return "field %s.%s" % (_short(v[0]), v[1])
    if isinstance(v, Arr):
        if not v.const:
            return "byte[]"
        return "constant byte[]" if v.data and any(v.data) else \
            "all-zero byte[]"
    if isinstance(v, (Concat, Builder)):
        v = v.parts if isinstance(v, Builder) else v
        return " + ".join(describe(p, depth + 1) for p in v) or '""'
    if isinstance(v, Ret):
        recv = describe(v[2], depth + 1) + "." if v[2] is not None else \
            _short(v[0]) + "."
        return "%s%s(%s)" % (recv, v[1], ", ".join(
            describe(a, depth + 1) for a in v[3]))
    return "?"


def _find(v, pred, depth=0, stop=None):
    """First sub-value of v (call receivers/arguments, string parts) for
    which pred holds, else None; calls matching stop are not looked into."""
    if depth > 8 or v is None:
        return None
    if pred(v):
        return v
    if isinstance(v, Phi):
        for sub in v:
            hit = _find(sub, pred, depth + 1, stop)
            if hit is not None:
                return hit
    elif isinstance(v, Ret):
        if stop is not None and stop.search(v[1]):
            return None
        for sub in (v[2],) + v[3]:
            hit = _find(sub, pred, depth + 1, stop)
            if hit is not None:
                return hit
    elif isinstance(v, (Concat, Builder)):
        for sub in (v.parts if isinstance(v, Builder) else v):
            hit = _find(sub, pred, depth + 1, stop)
            if hit is not None:
                return hit
    return None


# shortcut: trusts any method named like a sanitizer; a sanitizeInput() that
# misses "../" still clears the taint. Upgrade with per-sink sanitizer lists.
_SANITIZER = re.compile(r"(?i)saniti[sz]|validat|escape|canonical|"
                        r"normali[sz]e|isValid")


def _is_source(v):
    return isinstance(v, Source) or (
        isinstance(v, Ret) and v[1] == "getIntent" and not v[3])


def _forwarded_read(v, keys):
    """getIntent().get*Extra(key) for a key an exported component forwarded
    to this one with attacker data (keys)."""
    return isinstance(v, Ret) and v[0] == _INTENT and \
        v[1].startswith("get") and v[1].endswith("Extra") and \
        _is_source(v[2]) and bool(v[3]) and isinstance(v[3][0], Str) and \
        str(v[3][0]) in keys


def _params_in(v):
    """Parameter numbers anywhere inside v."""
    out = []
    _find(v, lambda x: isinstance(x, Param) and out.append(int(x)) and False)
    return out


# a preference holding the address the app talks to: login_url, apiHost
_SERVER_KEY = re.compile(r"(?:^|[_.\- ])(?i:url|uri|host|endpoint)$|"
                         r"[a-z0-9](?:Url|URL|Uri|URI|Host|Endpoint)$")
_SECRET_PARAM = re.compile(r"[?&]\w*(?:%s)\w*=$" % _SECRET.pattern[4:], re.I)


def _secret_extra(args):
    """What makes putExtra(key, value) hold a secret, or None: the key's
    name, the value's, or a URL parameter's ("...?token=" + value)."""
    if len(args) != 2:
        return None
    key, value = args
    if isinstance(key, Str) and _SECRET.search(key):
        return describe(key)
    parts = value.parts if isinstance(value, Builder) else \
        value if isinstance(value, Concat) else ()
    for label, after in zip(parts, parts[1:]):
        if isinstance(label, Str) and not isinstance(after, Str) and \
                _SECRET_PARAM.search(label):
            return describe(label)
    return _secret_name(value)


def _secret_name(v, pat=_SECRET, depth=0):
    """The field/getter/key name that makes v a credential, or None.
    Literal text never counts: "password: " + inputType is not a leak."""
    if depth > 6 or v is None:
        return None
    if isinstance(v, Field):
        return describe(v) if pat.search(v[1]) else None
    if isinstance(v, Phi):
        for sub in v:
            hit = _secret_name(sub, pat, depth + 1)
            if hit:
                return hit
        return None
    if isinstance(v, Ret):
        if v[1].startswith(("get", "opt")):
            if pat.search(v[1]):
                return describe(v)
            for a in v[3]:    # prefs.getString("password", ...)
                if isinstance(a, Str) and pat.search(a) and len(a) < 40:
                    return describe(v)
        return _secret_name(v[2], pat, depth + 1)
    if isinstance(v, (Concat, Builder)):
        for p in (v.parts if isinstance(v, Builder) else v):
            hit = _secret_name(p, pat, depth + 1)
            if hit:
                return hit
    return None


# the methods PRI-001 looks for, on TelephonyManager and WifiInfo
_ID_METHODS = {"getDeviceId", "getImei", "getSubscriberId",
               "getSimSerialNumber", "getMacAddress"}


class Dex:
    """Lazy view of one classes*.dex file."""

    def __init__(self, data):
        if not data.startswith(MAGIC) or len(data) < 112:
            raise ValueError("not a dex file")
        self.data = data
        h = struct.unpack_from("<12I", data, 56)
        (self.n_str, self.str_off, self.n_type, self.type_off,
         self.n_proto, self.proto_off, self.n_field, self.field_off,
         self.n_meth, self.meth_off, self.n_class, self.class_off) = h
        self._str = {}
        self._ctors = None        # class -> [(is <clinit>, code offset)]
        self._fields = {}         # (class, static) -> {field name: value}
        self._ctor_names = {}     # string index -> True for <clinit>

    def string(self, i):
        s = self._str.get(i)
        if s is None:
            off = struct.unpack_from("<I", self.data, self.str_off + 4 * i)[0]
            _n, pos = _uleb128(self.data, off)
            end = self.data.index(b"\x00", pos)
            s = self.data[pos:end].replace(b"\xc0\x80", b"\x00").decode(
                "utf-8", "replace")
            self._str[i] = s
        return s

    def type(self, i):
        return self.string(struct.unpack_from(
            "<I", self.data, self.type_off + 4 * i)[0])

    def method(self, i):
        """(class descriptor, name, shorty, return descriptor)."""
        cls, proto, name = struct.unpack_from("<HHI", self.data,
                                              self.meth_off + 8 * i)
        shorty, ret, _params = struct.unpack_from(
            "<III", self.data, self.proto_off + 12 * proto)
        return self.type(cls), self.string(name), self.string(shorty), \
            self.type(ret)

    def param_types(self, i):
        """Parameter type descriptors of method ref i."""
        proto = struct.unpack_from("<H", self.data, self.meth_off + 8 * i + 2)[0]
        off = struct.unpack_from("<I", self.data,
                                 self.proto_off + 12 * proto + 8)[0]
        if not off:
            return []
        n = struct.unpack_from("<I", self.data, off)[0]
        return [self.type(t) for t in
                struct.unpack_from("<%dH" % n, self.data, off + 4)]

    def foreign_ids(self):
        """Names of phone-identifier methods that only other classes have
        here: KeyEvent.getDeviceId is a keyboard's. A name no method has is
        left out, as reflection could call it."""
        owners = {}
        for i in range(self.n_meth):
            cls, name = self.method(i)[:2]
            if name in _ID_METHODS:
                owners.setdefault(name, set()).add(cls)
        return {name for name, classes in owners.items() if not any(
            c.startswith(("Landroid/telephony/", "Landroid/net/wifi/"))
            for c in classes)}

    def field(self, i):
        cls, _typ, name = struct.unpack_from("<HHI", self.data,
                                             self.field_off + 8 * i)
        return self.type(cls), self.string(name)

    def methods(self):
        """Yield (class descriptor, method index, access flags, code offset)
        for every method with code."""
        d = self.data
        for c in range(self.n_class):
            cls_idx, _acc, _sup, _ifc, _src, _ann, data_off, _sv = \
                struct.unpack_from("<8I", d, self.class_off + 32 * c)
            if not data_off:
                continue
            cls = self.type(cls_idx)
            pos = data_off
            sizes = []
            for _ in range(4):
                n, pos = _uleb128(d, pos)
                sizes.append(n)
            for _ in range(sizes[0] + sizes[1]):      # fields
                _x, pos = _uleb128(d, pos)
                _x, pos = _uleb128(d, pos)
            for count in sizes[2:]:                   # direct, then virtual
                idx = 0
                for _ in range(count):
                    diff, pos = _uleb128(d, pos)
                    acc, pos = _uleb128(d, pos)
                    code, pos = _uleb128(d, pos)
                    idx += diff
                    if code:
                        yield cls, idx, acc, code

    def insns(self, code_off):
        n_regs, n_ins, _outs, _tries, _dbg, n = struct.unpack_from(
            "<4HII", self.data, code_off)
        a = array("H", self.data[code_off + 16:code_off + 16 + 2 * n])
        if sys.byteorder == "big":
            a.byteswap()
        return n_regs, n_ins, a

    def handlers(self, code_off):
        """Exception handlers: handler address -> [(start, end)] of the
        code ranges it catches for."""
        d = self.data
        _r, _i, _o, tries, _dbg, n = struct.unpack_from("<4HII", d, code_off)
        if not tries:
            return {}
        pos = code_off + 16 + 2 * n + (2 if n & 1 else 0)
        lists = pos + 8 * tries
        out = {}
        for t in range(tries):
            start, count, h_off = struct.unpack_from("<IHH", d, pos + 8 * t)
            p = lists + h_off
            size, p = _sleb128(d, p)
            addrs = []
            for _ in range(abs(size)):
                _typ, p = _uleb128(d, p)
                addr, p = _uleb128(d, p)
                addrs.append(addr)
            if size <= 0:
                addr, p = _uleb128(d, p)
                addrs.append(addr)
            for addr in addrs:
                out.setdefault(addr, []).append((start, start + count))
        return out

    def sink_methods(self):
        """Indices of the method refs the checks look at."""
        names = set()
        for i in range(self.n_str):
            s = self.string(i)
            if s in _SINK_NAMES:
                names.add(i)
            if s in ("<clinit>", "<init>"):
                self._ctor_names[i] = s == "<clinit>"
        out = set()
        for m in range(self.n_meth):
            name_idx = struct.unpack_from("<I", self.data,
                                          self.meth_off + 8 * m + 4)[0]
            if name_idx in names and _sink(self.method(m)):
                out.add(m)
        # androidx.biometric (often renamed by R8) calls the framework's
        # authenticate() with and without a CryptoObject: no claim either way
        keyed = any(self.method(m)[1] == "authenticate" and
                    self.method(m)[0] == _FRAMEWORK_BIOMETRIC and
                    self.method(m)[2] == "VLLLL" for m in range(self.n_meth))
        if keyed:
            out = {m for m in out if self.method(m)[0] != _FRAMEWORK_BIOMETRIC}
        return out

    def field_value(self, cls, name, static):
        """Value the class's <clinit> (static) or constructors (instance)
        store in a field, None if unknown.

        shortcut: assumes nothing rewrites the field after construction; an
        array later filled by SecureRandom would still look fixed."""
        key = (cls, static)
        if key not in self._fields:
            if self._ctors is None:
                self._ctors = {}
                for c, m, acc, code in self.methods():
                    name_idx = struct.unpack_from(
                        "<I", self.data, self.meth_off + 8 * m + 4)[0]
                    if name_idx in self._ctor_names:
                        self._ctors.setdefault(c, []).append(
                            (self._ctor_names[name_idx], m, acc, code))
            puts = self._fields[key] = {}
            for is_clinit, m, acc, code in self._ctors.get(cls, ()):
                if is_clinit == static:
                    try:
                        run(self, code, self.method(m)[2], bool(acc & 0x8),
                            None, puts)
                    except (IndexError, struct.error, ValueError):
                        pass
        return self._fields[key].get(name)


def _sink(ref):
    cls, name, shorty, ret = ref
    if name in ("addFlags", "setFlags") and cls == _WINDOW:
        return True
    if name == "<init>":
        return cls in _IV or cls in (_KEY, _FILE, _FILTER) or \
            cls == _INTENT and shorty in ("VL", "VLL")  # (action), (ctx, X.class)
    if name in _LAUNCH:
        return shorty.startswith(("VL", "ZL", "LL"))
    if name in _SQL:
        return cls.endswith("/SQLiteDatabase;")
    if name in _SQL_WHERE:
        return cls.endswith(("/SQLiteDatabase;", "/SQLiteQueryBuilder;"))
    if name == "loadUrl":
        return shorty.startswith("VL")
    if name in ("openInputStream", "openFileDescriptor"):
        return cls == "Landroid/content/ContentResolver;"
    if name in _LOG:
        return cls == "Landroid/util/Log;"
    if name in _DB_OPEN:
        return ret == _DB
    if name == "putString":
        return cls == "Landroid/content/SharedPreferences$Editor;"
    if name in _WEB_FILE or name == "setJavaScriptEnabled":
        return shorty == "VZ"
    if name == "proceed":
        return cls == "Landroid/webkit/SslErrorHandler;"
    if name == "setWebContentsDebuggingEnabled":
        return cls == "Landroid/webkit/WebView;" and shorty == "VZ"
    if name == "getInstance":
        return cls == "Ljava/security/MessageDigest;"
    if name == "authenticate":
        return _BIOMETRIC.get(cls) == shorty
    if name == "createPackageContext":
        return True
    if name == "loadClass":
        return cls == "Ljava/lang/ClassLoader;"
    if name in ("newPlainText", "newHtmlText"):
        return cls == "Landroid/content/ClipData;"
    if name == "registerReceiver":
        return shorty == "LLL"           # (receiver, filter): no export flags
    if name == "addAction":
        return cls == "Landroid/content/IntentFilter;"
    if name == "put":
        return cls in ("Ljava/util/Map;", "Ljava/util/HashMap;")
    if name in ("setReadable", "setWritable"):
        return cls == _FILE and shorty == "ZZZ"    # (flag, ownerOnly)
    if name == "putExtra" or name in _EXPLICIT:
        return cls == _INTENT
    if name == "setResult":
        return shorty == "VIL"
    return name == "charAt" and cls == "Ljava/lang/String;"


def _params(shorty, regs_vals, static):
    """Map invoke argument registers to one value per parameter (wide
    long/double parameters take two registers)."""
    out = []
    i = 0 if static else 1
    for t in shorty[1:]:
        out.append(regs_vals[i] if i < len(regs_vals) else None)
        i += 2 if t in "JD" else 1
    return out


def _call(cls, name, recv, args):
    """Result of a call we model, else an opaque Ret."""
    if cls in _BUILDERS and isinstance(recv, Builder):
        if name == "append" and args or name == "<init>" and args and \
                not isinstance(args[0], Const):   # (int capacity)
            recv.parts.append(args[0])
        if name == "toString":
            return Concat(recv.parts)
        return recv
    if cls == "Ljava/lang/String;":
        if name == "valueOf" and args:
            return args[0]
        if name == "concat" and args:
            return Concat((recv, args[0]))
        if name in ("toString", "trim", "intern"):
            return recv
    if cls == "Ljava/lang/Object;" and name == "toString" and \
            isinstance(recv, Builder):
        return Concat(recv.parts)
    return Ret((cls, name, recv, tuple(args)))


def _sleb128(data, pos):
    v, end = _uleb128(data, pos)
    bits = 7 * (end - pos)
    return (v - (1 << bits) if v >> (bits - 1) & 1 else v), end


def _s16(v):
    return v - (v >> 15 << 16)


def _s32(v):
    return v - (v >> 31 << 32)


def _payload_len(ins, pc):
    """Length of the switch/array payload table at pc (1 for a stray nop)."""
    w = ins[pc]
    if w == 0x100:
        return ins[pc + 1] * 2 + 4
    if w == 0x200:
        return ins[pc + 1] * 4 + 2
    if w == 0x300:
        size = ins[pc + 2] | ins[pc + 3] << 16
        return (size * ins[pc + 1] + 1) // 2 + 4
    return 1


_RETURNS = {0x0e, 0x0f, 0x10, 0x11, 0x27}       # return*, throw


def _blocks(ins, handlers=()):
    """Basic blocks in code order: [(start, [instruction pcs], [successor
    starts])]. Handler addresses start blocks; their edges come from the
    try ranges (see run)."""
    n = len(ins)
    pcs, jumps, leaders = [], {}, {0} | set(handlers)
    pc = 0
    while pc < n:
        w = ins[pc]
        op = w & 0xff
        if op == 0 and w:
            pc += _payload_len(ins, pc)
            continue
        pcs.append(pc)
        size = _UNITS[op]
        jump = None
        if op == 0x28:
            jump = ([pc + (w >> 8) - (256 if w & 0x8000 else 0)], False)
        elif op == 0x29:
            jump = ([pc + _s16(ins[pc + 1])], False)
        elif op == 0x2a:
            jump = ([pc + _s32(ins[pc + 1] | ins[pc + 2] << 16)], False)
        elif 0x32 <= op <= 0x3d:
            jump = ([pc + _s16(ins[pc + 1])], True)
        elif op in (0x2b, 0x2c):
            p = pc + _s32(ins[pc + 1] | ins[pc + 2] << 16)
            count = ins[p + 1]
            base = p + 4 if op == 0x2b else p + 2 + 2 * count
            jump = ([pc + _s32(ins[base + 2 * i] | ins[base + 2 * i + 1] << 16)
                     for i in range(count)], True)
        elif op in _RETURNS:
            jump = ([], False)
        if jump is not None:
            jumps[pc] = jump
            leaders.update(jump[0])
            leaders.add(pc + size)
        pc += size
    blocks = []
    for pc in pcs:
        if pc in leaders or not blocks:
            blocks.append((pc, [], []))
        blocks[-1][1].append(pc)
    for i, (_start, body, succ) in enumerate(blocks):
        nxt = blocks[i + 1][0] if i + 1 < len(blocks) else None
        targets, falls = jumps.get(body[-1], ([], True))
        succ.extend(targets)
        if falls and nxt is not None:
            succ.append(nxt)
    return blocks


def _same(a, b):
    return a is b or (type(a) is type(b) and a == b)


def _merge(states):
    """Join register states at a block entry: a register that differs
    between predecessors holds a Phi of the alternatives."""
    if len(states) == 1:
        return dict(states[0])
    out = {}
    first, rest = states[0], states[1:]
    for r in set().union(*states):
        v0 = first.get(r)
        if all(st.get(r) is v0 for st in rest):     # the common case
            if v0 is not None:
                out[r] = v0
            continue
        vals = []
        for st in states:
            v = st.get(r)
            for alt in (v if isinstance(v, Phi) else (v,)):
                if not any(_same(alt, x) for x in vals):
                    vals.append(alt)
        out[r] = vals[0] if len(vals) == 1 else \
            Phi(vals) if len(vals) <= 4 else None
    return out


def run(dex, code_off, shorty, static, on_call, puts=None, seed=None):
    stored = {}   # tainted values written to fields earlier in this method
    """Forward pass over a method's basic blocks in code order; each block
    starts from the join of its already-visited predecessors. on_call(m,
    ref, recv, args) sees every call before its arguments are treated as
    escaped; puts, when given, collects the values stored into fields (for
    constructors); seed maps parameter numbers to starting values (the
    incoming Intent).

    shortcut: one pass, so a loop header ignores its back edge, and a
    handler sees the covered blocks' exit states, not the state at the
    throwing instruction. Fine for 'is this argument a literal / from the
    Intent'; a fixpoint would be needed for loops that build a value up."""
    n_regs, n_ins, ins = dex.insns(code_off)
    init = {}
    r = n_regs - n_ins + (0 if static else 1)
    for k, t in enumerate(shorty[1:]):
        init[r] = (seed or {}).get(k, Param(k))
        r += 2 if t in "JD" else 1
    preds = {}
    handlers = dex.handlers(code_off)
    blocks = _blocks(ins, handlers)
    for start, _body, succ in blocks:
        for t in succ:
            preds.setdefault(t, []).append(start)
    # a handler is entered from any block its try ranges cover
    for addr, ranges in handlers.items():
        for start, body, _succ in blocks:
            # instructions are contiguous: the block overlaps [a, b)
            if any(body[0] < b and body[-1] >= a for a, b in ranges):
                preds.setdefault(addr, []).append(start)
    exits = {}
    for start, body, _succ in blocks:
        done = [exits[p] for p in preds.get(start, ()) if p in exits]
        regs = _merge(done) if done else dict(init)
        last = None
        for pc in body:
            last = _step(dex, ins, pc, regs, last, on_call, puts, stored)
        exits[start] = regs


def _step(dex, ins, pc, regs, last, on_call, puts, stored=None):
    """Apply one instruction to regs; returns the pending call result."""
    w = ins[pc]
    op = w & 0xff
    a4, b4, aa = (w >> 8) & 0xf, w >> 12, w >> 8
    if op in (0x01, 0x04, 0x07):
        regs[a4] = regs.get(b4)
    elif op in (0x02, 0x05, 0x08):
        regs[aa] = regs.get(ins[pc + 1])
    elif op in (0x03, 0x06, 0x09):
        regs[ins[pc + 1]] = regs.get(ins[pc + 2])
    elif 0x0a <= op <= 0x0c:
        regs[aa] = last
    elif op == 0x12:
        regs[a4] = Const(b4 - 16 if b4 & 8 else b4)
    elif op in (0x13, 0x15):
        v = ins[pc + 1]
        regs[aa] = Const(v << 16 if op == 0x15 else _s16(v))
    elif op == 0x14:
        regs[aa] = Const(_s32(ins[pc + 1] | ins[pc + 2] << 16))
    elif op == 0x1a:
        regs[aa] = Str(dex.string(ins[pc + 1]))
    elif op == 0x1c:
        regs[aa] = Type(dex.type(ins[pc + 1]))
    elif op == 0x1b:
        regs[aa] = Str(dex.string(ins[pc + 1] | ins[pc + 2] << 16))
    elif op == 0x22:
        typ = dex.type(ins[pc + 1])
        secret = getattr(on_call, "secret_tostring", {}).get(typ)
        regs[aa] = Builder() if typ in _BUILDERS else \
            NewIntent() if typ == _INTENT else \
            Obj((typ, secret)) if secret else None
    elif op == 0x23:
        regs[a4] = Arr()
    elif op == 0x26:
        arr = regs.get(aa)
        if isinstance(arr, Arr):
            p = pc + _s32(ins[pc + 1] | ins[pc + 2] << 16)
            width = ins[p + 1]
            size = ins[p + 2] | ins[p + 3] << 16
            arr.data = ins[p + 4:p + 4 + (size * width + 1) // 2] \
                .tobytes()[:size * width]
    elif 0x4b <= op <= 0x51:                       # aput: array in vBB
        arr = regs.get(ins[pc + 1] & 0xff)
        if isinstance(arr, Arr) and not isinstance(regs.get(aa), Const):
            arr.const = False
    elif 0x59 <= op <= 0x5f:
        if puts is not None:
            puts[dex.field(ins[pc + 1])[1]] = regs.get(a4)
        _store(stored, dex.field(ins[pc + 1]), regs.get(a4))
    elif 0x52 <= op <= 0x58:
        cls, name = dex.field(ins[pc + 1])
        regs[a4] = _load(stored, cls, name, False)
    elif 0x60 <= op <= 0x66:
        cls, name = dex.field(ins[pc + 1])
        regs[aa] = _load(stored, cls, name, True)
    elif 0x67 <= op <= 0x6d:
        if puts is not None:
            puts[dex.field(ins[pc + 1])[1]] = regs.get(aa)
        _store(stored, dex.field(ins[pc + 1]), regs.get(aa))
    elif 0x6e <= op <= 0x78 and op != 0x73:
        m = ins[pc + 1]
        if op >= 0x74:                             # /range
            first = ins[pc + 2]
            regs_list = range(first, first + aa)
        else:
            u = ins[pc + 2]
            regs_list = (u & 0xf, (u >> 4) & 0xf, (u >> 8) & 0xf,
                         u >> 12, a4)[:b4]
        vals = [regs.get(r) for r in regs_list]
        ref = dex.method(m)
        st = op in _STATIC_INVOKES
        args = _params(ref[2], vals, st)
        recv = None if st or not vals else vals[0]
        if on_call is not None:
            on_call(m, ref, recv, args)
        for v in vals:                             # callee may write arrays
            if isinstance(v, Arr):
                v.const = False
        return _call(ref[0], ref[1], recv, args)
    elif op in (0x24, 0x25, 0xfa, 0xfb, 0xfc, 0xfd):
        return None
    elif op in _WRITES_A4:
        regs.pop(a4, None)
    elif op in _WRITES_AA:
        regs.pop(aa, None)
    return last


def _store(stored, field, v):
    # only taint is carried through fields: names and constants keep their
    # existing meaning, so name- and literal-based checks are unchanged
    if stored is not None and v is not None and _find(v, _is_source):
        stored[tuple(field)] = v


def _load(stored, cls, name, static):
    f = Field((cls, name, static))
    v = (stored or {}).get((cls, name))
    return f if v is None else Phi((f, v))


_APP_FLAGS = ("Landroid/content/pm/ApplicationInfo;", "flags")
_PROCEED = ("Landroid/webkit/SslErrorHandler;", "proceed")
_REMOTE_DEBUG = ("Landroid/webkit/WebView;", "setWebContentsDebuggingEnabled")
_FLAG_DEBUGGABLE = 2


_EQUALS = {("Lkotlin/jvm/internal/Intrinsics;", "areEqual"),
           ("Ljava/lang/String;", "equals")}
_PACKAGE_NAME = re.compile(r"(?i)[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}")


def _invoke_regs(w, ins, pc):
    """The argument registers of an invoke at pc (35c or 3rc form)."""
    op = w & 0xFF
    if op >= 0x74:                                # invoke-*/range
        return list(range(ins[pc + 2], ins[pc + 2] + ((w >> 8) & 0xFF)))
    regs = [(ins[pc + 2] >> s) & 0xF for s in (0, 4, 8, 12)] + [(w >> 8) & 0xF]
    return regs[:(w >> 12) & 0xF]


def _debug_only(dex, ins, target, package=None):
    """Whether every call to target (a (class, name) method) in a method
    sits in the branch taken after a debug-build test:
    - ApplicationInfo.flags & FLAG_DEBUGGABLE is set (Cordova's
      onReceivedSslError proceeds, and its WebView engine enables remote
      debugging, only then): the register holding flags is followed into an
      and-int with 2 and the if-eqz/if-nez that tests it;
    - the package name equals another package's, a development flavour
      (Standard Notes enables debugging for com.standardnotes.dev): an
      equals/areEqual with that string constant, then the if on its result.
      A test against the app's own package is not a guard: it passes.
    BuildConfig.DEBUG is not a guard here: release builds inline it, so a
    remaining read means a debug build, where the call does run."""
    flags, masked, regions, calls = set(), set(), [], []
    other, pending = set(), False           # flavour constants, an equals
    pc = 0
    try:
        while pc < len(ins):
            w = ins[pc]
            op = w & 0xFF
            if op == 0 and w in (0x100, 0x200, 0x300):
                pc += _payload_len(ins, pc)
                continue
            if op in (0x1a, 0x1b) and package:        # const-string vAA
                s = dex.string(ins[pc + 1] if op == 0x1a else
                               ins[pc + 1] | ins[pc + 2] << 16)
                reg = (w >> 8) & 0xFF
                if _PACKAGE_NAME.fullmatch(s) and s != package:
                    other.add(reg)
                else:
                    other.discard(reg)
            elif op in (0x0a, 0x0b, 0x0c) and pending:  # move-result
                masked.add((w >> 8) & 0xFF)
            if op not in (0x0a, 0x0b, 0x0c):
                pending = False
            if 0x52 <= op <= 0x58 and dex.field(ins[pc + 1]) == _APP_FLAGS:
                flags.add((w >> 8) & 0xF)            # iget vA, vB, flags
            elif op == 0xdd:                          # and-int/lit8 vAA, vBB
                src, lit = ins[pc + 1] & 0xFF, (ins[pc + 1] >> 8) & 0xFF
                if src in flags and lit == _FLAG_DEBUGGABLE:
                    masked.add((w >> 8) & 0xFF)
            elif op == 0xd5:                          # and-int/lit16 vA, vB
                if (w >> 12) & 0xF in flags and \
                        ins[pc + 1] == _FLAG_DEBUGGABLE:
                    masked.add((w >> 8) & 0xF)
            elif op in (0x38, 0x39) and (w >> 8) & 0xFF in masked:
                off = ins[pc + 1] - 0x10000 if ins[pc + 1] & 0x8000 \
                    else ins[pc + 1]
                if op == 0x38 and off > 0:        # if-eqz: skips the block
                    regions.append((pc + 2, pc + off))
                elif op == 0x39 and off > 0:      # if-nez: jumps into it
                    regions.append((pc + off, pc + off + 32))
            elif 0x6e <= op <= 0x78 and op != 0x73:
                ref = dex.method(ins[pc + 1])[:2]
                if ref == target:
                    calls.append(pc)
                elif ref in _EQUALS and other & set(_invoke_regs(w, ins, pc)):
                    pending = True
            pc += _UNITS[op]
    except (IndexError, struct.error, ValueError):
        return False
    return bool(calls) and all(any(a <= c < b for a, b in regions)
                               for c in calls)


def _xor_after(ins, m, window=3):
    """Whether a call to method ref m is followed, within a few
    instructions, by an xor-int: a character used as a key, not an
    alphabet lookup elsewhere in the method."""
    pc, since = 0, None
    while pc < len(ins):
        op = ins[pc] & 0xFF
        if op == 0 and ins[pc] in (0x100, 0x200, 0x300):
            pc += _payload_len(ins, pc)
            continue
        if 0x6e <= op <= 0x78 and op != 0x73 and ins[pc + 1] == m:
            since = 0
        elif since is not None:
            since += 1
            if op in (0x97, 0xa2, 0xb7, 0xc2, 0xd7, 0xdf):
                return True
            if since > window:
                since = None
        pc += _UNITS[op]
    return False


def _hardcoded(dex, v, depth=0):
    """Describe v if its bytes are fixed in the app, else None."""
    if depth > 3 or v is None:
        return None
    if isinstance(v, Phi):        # fixed on some path is fixed enough
        for sub in v:
            hit = _hardcoded(dex, sub, depth + 1)
            if hit:
                return hit
        return None
    if isinstance(v, Arr):
        return describe(v) if v.const else None
    if isinstance(v, Str):
        return describe(v)
    if isinstance(v, Field):
        inner = dex.field_value(v[0], v[1], v[2])
        if isinstance(inner, Arr) and inner.data is None:
            return None   # a `new byte[16]` field is a buffer filled later
        hit = _hardcoded(dex, inner, depth + 1)
        return "%s = %s" % (describe(v), hit) if hit else None
    if isinstance(v, Ret):
        cls, name, recv, args = v
        inner = _hardcoded(dex, recv, depth + 1)
        if name in ("getBytes", "toCharArray") and inner:
            return "%s.%s()" % (inner, name)
        if name == "decode" and "Base64" in cls and args and \
                isinstance(args[0], Str):
            return describe(v)
    return None


class _Checks:
    """Turns calls into findings for one dex file.

    A check whose argument is the caller's own parameter becomes a summary
    for that method ("parameter k reaches an IV / a SQL string"), and the
    next round checks what the callers pass in. Three rounds follow a value
    through up to three calls."""

    def __init__(self, dex, filename, rules, sinks):
        self.dex = dex
        self.filename = filename
        self.rules = rules
        self.sinks = sinks
        self.summaries = {}  # method index -> [(rule, param, text, test, deep)]
        self.new = {}
        self.findings = []
        self._seen = set()
        self.where = ""
        self.name = ""           # current method's name
        self.shorty = ""         # its return and parameter types
        self.cls = ""            # its outermost class
        self._asking = None      # classes that ask any app for a file
        self.code = 0            # its code offset
        self.own = True          # in the app's own package
        self.debuggable = False  # android:debuggable="true": debug paths run
        self.pkg_ctx = None      # method that called createPackageContext
        self.custom_action = None  # (method, action) of an app-defined filter
        self.bcast = {}          # method -> {"action", "extras", "explicit"}
        self.forwards = {}
        self.found = set()       # evidence keys seen in the bytecode       # class -> extras exported code sends it
        self.fwd_keys = None     # those of the current method's class
        self.app_prefix = ""     # "com.example." for app com.example.app
        self.package = None      # the manifest package, com.example.app
        self.method = None
        self.entry_ok = True      # current class receives outside Intents

    def add(self, rid, text, key=None):
        if rid.startswith("_FWD:"):          # attacker data forwarded
            _tag, cls, extra = rid.split(":", 2)
            self.forwards.setdefault(cls, set()).add(extra)
            return
        key = (rid, key) if key else (rid, self.where, text)
        if key in self._seen or rid not in self.rules:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            self.rules[rid], file=self.filename,
            snippet="%s: %s" % (self.where, text), match=text,
            evidence_type="bytecode", extra={"method": self.where}))

    def track(self, rid, arg, text, test, deep=False):
        """Report arg if test(arg) describes it; if arg is (deep: contains)
        a parameter, summarise so the callers get checked."""
        hit = test(arg)
        if hit:
            self.add(rid, text.replace("%s", hit, 1))
            return True
        ks = _params_in(arg) if deep else \
            [int(arg)] if isinstance(arg, Param) else []
        for k in ks:
            self.new.setdefault(self.method, []).append(
                (rid, k, text, test, deep))
        return False

    # tests: a description of the offending value, or None
    def hardcoded(self, v):
        return _hardcoded(self.dex, v)

    def key(self, v):
        # an all-zero key is an HKDF salt or a key-size probe, not a key
        if isinstance(v, Phi):
            v = Phi(x for x in v if not _zeros(x))
        return None if _zeros(v) else _hardcoded(self.dex, v)

    def tainted(self, v):
        if self.entry_ok:
            src = _find(v, _is_source, stop=_SANITIZER)
        elif self.fwd_keys:      # a private component, sent attacker data
            keys = self.fwd_keys
            src = _find(v, lambda x: _forwarded_read(x, keys),
                        stop=_SANITIZER)
        else:
            src = None
        return None if src is None else describe(v)

    def tainted_sql(self, v):
        # text the user typed, concatenated into raw SQL, is injection too
        return self.tainted(v) or (describe(v) if _find(
            v, lambda x: _typed(x)) is not None else None)

    def incoming_intent(self, v):
        # the caller's Intent object itself (flags and all), not a fresh
        # Intent holding a value copied from it
        if not self.entry_ok or not _is_incoming(v):
            return None
        return describe(v)

    def nested_intent(self, v):
        if _find(v, lambda x: isinstance(x, Ret) and x[1] in _NESTED) \
                is None:
            return None
        return self.tainted(v)

    def picked(self, v):
        """The file another app returned to an activity that asked any app
        for one."""
        k = _RESULT.get(self.shorty)
        if self.name != "onActivityResult" or k is None or _find(
                v, lambda x: isinstance(x, Param) and int(x) == k,
                stop=_SANITIZER) is None:
            return None
        if self._asking is None:
            self._asking = _asking(self.dex)
        return "the picked file" if self.cls in self._asking else None

    def __call__(self, m, ref, recv, args):
        for rid, k, text, test, deep in self.summaries.get(m, ()):
            if k < len(args):
                self.track(rid, args[k], "%s(%%s) -> %s" % (
                    ref[1], text.replace("%s", describe(Param(k)), 1)),
                    test, deep)
        if m not in self.sinks:
            return
        cls, name, _shorty, _ret = ref
        if cls == _WINDOW and name in ("addFlags", "setFlags"):
            # getWindow().addFlags(FLAG_SECURE): an int, so no string
            if args and isinstance(args[0], Const) and args[0] & _FLAG_SECURE:
                self.found.add("screen_protection")
        elif name in _LOG:
            leak = (_secret_name(args[1], _LOG_SECRET) or
                    _typed_secret(args[1]) or
                    _logged_object(args[1])) if len(args) > 1 else None
            if leak:
                self.add("LOG-001", "Log.%s(%s)" % (name, leak))
        elif name in _WEB_FILE:
            if args and isinstance(args[0], Const) and args[0]:
                self.add(_WEB_FILE[name], "%s(true)" % name)
        elif name == "proceed":
            if self.debuggable or not _debug_only(
                    self.dex, self.dex.insns(self.code)[2], _PROCEED,
                    self.package):
                self.add("NET-004", "SslErrorHandler.proceed()")
        elif name == "setWebContentsDebuggingEnabled":
            # the app's own call: Cordova's engine makes it for debuggable
            # builds only, and other libraries' calls are theirs to explain
            if self.own and args and isinstance(args[0], Const) and \
                    args[0] and (self.debuggable or not _debug_only(
                        self.dex, self.dex.insns(self.code)[2], _REMOTE_DEBUG,
                        self.package)):
                self.add("CFG-013",
                         "WebView.setWebContentsDebuggingEnabled(true)")
        elif name == "getInstance":
            # libraries hash with MD5 for cache keys and checksums (Okio's
            # ByteString.md5()); the app's own code choosing MD5 is the claim
            if self.own and args and isinstance(args[0], Str) and \
                    args[0].upper().replace("-", "") == "MD5":
                self.add("CRY-002", 'MessageDigest.getInstance("MD5")')
        elif name == "authenticate":
            if not self.where.startswith("androidx.biometric."):
                self.add("ATH-003", "%s.authenticate() without a CryptoObject"
                         % _short(cls))
        elif name == "createPackageContext":
            self.pkg_ctx = self.method
        elif name == "loadClass":
            if self.pkg_ctx == self.method:
                self.add("SCP-003", "createPackageContext(...) then "
                         "loadClass(%s)" % (describe(args[0]) if args else ""))
        elif name in ("newPlainText", "newHtmlText"):
            label = args[0] if args else None
            if isinstance(label, Str) and _CLIP_SECRET.search(label):
                self.add("PRI-004", "ClipData.%s(%s, ...)" % (name, describe(label)))
        elif cls == _FILTER or name == "addAction":
            action = args[0] if args else None
            if isinstance(action, Str) and "." in action and \
                    not action.startswith("android."):
                self.custom_action = (self.method, str(action))
        elif name == "registerReceiver":
            # an app-defined action without RECEIVER_NOT_EXPORTED: any app
            # can send it (system broadcasts are protected and fine)
            if self.custom_action and self.custom_action[0] == self.method:
                self.add("IPC-006", "registerReceiver(..., %r) without export "
                         "flags" % self.custom_action[1])
        elif name == "put":
            if _CRED_METHOD.search(self.name) and len(args) == 2 and \
                    all(isinstance(a, Str) for a in args) and \
                    _password_like(args[1]):
                self.add("SEC-009", "%s puts %s, %s" % (
                    self.name, describe(args[0]), describe(args[1])))
        elif name == "charAt":
            if isinstance(recv, Str) and len(recv) >= 4 and \
                    _xor_after(self.dex.insns(self.code)[2], m):
                self.add("CRY-009", "XOR with the characters of %s"
                         % describe(recv), key=self.where)
        elif name == "putString":
            key = args[0] if args else None
            leak = (describe(key) if isinstance(key, Str) and
                    _SECRET.search(key) else None) or \
                (_secret_name(args[1]) if len(args) > 1 else None)
            if leak:
                self.add("STO-001", "putString(%s)" % leak)
            if isinstance(key, Str) and len(args) > 1 and \
                    _SERVER_KEY.search(key):
                self.track("INP-007", args[1], "putString(%s, %%s)"
                           % describe(key), self.tainted, True)
        elif name in _DB_OPEN:
            # one per dex: the claim is app-wide, and ORMs and SDKs open
            # databases from dozens of methods
            self.add("STO-004", "%s.%s()" % (_short(cls), name), key="dex")
        elif name == "setJavaScriptEnabled":
            if args and isinstance(args[0], Const) and args[0]:
                self.add("NET-018", "setJavaScriptEnabled(true)")
        elif name in _LAUNCH and args:
            seen = self.bcast.get(self.method, {})
            # Context.sendBroadcast(Intent) returns void; LocalBroadcastManager's
            # (in-process) returns a boolean
            if name == "sendBroadcast" and ref[2] == "VL" and \
                    seen.get("action") and seen.get("extras") and \
                    not seen.get("explicit"):
                self.add("IPC-007", "sendBroadcast(new Intent(%r) + extras) "
                         "with no package, component or permission"
                         % seen["action"])
            elif name != "sendBroadcast" and seen.get("action") and \
                    seen.get("secret") and not seen.get("explicit"):
                self.add("IPC-009", "%s(new Intent(%r)) with %s in its extras "
                         "and no package or component"
                         % (name, seen["action"], seen["secret"]))
            self.track("IPC-001", args[0], name + "(%s)", self.nested_intent)
        elif cls == _INTENT and name == "<init>":
            # new Intent(context, X.class): extras put into it go to X
            target = next((a for a in args if isinstance(a, Type)), None)
            if target and isinstance(recv, NewIntent):
                recv.target = str(target)
            # the app's own action: launcher shortcuts, badge counters and
            # other apps' actions are implicit by design
            action = args[0] if args else None
            if isinstance(action, Str) and "." in action and \
                    not action.startswith(("android.", "com.android.")) and \
                    (not self.app_prefix or action.startswith(self.app_prefix)):
                self.bcast.setdefault(self.method, {})["action"] = str(action)
        elif cls == _INTENT and name == "putExtra":
            seen = self.bcast.setdefault(self.method, {})
            seen["extras"] = True
            seen["secret"] = seen.get("secret") or _secret_extra(args)
            target = recv.target if isinstance(recv, NewIntent) else None
            if target and len(args) == 2 and isinstance(args[0], Str):
                self.track("_FWD:%s:%s" % (target, args[0]), args[1],
                           "putExtra(%s)", self.tainted, True)
        elif cls == _INTENT and name in _EXPLICIT:
            self.bcast.setdefault(self.method, {})["explicit"] = True
        elif name in ("setReadable", "setWritable"):
            if len(args) == 2 and all(isinstance(a, Const) for a in args) \
                    and args[0] and not args[1]:
                self.add("STO-002", "File.%s(true, false)" % name)
        elif name == "setResult" and len(args) == 2:
            data = args[1]
            # an exported activity passing on what another app returned;
            # a private one forwards results of activities it chose itself
            passed_on = self.entry_ok and self.name == "onActivityResult" \
                and isinstance(data, Param) and int(data) == 2
            if passed_on:
                self.add("IPC-008", "setResult(%s, onActivityResult data)"
                         % describe(args[0]))
            else:
                self.track("IPC-008", data, "setResult(code, %s)",
                           self.incoming_intent)
        elif name in _SQL and args:
            self.track("INP-001", args[0], name + "(%s)", self.tainted_sql,
                       True)
        elif name in _SQL_WHERE:
            # SQL text only: table, where, order... (String parameters);
            # ContentValues and selectionArgs are bound, not parsed
            types = self.dex.param_types(m)
            for a, t in zip(args, types):
                if t == "Ljava/lang/String;" and self.track("INP-001", a, "%s.%s(%%s)" % (_short(cls), name),
                              self.tainted, True):
                    break
        elif name in ("openInputStream", "openFileDescriptor") and args:
            used = _called(self.dex, self.dex.insns(self.code)[2])
            shared = sorted(used & _SHARED_DIRS)
            if shared and not used & _URI_CHECKS:
                self.track("INP-008", args[0], "%s(%%s) copied to %s()"
                           % (name, shared[0]), self.picked, True)
        elif name == "loadUrl" and args:
            self.track("INP-004", args[0], "loadUrl(%s)", self.tainted, True)
        elif cls == _FILE:
            for a in args:
                if self.track("INP-002", a, "new File(%s)", self.tainted,
                              True):
                    break
        elif cls in _IV:
            for a in args:
                if not isinstance(a, (Const, Param)) or isinstance(a, Param) \
                        and _shorty_param(ref[2], int(a)) == "L":
                    if self.track("CRY-006", a, "new %s(%%s)" % _short(cls),
                                  self.hardcoded):
                        break
        elif cls == _KEY and args:
            self.track("CRY-008", args[0], "new SecretKeySpec(%s)", self.key)


def _password_like(s):
    """A literal that could be a password: not a flag, a format name or a
    plain word ("true", "none", "generator")."""
    return len(s) >= 6 and " " not in s and \
        re.search(r"[^a-z]", s) is not None and \
        s.lower() not in ("true", "false", "null", "none")


_SAME_INTENT = {"putExtra", "putExtras", "addFlags", "setFlags", "setData",
                "setDataAndType", "setAction", "setType", "replaceExtras"}


def _is_incoming(v, depth=0):
    """getIntent(), or it with extras or flags added (these return the
    same Intent object)."""
    if depth > 6:
        return False
    if isinstance(v, Phi):
        return any(_is_incoming(x, depth + 1) for x in v)
    if not isinstance(v, Ret):
        return False
    if v[1] == "getIntent" and not v[3]:
        return True
    return v[1] in _SAME_INTENT and _is_incoming(v[2], depth + 1)


def _typed(v, depth=0):
    """Whether v is the text of an input field (EditText.getText())."""
    if not isinstance(v, Ret) or depth > 3:
        return False
    if v[1] == "getText":
        return True
    return v[1] in ("toString", "valueOf", "trim") and any(
        _typed(x, depth + 1) for x in (v[2],) + tuple(v[3]))


def _logged_object(v, depth=0):
    """An object whose toString() reads a secret field, logged whole: the
    value itself, a part of the string built, or what toString/valueOf was
    called on, not an object a getter was called on."""
    if depth > 8 or v is None:
        return None
    if isinstance(v, Obj):
        return "%s, whose toString() reads %s" % (_short(v[0]), v[1])
    if isinstance(v, (Phi, Concat, Builder)):
        subs = v.parts if isinstance(v, Builder) else v
    elif isinstance(v, Ret) and v[1] in ("toString", "valueOf"):
        subs = (v[2],) + v[3]
    else:
        return None
    for sub in subs:
        hit = _logged_object(sub, depth + 1)
        if hit:
            return hit
    return None


def _secret_tostring(dex):
    """Classes whose toString() reads one of their own object fields named
    like a credential (password, api key, ...): class -> field name."""
    out = {}
    for cls, m, _acc, code in dex.methods():
        if dex.method(m)[1] != "toString":
            continue
        try:
            ins = dex.insns(code)[2]
        except (IndexError, struct.error, ValueError):
            continue
        pc = 0
        while pc < len(ins):
            w = ins[pc]
            op = w & 0xFF
            if op == 0 and w in (0x100, 0x200, 0x300):
                pc += _payload_len(ins, pc)
                continue
            if op == 0x54:                              # iget-object
                fcls, fname = dex.field(ins[pc + 1])
                if fcls == cls and _LOG_SECRET.search(fname):
                    out[cls] = fname
                    break
            pc += _UNITS[op]
    return out


def _typed_secret(v):
    """'... Password: ' + field.getText(): a credential the user typed."""
    parts = v.parts if isinstance(v, Builder) else v \
        if isinstance(v, Concat) else ()
    for label, value in zip(parts, parts[1:]):
        if isinstance(label, Str) and _TYPED_SECRET.search(label) and \
                _typed(value):
            return "%s + %s" % (describe(label), describe(value))
    return None


def _zeros(v):
    return isinstance(v, Arr) and v.const and not (v.data and any(v.data))


def _shorty_param(shorty, k):
    return shorty[1 + k] if k + 1 < len(shorty) else ""


def _probe(indices):
    """Regex over raw code bytes for invokes of these method indices:
    invoke instructions hold the index as a little-endian u16."""
    return re.compile(b"|".join(re.escape(struct.pack("<H", m))
                                for m in sorted(indices) if m < 0x10000))


# second parts that name a code host, not an owner: io.github.alice.app is
# alice's, and io.github.bob.lib is not
_CODE_HOSTS = {"github", "gitlab", "bitbucket", "codeberg", "sourceforge",
               "gitee", "sourcehut"}


def package_prefix(parts):
    """The dotted prefix that marks a package's owner: its first two parts
    (com.example.app -> "com.example."), three under a code host
    (io.github.alice.app -> "io.github.alice."). "" when too short."""
    host = len(parts) > 2 and (parts[1].lower() in _CODE_HOSTS or
                               parts[:2] == ["ht", "sr"])     # sourcehut
    n = 3 if host else 2
    return ".".join(parts[:n]) + "." if len(parts) >= n else ""


def _own(cls, package):
    """Whether a class is in the app's own code: under its package's owner
    prefix (package_prefix)."""
    if not package:
        return True
    return cls[1:-1].replace("/", ".").startswith(
        package_prefix(package.split(".")))


# const-class .. new-array, filled-new-array(/range)
_REF_TYPE = {0x1c, 0x1f, 0x20, 0x22, 0x23, 0x24, 0x25}


def _app_prefixes(package, launchers=()):
    """Dotted package prefixes of the app's own code: the owner prefix
    (package_prefix) of the manifest package and of its launcher activities
    (UnCrackable's code is in sg.vantagepoint, its package owasp.mstg)."""
    package = package or ""
    out = set()
    names = [package.split(".")] + [
        ((package + name) if name.startswith(".") else name).split(".")[:-1]
        for name in launchers]
    for parts in names:
        prefix = package_prefix(parts)
        if prefix and parts[0] not in ("android", "androidx"):
            out.add(prefix)
    return tuple(sorted(out))


def _third_party(cls, prefixes):
    """A class plainly from a library: outside the app's prefixes and under
    a real package name, one with a part of 3+ letters (kotlin.io, okio,
    j$.util). R8 output (La/b;, Lgk5;) gets the benefit of the doubt, since
    app code ends up there too."""
    dotted = cls[1:-1].replace("/", ".")
    if not prefixes or dotted.startswith(prefixes):
        return False
    return any(len(p) >= 3 for p in dotted.split(".")[:-1])


def own_refs(data, app_package, patterns, launchers=()):
    """The strings, types, fields and methods matching any of patterns
    (regexes) that classes not _third_party use, dotted
    ("java.security.KeyStore.getInstance"): what the app itself calls, not
    what its libraries ship. A library-named class that uses the app's own
    classes counts too: R8 moved app code into it (a library can't know
    the app). launchers: launcher activity names, whose packages are the
    app's too. Raises ValueError on a file that is not a dex."""
    dex = Dex(data)
    regs = [(re.compile(p), scanner.anchors(p)) for p in patterns]
    prefixes = _app_prefixes(app_package, launchers)

    def matching(texts):
        """Indices of texts some pattern matches; its literal anchors are
        found first in one folded blob, the regex only checks those."""
        folded = [scanner._fold(t) for t in texts]
        starts, pos = [], 0
        for t in folded:
            starts.append(pos)
            pos += len(t) + 1
        blob = "\0".join(folded)
        out = set()
        for rx, anchors in regs:
            if anchors is None:
                out |= {i for i, t in enumerate(texts) if rx.search(t)}
                continue
            cand = set()
            for a in anchors:
                at = blob.find(a)
                while at >= 0:
                    cand.add(bisect.bisect_right(starts, at) - 1)
                    at = blob.find(a, at + 1)
            out |= {i for i in cand if rx.search(texts[i])}
        return out

    strs = [dex.string(i) for i in range(dex.n_str)]
    types = [t[1:-1].replace("/", ".") if t.startswith("L") else t
             for t in (dex.type(i) for i in range(dex.n_type))]
    fields, meths = [
        [types[c] + "." + strs[n] for c, _x, n in
         struct.iter_unpack("<HHI", data[off:off + 8 * count])]
        for off, count in ((dex.field_off, dex.n_field),
                           (dex.meth_off, dex.n_meth))]
    # per ref kind: index -> (dotted text, names the app's code, matches)
    wanted, refs = set(), []
    for texts, mine in ((strs, False), (types, True), (fields, True),
                        (meths, True)):
        hits = matching(texts)
        # a const-string/jumbo index past 0xffff shows only its low unit
        wanted |= {i & 0xffff for i in hits}
        refs.append({i: (t, mine and t.startswith(prefixes), i in hits)
                     for i, t in enumerate(texts)
                     if i in hits or (mine and t.startswith(prefixes))})
    strs, types, fields, meths = refs
    if not wanted:
        return set()
    found, uses_app, walked = {}, set(), set()

    def walk(cls, ins):
        pc, n = 0, len(ins)
        while pc < n:
            w = ins[pc]
            op = w & 0xff
            if op == 0 and w:
                pc += _payload_len(ins, pc)
                continue
            ref = None
            if op == 0x1a:
                ref = strs.get(ins[pc + 1])
            elif op == 0x1b:
                ref = strs.get(ins[pc + 1] | ins[pc + 2] << 16)
            elif op in _REF_TYPE:
                ref = types.get(ins[pc + 1])
            elif 0x52 <= op <= 0x6d:
                ref = fields.get(ins[pc + 1])
            elif 0x6e <= op <= 0x78 and op != 0x73:
                ref = meths.get(ins[pc + 1])
            if ref:
                if ref[1]:
                    uses_app.add(cls)
                if ref[2]:
                    found.setdefault(cls, set()).add(ref[0])
            pc += _UNITS[op]

    # first the methods holding a wanted index among their code units (a
    # C-speed set test; a stray match only costs a walk), then the rest of
    # the library classes holding evidence, to see whether they use the app
    for second in (False, True):
        suspects = {c for c in found if c not in uses_app and
                    _third_party(c, prefixes)} if second else None
        if second and not suspects:
            break
        for cls, _m, _acc, code in dex.methods():
            if code in walked or (second and cls not in suspects):
                continue
            try:
                ins = dex.insns(code)[2]
                if not second and wanted.isdisjoint(ins):
                    continue
                walked.add(code)
                walk(cls, ins)
            except (IndexError, struct.error, ValueError):
                continue          # truncated or odd method: skip just it
    return {t for cls, refs in found.items()
            if not _third_party(cls, prefixes) or cls in uses_app
            for t in refs}


def _called(dex, ins):
    """The names of the methods this code calls."""
    out, pc = set(), 0
    while pc < len(ins):
        op = ins[pc] & 0xff
        if op == 0 and ins[pc]:
            pc += _payload_len(ins, pc)
            continue
        if 0x6e <= op <= 0x78 and op != 0x73:
            out.add(dex.method(ins[pc + 1])[1])
        pc += _UNITS[op]
    return out


def _asking(dex):
    """The outermost classes that ask any app for a file: they name one of
    _ASKS, or create a contract of _ASK_CONTRACTS."""
    actions = {i for i in range(dex.n_str) if dex.string(i) in _ASKS}
    contracts = {i for i in range(dex.n_type)
                 if dex.type(i) in _ASK_CONTRACTS}
    out = set()
    if not actions | contracts:
        return out
    probe = _probe({i & 0xffff for i in actions | contracts})
    for cls, _m, _acc, code in dex.methods():
        n = struct.unpack_from("<I", dex.data, code + 12)[0]
        if not probe.search(dex.data, code + 16, code + 16 + 2 * n):
            continue
        ins, pc = dex.insns(code)[2], 0
        while pc < len(ins):
            op = ins[pc] & 0xff
            if op == 0 and ins[pc]:
                pc += _payload_len(ins, pc)
                continue
            if op == 0x1a and ins[pc + 1] in actions or \
                    op == 0x1b and ins[pc + 1] | ins[pc + 2] << 16 in actions \
                    or op == 0x22 and ins[pc + 1] in contracts:
                out.add(_outer(cls))
            pc += _UNITS[op]
    return out


def _outer(cls):
    """'Lcom/x/Main$1;' -> 'Lcom/x/Main;' (inner classes act for it)."""
    return cls.split("$", 1)[0] + ";" if "$" in cls else cls


def _seed(name, shorty, kind):
    """Starting values for an entry point's attacker-supplied parameters."""
    if kind in ("provider", None) and (name, shorty) in _PROVIDER:
        return {k: Source("%s() argument %d" % (name, k + 1))
                for k in _PROVIDER[(name, shorty)]}
    if kind != "provider" and name in _ENTRY:
        return {_ENTRY[name]: Source("%s intent" % name)}
    return None


def analyze(data, filename, rules, exported=None, app_package=None,
            debuggable=False, found=None):
    """Findings from the bytecode of one dex file. rules maps rule id to
    the Rule objects findings should carry; exported maps the class
    descriptors of exported components to their kind ("activity",
    "provider", ...), or is a plain set, or None to treat every class as
    an exported component of any kind.
    Raises ValueError on a file that is not a dex.

    Intent data only counts as attacker-controlled inside an exported
    component (and its inner classes): the first, manifest-level step
    towards reachability.

    found, a set, gets the evidence keys the bytecode shows that strings
    can't ("screen_protection" for addFlags(FLAG_SECURE))."""
    dex = Dex(data)
    sinks = dex.sink_methods()
    if not sinks:
        return []
    checks = _Checks(dex, filename, rules, sinks)
    checks.debuggable = debuggable
    if found is not None:
        checks.found = found
    checks.secret_tostring = _secret_tostring(dex)
    if app_package:
        checks.app_prefix = package_prefix(app_package.split("."))
        checks.package = app_package
    def passes(targets, only=None):
        """Rounds of analysis: the methods holding a target call, then the
        callers of new summaries. only: restrict to these classes."""
        for _round in range(4):
            probe = _probe(targets)
            for cls, m, acc, code in dex.methods():
                outer = _outer(cls)
                if only is not None and outer not in only:
                    continue
                n = struct.unpack_from("<I", data, code + 12)[0]
                if not probe.search(data, code + 16, code + 16 + 2 * n):
                    continue
                ref = dex.method(m)
                checks.where = "%s.%s" % (cls[1:-1].replace("/", "."), ref[1])
                checks.method = m
                checks.name, checks.shorty = ref[1], ref[2]
                checks.cls = outer
                checks.code = code
                checks.own = _own(cls, app_package)
                checks.entry_ok = exported is None or outer in exported
                checks.fwd_keys = None if checks.entry_ok else \
                    checks.forwards.get(outer)
                kind = exported.get(outer) if isinstance(exported, dict) \
                    else None
                seed = _seed(ref[1], ref[2], kind) if checks.entry_ok \
                    else None
                try:
                    run(dex, code, ref[2], bool(acc & 0x8), checks, seed=seed)
                except (IndexError, struct.error, ValueError):
                    continue      # truncated or odd method: skip just it
            # a method may get another summary later: one sink of its own,
            # one behind a helper that was itself summarised a round ago
            new = {}
            for m, found_here in checks.new.items():
                known = checks.summaries.setdefault(m, [])
                fresh = [s for s in dict.fromkeys(found_here)
                         if s not in known]
                if fresh:
                    known.extend(fresh)
                    new[m] = fresh
            if not new:
                break
            # later rounds only re-check callers of the new summaries
            checks.new = {}
            checks.sinks = set()
            targets = set(new)

    passes(sinks)
    # private components an exported one forwarded attacker data to: their
    # reads of those extras are attacker data too (one more pass)
    if checks.forwards:
        checks.sinks = sinks
        passes(sinks, only=set(checks.forwards))
    return checks.findings
