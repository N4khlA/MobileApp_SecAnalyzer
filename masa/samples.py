"""Builds deliberately vulnerable Android/iOS sample fixtures for the demo.

No Android SDK or Xcode is required: every binary format is produced with
the same pure-Python writers the analyzer parses (masa.axml, masa.plist),
plus minimal hand-rolled dex / ELF / Mach-O builders.

Outputs under <outdir>/:
  VulnerableBank.apk            - Android fixture
  VulnerableBank.ipa            - iOS fixture
  VulnerableBank-Android/       - plain source-tree fixture (apktool-like)
  reports/                      - analysis reports (written by `masa demo`)
"""

import os
import struct
import zipfile

from . import axml, plist

# =====================================================================
# Android vulnerable app source
# =====================================================================

MAIN_JAVA = '''package com.vulnbank.demo;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.telephony.TelephonyManager;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class MainActivity extends Activity {

    // --- M1: hardcoded credentials ------------------------------------
    private static final String API_KEY = "AIzaSyDfB5VulnerableKeyDemo1234567890ABCDEF";
    private static final String STRIPE_SECRET = "sk_live_51HrQp0VulnerableStripeSecret";
    private static final String AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE";
    private static final String FIREBASE_URL = "https://vulnbank-7f3a2.firebaseio.com";
    private static final String AUTH_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2dWxuYmFuayIsInJvbGUiOiJhZG1pbiJ9.s0meS1gnatureValu3ForTheDemoOnly";
    private static final String DB_PASSWORD = "SuperSecret1!";

    // --- M10: broken cryptography -------------------------------------
    private static final String ENC_KEY = "ThisIsASecretKey";
    private static final String iv = "1234567890123456";

    private byte[] encrypt(String plain) throws Exception {
        // DES is deprecated; ECB leaks structure; hardcoded key+IV
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        SecretKeySpec keySpec = new SecretKeySpec(ENC_KEY.getBytes("UTF-8"), "DES");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv.getBytes("UTF-8")));
        return cipher.doFinal(plain.getBytes("UTF-8"));
    }

    private String weakHash(String input) throws Exception {
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("MD5");
        return bytesToHex(md.digest(input.getBytes("UTF-8")));
    }

    private String xorEncrypt(byte[] data, byte[] key) {
        byte[] out = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ key[i % key.length]);   // custom "crypto"
        }
        return bytesToHex(out);
    }

    // --- M9: insecure storage -----------------------------------------
    private void cacheToken(String token) {
        getSharedPreferences("vulnbank_prefs", Context.MODE_PRIVATE).edit().putString("auth_token", token).commit();   // plaintext token in prefs
        getApplicationContext().openFileOutput("session.dat", MODE_WORLD_READABLE);
    }

    private void saveToExternal(String payload) {
        android.os.Environment.getExternalStorageDirectory();   // world-readable dirs
    }

    private void openDb(String user, String pin) {
        SQLiteDatabase db = openOrCreateDatabase("vulnbank.db", MODE_PRIVATE, null);
        db.rawQuery("SELECT * FROM accounts WHERE user=" + user + " AND pin=" + pin, null);
    }

    // --- M5: insecure communication ------------------------------------
    private void trustAllCerts() {
        javax.net.ssl.TrustManager[] trustAll = new javax.net.ssl.TrustManager[] {
            new javax.net.ssl.X509TrustManager() {
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }
            }
        };
    }

    private void skipHostnameCheck() {
        javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(
            new javax.net.ssl.HostnameVerifier() {
                public boolean verify(String host, javax.net.ssl.SSLSession s) { return true; }
            });
    }

    private void fetchBalance() {
        // cleartext HTTP endpoint + token in URL
        String url = "http://api.insecure-bank.com/v1/balance?access_token=" + AUTH_TOKEN;
        // staging endpoint shipped in release build
        String staging = "https://api.vulnbank.staging.internal/v1/ping";
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Log.d("VulnBank", "login token: " + AUTH_TOKEN);      // M6: credential in logs
        Log.d("VulnBank", "password is " + DB_PASSWORD);

        WebView web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setAllowFileAccess(true);
        web.getSettings().setAllowUniversalAccessFromFileURLs(true);
        web.addJavascriptInterface(new JsBridge(), "androidBridge");   // M4: JS bridge
        web.loadUrl("http://m.insecure-bank.com/home");

        TelephonyManager tm = (TelephonyManager) getSystemService(Context.TELEPHONY_SERVICE);
        Log.d("VulnBank", "imei=" + tm.getDeviceId());        // M6: hardware ID

        int rnd = new java.util.Random(1337).nextInt();       // seeded PRNG

        String[] endpoints = new String[] { "http://192.168.1.20:8080/api" }; // hardcoded IP

        // M3: client-side authorization
        if (isAdmin()) { startActivity(new android.content.Intent(this, AdminActivity.class)); }

        forwardIntent();
        notifyLater();
    }

    // --- M3: insecure IPC -----------------------------------------------
    private void forwardIntent() {
        Intent next = getIntent().getParcelableExtra("next_intent");
        startActivity(next);                                   // intent redirection
        String caller = getIntent().getStringExtra("calling_package");
        enforceCallingOrSelfPermission("com.vulnbank.demo.permission.ADMIN", "denied");
        registerReceiver(new SmsReceiver(), new android.content.IntentFilter("com.vulnbank.SYNC"));
        sendStickyBroadcast(new Intent("com.vulnbank.BALANCE_CHANGED"));
    }

    private void notifyLater() {
        android.app.PendingIntent pi = android.app.PendingIntent.getActivity(this, 0, new Intent("com.vulnbank.OPEN"), android.app.PendingIntent.FLAG_MUTABLE);
        android.content.ClipboardManager cm = (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(android.content.ClipData.newPlainText("otp", "otp code: " + AUTH_TOKEN));
        androidx.biometric.BiometricPrompt prompt = new androidx.biometric.BiometricPrompt(this, executor, callback);
        prompt.authenticate(promptInfo);                       // boolean gate, no key
    }

    private boolean isAdmin() { return true; }   // client-side admin check

    private static String bytesToHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    public class JsBridge {
        @JavascriptInterface
        public String getBalance() { return "0"; }
    }
}
'''

# =====================================================================
# dex writer (fixture): minimal classes.dex with a string table
# =====================================================================

def _uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def make_dex(strings):
    """Build a minimal dex file carrying the given strings."""
    body = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(body))
        body += _uleb(len(s.encode("utf-16-le")) // 2)
        body += s.encode("utf-8")
        body.append(0)
    while len(body) % 4:
        body.append(0)
    n = len(strings)
    ids_size = 0x70 + 4 * n
    h = bytearray(0x70)
    h[0:8] = b"dex\n035\x00"
    h[32:36] = (ids_size + len(body)).to_bytes(4, "little")
    h[36:40] = (0x70).to_bytes(4, "little")
    h[40:44] = (0x12345678).to_bytes(4, "little")
    h[56:60] = n.to_bytes(4, "little")
    h[60:64] = (0x70).to_bytes(4, "little")
    h[104:108] = len(body).to_bytes(4, "little")
    h[108:112] = ids_size.to_bytes(4, "little")
    ids = b"".join(struct.pack("<I", ids_size + o) for o in offsets)
    return bytes(h) + ids + bytes(body)


def make_hermes(strings, functions=2, version=96, func_header_size=16):
    """Build a Hermes bytecode file whose string table holds `strings`
    (non-ASCII ones stored as UTF-16, long ones via the overflow table)."""
    storage, small, overflow = bytearray(), [], []
    for s in strings:
        utf16 = not s.isascii()
        raw = s.encode("utf-16-le") if utf16 else s.encode("latin-1")
        length = len(raw) // 2 if utf16 else len(raw)
        start = len(storage)
        storage += raw
        if length >= 255:
            small.append(utf16 | (len(overflow) << 1) | (255 << 24))
            overflow.append((start, length))
        else:
            small.append(utf16 | (start << 1) | (length << 24))
    body = bytearray(func_header_size * functions)  # zeroed headers
    body += b"\x00" * (4 * 1)                # one string kind entry
    body += b"\x00" * (4 * 0)                # no identifier hashes
    body += b"".join(struct.pack("<I", e) for e in small)
    body += b"".join(struct.pack("<2I", *e) for e in overflow)
    body += storage
    while len(body) % 4:
        body.append(0)
    h = bytearray(128)
    h[0:8] = bytes.fromhex("c61fbc03c103191f")
    struct.pack_into("<I", h, 8, version)
    struct.pack_into("<8I", h, 32, 128 + len(body), 0, functions, 1, 0,
                     len(small), len(overflow), len(storage))
    return bytes(h) + bytes(body)


def make_assembly(name, strings):
    """Build a .NET assembly (PE32) named `name` whose literals (#US heap)
    are `strings`; it has a Module row and no code."""
    def padded(b):
        return b + b"\0" * (-len(b) % 4)

    us = bytearray(b"\0")
    for s in strings:
        raw = s.encode("utf-16-le") + b"\0"
        n = len(raw)
        us += (bytes([n]) if n < 0x80 else
               struct.pack(">H", 0x8000 | n) if n < 0x4000 else
               struct.pack(">I", 0xC0000000 | n)) + raw
    names = b"\0" + name.encode() + b"\0"
    # tables header, Module only: one row naming #Strings offset 1
    tables = struct.pack("<IBBBBQQI", 0, 2, 0, 0, 1, 1, 0, 1) + \
        struct.pack("<5H", 0, 1, 1, 0, 0)
    streams = [(b"#~", tables), (b"#Strings", names), (b"#US", bytes(us)),
               (b"#GUID", b"\0" * 16)]
    streams = [(n, padded(d)) for n, d in streams]
    version = padded(b"v4.0.30319\0")
    off = 16 + len(version) + 4 + sum(8 + len(padded(n + b"\0"))
                                      for n, _d in streams)
    heads, body = b"", b""
    for n, d in streams:
        heads += struct.pack("<2I", off + len(body), len(d)) + padded(n + b"\0")
        body += d
    metadata = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + \
        version + struct.pack("<HH", 0, len(streams)) + heads + body
    # one section at RVA 0x2000: the CLI header, then the metadata
    text = struct.pack("<IHH2I", 72, 2, 5, 0x2000 + 72, len(metadata))
    text = text.ljust(72, b"\0") + metadata
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<2I", optional, 96 + 14 * 8, 0x2000, 72)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0" + \
        struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0x2102) + \
        bytes(optional) + struct.pack("<8s4I16x", b".text", len(text), 0x2000,
                                      len(text), 0x200)
    return head.ljust(0x200, b"\0") + text


def make_assembly_store(assemblies, version=3, store_id=0):
    """Build a .NET for Android assembly store ("XABA") from (name, image)
    pairs. Version 1 stores hold no names: see make_store_manifest."""
    count = len(assemblies)
    if version == 1:
        head = struct.pack("<4s4I", b"XABA", 1, count, count, store_id)
        names, extra = b"", 0
    else:
        # 64-bit hash, descriptor index and, in version 3, an ignore byte
        index = b"\0" * (2 * count * (13 if version == 3 else 12))
        head = struct.pack("<4s4I", b"XABA", 0x80010000 | version, count,
                           2 * count, len(index)) + index
        names = b"".join(struct.pack("<I", len(n.encode())) + n.encode()
                         for n, _d in assemblies)
        extra = 4
    at = len(head) + (24 + extra) * count + len(names)
    table, data = b"", b""
    for i, (_name, image) in enumerate(assemblies):
        if extra:
            table += struct.pack("<I", i)
        table += struct.pack("<6I", at + len(data), len(image), 0, 0, 0, 0)
        data += image
    return head + table + names + data


def make_store_manifest(names, store_id=0):
    """The assemblies.manifest that names a version 1 store's entries."""
    return "\n".join(
        ["Hash 32     Hash 64             Blob ID  Blob idx  Name"] +
        ["0x%08x  0x%016x  %03d      %04d      %s" % (i, i, store_id, i, n)
         for i, n in enumerate(names)]) + "\n"


def make_payload_so(data, wide=True):
    """The stub ELF library .NET 9 and later wrap their data files in: a
    `payload` section and nothing to run."""
    names = b"\0.shstrtab\0payload\0"
    ehdr, shdr = (64, "<IIQQQQIIQQ") if wide else (52, "<10I")
    shoff = ehdr + len(names) + len(data)
    head = struct.pack(
        "<16sHHI" + ("QQQ" if wide else "III") + "IHHHHHH",
        b"\x7fELF" + bytes([2 if wide else 1, 1, 1]), 3,
        0xB7 if wide else 0x28, 1, 0, 0, shoff, 0, ehdr, 56 if wide else 32,
        0, struct.calcsize(shdr), 3, 1)
    return head + names + data + b"\0" * struct.calcsize(shdr) + \
        struct.pack(shdr, 1, 3, 0, 0, ehdr, len(names), 0, 0, 1, 0) + \
        struct.pack(shdr, 11, 1, 0, 0, ehdr + len(names), len(data), 0, 0, 1, 0)


class DexAsm:
    """Tiny Dalvik assembler for test fixtures: methods are lists of
    (mnemonic, operands...) tuples; refs are interned on first use.

        fld = ("Lcom/x/A;", "key", "Ljava/lang/String;")
        mth = ("Ljava/lang/String;", "getBytes", "L", "[B")  # class, name,
                            # shorty, return[, parameter type descriptors]
        asm.method("Lcom/x/A;", "run", "V", regs=4, static=True, code=[
            ("const-string", 0, "k"), ("invoke", "virtual", mth, [0]),
            ("move-result", 1), ("return-void",)])
    """

    _INVOKE = {"virtual": 0x6e, "super": 0x6f, "direct": 0x70,
               "static": 0x71, "interface": 0x72}

    def __init__(self):
        self.strings, self.types, self.protos = {}, {}, {}
        self.fields, self.methods_ = {}, {}
        self.classes = {}         # class -> [(method index, flags, insns)]
        self.statics = {}         # class -> {field index: string index}

    @staticmethod
    def _intern(pool, key):
        return pool.setdefault(key, len(pool))

    def string(self, s):
        return self._intern(self.strings, s)

    def type(self, desc):
        self.string(desc)
        return self._intern(self.types, desc)

    def field(self, ref):
        cls, name, typ = ref
        return self._intern(self.fields, (self.type(cls), self.type(typ),
                                          self.string(name)))

    _SHORTY = {"L": "Ljava/lang/Object;", "Z": "Z", "B": "B", "S": "S",
               "C": "C", "I": "I", "J": "J", "F": "F", "D": "D"}

    def mref(self, ref):
        cls, name, shorty, ret = ref[:4]
        params = ref[4] if len(ref) > 4 else \
            tuple(self._SHORTY[c] for c in shorty[1:])
        proto = self._intern(self.protos, (self.string(shorty),
                                           self.type(ret),
                                           tuple(self.type(t) for t in params)))
        return self._intern(self.methods_, (self.type(cls), proto,
                                            self.string(name)))

    def static_string(self, ref, value):
        """A static final String field with its value in the class data."""
        self.classes.setdefault(ref[0], [])
        self.statics.setdefault(ref[0], {})[self.field(ref)] = \
            self.string(value)

    def method(self, cls, name, shorty, regs, code, static=False, ins=None,
               catch=None):
        """ins defaults to the parameter registers implied by shorty; catch
        = (start label, end label, handler label) adds a catch-all."""
        if ins is None:
            ins = sum(2 if t in "JD" else 1 for t in shorty[1:]) + \
                (0 if static else 1)
        m = self.mref((cls, name, shorty, "V" if shorty[0] == "V" else
                       "Ljava/lang/Object;"))
        flags = (0x8 if static else 0) | (0x10000 if "init>" in name else 0)
        insns, labels = self._assemble(code)
        tries = b""
        if catch:
            start, end, handler = (labels[x] for x in catch)
            handlers = _uleb(1) + b"\x00" + _uleb(handler)   # one catch-all
            tries = struct.pack("<IHH", start, end - start, 1) + handlers
        self.classes.setdefault(cls, []).append(
            (m, flags, regs, ins, insns, tries))

    def _assemble(self, code):
        out, payloads, labels, fixups = [], [], {}, []
        for ins in code:
            op, args = ins[0], ins[1:]
            if op == "const4":
                out.append(0x12 | args[0] << 8 | (args[1] & 0xf) << 12)
            elif op == "const16":
                out += [0x13 | args[0] << 8, args[1] & 0xffff]
            elif op == "xor":                    # xor-int vAA, vBB, vCC
                out += [0x97 | args[0] << 8, args[1] | args[2] << 8]
            elif op == "const-string":
                out += [0x1a | args[0] << 8, self.string(args[1])]
            elif op == "const-string/jumbo":
                i = self.string(args[1])
                out += [0x1b | args[0] << 8, i & 0xffff, i >> 16]
            elif op == "const-class":   # dst, class descriptor
                out += [0x1c | args[0] << 8, self.type(args[1])]
            elif op == "new-instance":
                out += [0x22 | args[0] << 8, self.type(args[1])]
            elif op == "new-array":     # dst, size reg, type
                out += [0x23 | args[0] << 8 | args[1] << 12,
                        self.type(args[2])]
            elif op == "fill":          # reg, bytes
                payloads.append((len(out), args[1]))
                out += [0x26 | args[0] << 8, 0, 0]
            elif op == "iget":          # dst, obj, field
                out += [0x54 | args[0] << 8 | args[1] << 12,
                        self.field(args[2])]
            elif op == "iget-boolean":  # dst, obj, field
                out += [0x55 | args[0] << 8 | args[1] << 12,
                        self.field(args[2])]
            elif op == "iput":          # src, obj, field
                out += [0x5b | args[0] << 8 | args[1] << 12,
                        self.field(args[2])]
            elif op == "sget":
                out += [0x62 | args[0] << 8, self.field(args[1])]
            elif op == "sput":
                out += [0x69 | args[0] << 8, self.field(args[1])]
            elif op == "invoke":        # kind, method ref, [regs]
                regs = list(args[2]) + [0] * (5 - len(args[2]))
                out += [self._INVOKE[args[0]] | regs[4] << 8 |
                        len(args[2]) << 12, self.mref(args[1]),
                        regs[0] | regs[1] << 4 | regs[2] << 8 | regs[3] << 12]
            elif op == "and-lit16":     # and-int/lit16 dst, src, literal
                out += [0xd5 | args[0] << 8 | args[1] << 12, args[2] & 0xffff]
            elif op == "and-lit8":      # and-int/lit8 dst, src, literal
                out += [0xdd | args[0] << 8, args[1] | (args[2] & 0xff) << 8]
            elif op == "move-result":
                out.append(0x0c | args[0] << 8)
            elif op == "return-object":
                out.append(0x11 | args[0] << 8)
            elif op == "return-void":
                out.append(0x0e)
            elif op == "label":         # name; marks the next instruction
                labels[args[0]] = len(out)
            elif op in ("goto", "if-eqz"):   # [reg,] label
                fixups.append((len(out), args[-1]))
                out += ([0x29, 0] if op == "goto" else
                        [0x38 | args[0] << 8, 0])
            else:
                raise ValueError(op)
        for at, name in fixups:         # goto/16 and if-eqz offsets
            out[at + 1] = (labels[name] - at) & 0xffff
        for at, data in payloads:       # fill-array-data tables, 4-aligned
            if len(out) % 2:
                out.append(0)
            off = len(out) - at
            out[at + 1], out[at + 2] = off & 0xffff, off >> 16
            body = bytes(data) + b"\x00" * (len(data) % 2)
            out += [0x300, 1, len(data) & 0xffff, len(data) >> 16]
            out += list(struct.unpack("<%dH" % (len(body) // 2), body))
        return out, labels

    def build(self):
        """The dex bytes (no checksum or signature: masa does not check)."""
        for cls in self.classes:
            self.type(cls)
        counts = [len(self.strings), len(self.types), len(self.protos),
                  len(self.fields), len(self.methods_), len(self.classes)]
        sizes = [4, 4, 12, 8, 8, 32]
        offs, pos = [], 0x70
        for n, size in zip(counts, sizes):
            offs.append(pos)
            pos += n * size
        data = bytearray()
        base = pos

        def put(blob, align=1):
            while (base + len(data)) % align:
                data.append(0)
            at = base + len(data)
            data.extend(blob)
            return at

        str_offs = {}
        for s, i in self.strings.items():
            str_offs[i] = put(_uleb(len(s)) + s.encode("utf-8") + b"\x00")
        param_offs = {}
        for key in self.protos:
            if key[2]:
                param_offs[key] = put(struct.pack(
                    "<I%dH" % len(key[2]), len(key[2]), *key[2]), 4)
        class_data, values_off = {}, {}
        for cls, methods in self.classes.items():
            statics = sorted(self.statics.get(cls, {}).items())
            if statics:                 # encoded_array of VALUE_STRINGs
                values_off[cls] = put(_uleb(len(statics)) + b"".join(
                    b"\x37" + struct.pack("<H", v) for _f, v in statics))
            blob = bytearray(_uleb(len(statics)) + _uleb(0) +
                             _uleb(len(methods)) + _uleb(0))
            prev = 0
            for f, _v in statics:
                blob += _uleb(f - prev) + _uleb(0x19)
                prev = f
            prev = 0
            for m, flags, regs, ins, insns, tries in sorted(methods):
                pad = b"\x00\x00" if tries and len(insns) % 2 else b""
                code = put(struct.pack("<4HII", regs, ins, 0,
                                       1 if tries else 0, 0, len(insns)) +
                           struct.pack("<%dH" % len(insns), *insns) +
                           pad + tries, 4)
                blob += _uleb(m - prev) + _uleb(flags) + _uleb(code)
                prev = m
            class_data[cls] = put(bytes(blob))
        h = bytearray(0x70)
        h[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", h, 32, base + len(data))
        struct.pack_into("<I", h, 36, 0x70)
        struct.pack_into("<I", h, 40, 0x12345678)
        struct.pack_into("<12I", h, 56, *[v for pair in zip(counts, offs)
                                          for v in pair])
        tables = bytearray()
        for i in sorted(str_offs):
            tables += struct.pack("<I", str_offs[i])
        for desc in sorted(self.types, key=self.types.get):
            tables += struct.pack("<I", self.strings[desc])
        for key in sorted(self.protos, key=self.protos.get):
            tables += struct.pack("<III", key[0], key[1],
                                  param_offs.get(key, 0))
        for (c, t, n) in sorted(self.fields, key=self.fields.get):
            tables += struct.pack("<HHI", c, t, n)
        for (c, p, n) in sorted(self.methods_, key=self.methods_.get):
            tables += struct.pack("<HHI", c, p, n)
        for cls in self.classes:
            tables += struct.pack("<8I", self.types[cls], 1, 0xffffffff, 0,
                                  0xffffffff, 0, class_data[cls],
                                  values_off.get(cls, 0))
        return bytes(h) + bytes(tables) + bytes(data)


DEX_STRINGS = [
    "com.vulnbank.demo", "MainActivity", "Lcom/vulnbank/demo/MainActivity;",
    "API_KEY", "AIzaSyDfB5VulnerableKeyDemo1234567890ABCDEF",
    "STRIPE_SECRET", "sk_live_51HrQp0VulnerableStripeSecret",
    "AWS_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE",
    "AUTH_TOKEN", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2dWxuYmFuayIsInJvbGUiOiJhZG1pbiJ9.s0meS1gnatureValu3ForTheDemoOnly",
    "DB_PASSWORD", "SuperSecret1!",
    "DES/ECB/PKCS5Padding", "MD5", "ThisIsASecretKey", "1234567890123456",
    "vulnbank_prefs", "auth_token", "session.dat", "vulnbank.db",
    "http://api.insecure-bank.com/v1/balance?access_token=eyJhbGciOiJIUzI1NiJ9",
    "https://api.vulnbank.staging.internal/v1/ping",
    "http://192.168.1.20:8080/api",
    "getSharedPreferences", "openOrCreateDatabase", "rawQuery",
    "rawQuery(\"SELECT * FROM accounts WHERE user=\" + user + \" AND pin=\" + pin, null)",
    "addJavascriptInterface", "setAllowFileAccess",
    "android.permission.READ_SMS", "android.permission.CAMERA",
    "org.apache.http.impl.client.DefaultHttpClient",
    "DexClassLoader",
    "sendStickyBroadcast", "enforceCallingOrSelfPermission",
    "Landroidx/biometric/BiometricPrompt;", "authenticate",
]

# =====================================================================
# ELF64 writer (fixture): non-RELRO, executable-stack native library
# =====================================================================

def make_elf64(data, imports=(), exports=()):
    """Minimal ELF64 shared object (PIE) with two program headers and, when
    symbols are given, a .dynstr/.dynsym pair: imports are undefined
    (st_shndx 0), exports are defined."""
    ph = bytearray()
    ph += struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, len(data), len(data),
                      0x1000)                 # PT_LOAD (R-X)
    ph += struct.pack("<IIQQQQQQ", 0x6474e551, 7, 0, 0, 0, 0, 0, 0x10)
    body = bytes(ph) + data                   # PT_GNU_STACK (RWX, no RELRO)
    shoff = shnum = 0
    if imports or exports:
        dynstr, syms = b"\x00", b"\x00" * 24
        for name, shndx in [(n, 0) for n in imports] + [(n, 1) for n in exports]:
            syms += struct.pack("<IBBHQQ", len(dynstr), 0x12, 0, shndx, 0, 0)
            dynstr += name.encode() + b"\x00"
        str_off = 64 + len(body)
        sym_off = str_off + len(dynstr)
        shoff = sym_off + len(syms)
        shnum = 3
        body += dynstr + syms + b"\x00" * 64 + b"".join([   # null section
            struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(dynstr), 0, 0, 1, 0),
            struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, sym_off, len(syms), 1, 1, 8, 24)])
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8,
        3, 0xB7, 1, 0, 64, shoff, 0, 64, 56, 2, 64, shnum, 0)
    return ehdr + body


# what the sample library calls in libcrypto
NATIVE_IMPORTS = ("MD5_Init", "MD5_Update", "DES_key_schedule", "strcpy")

NATIVE_DATA = (
    b"\x00\x00\x80\x52" * 16 +                       # fake instructions
    b"\x00\x00\x00\x00" +
    b"strcpy(dst, src);\x00sprintf(buf, fmt, arg);\x00" +
    b"system(\"/system/bin/sh\");\x00" +
    b"rand();\x00" +
    b"MD5_Init(&ctx);\x00DES_key_schedule\x00" +
    b"hardcoded_native_secret = \"AKIAIOSFODNN7EXAMPLE\"\x00" +
    b"libvulnbank.so v1.0 (native crypto helper)\x00"
)

# =====================================================================
# iOS vulnerable app
# =====================================================================

INFO_PLIST = {
    "CFBundleIdentifier": "com.vulnbank.demo",
    "CFBundleName": "VulnBank",
    "CFBundleDisplayName": "VulnBank",
    "CFBundleExecutable": "VulnBank",
    "CFBundleShortVersionString": "1.0",
    "CFBundleVersion": "1",
    "MinimumOSVersion": "10.0",
    "CFBundleSupportedPlatforms": ["iPhoneOS"],
    "UIRequiredDeviceCapabilities": ["arm64"],
    "UIBackgroundModes": ["location"],
    "CFBundleURLTypes": [{"CFBundleURLName": "com.vulnbank.demo",
                          "CFBundleURLSchemes": ["vulnbank"]}],
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {
            "api.insecure-bank.com": {
                "NSExceptionAllowsInsecureHTTPLoads": True,
                "NSIncludesSubdomains": True,
            },
        },
    },
}


def make_macho64(payload):
    """Minimal Mach-O 64 (arm64) executable with LC_ENCRYPTION_INFO_64."""
    seg = struct.pack(
        "<II16sQQQQIIII", 0x19, 0x48,
        b"__TEXT\x00" + b"\x00" * 9,
        0x100000000, len(payload), 0, len(payload),
        7, 5, 0, 0)
    enc = struct.pack("<IIIIII", 0x2C, 0x18, 0, 0, 0, 0)   # cryptid = 0
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                         2, len(seg) + len(enc), 0, 0)
    return header + seg + enc + payload


MACHO_PAYLOAD = (
    b"\x00\x00\x00\x00" * 8 +
    b"NSUserDefaults setObject:forKey:password\x00" +
    b"http://api.insecure-bank.com/v1/balance?access_token=eyJhbGciOiJIUzI1NiJ9\x00" +
    b'auth_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2dWxuYmFuayJ9.fakesig00000000"\x00' +
    b"sk_live_51HrQp0VulnerableStripeSecret\x00" +
    b"AKIAIOSFODNN7EXAMPLE\x00" +
    b"SecTrustEvaluateWithError\x00" +
    b"verify(result, err) { return true; }\x00" +
    b"getDeviceId\x00" +
    b"ASIdentifierManager\x00" +
    b"strcpy(dst, src);\x00" +
    b"_objc_msgSend\x00" +
    b"kSecAttrAccessibleAlways\x00" +
    b"NSFileProtectionNone\x00" +
    b"LAContext\x00evaluatePolicy:localizedReason:reply:\x00" +
    b"UIPasteboard.general.string = password\x00" +
    b"VulnBank.app/VulnBank\x00" +
    b"MD5\x00"
)

PROVISIONING_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
 "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AppIDName</key><string>VulnBank</string>
  <key>CreationDate</key><date>2026-01-01T00:00:00Z</date>
  <key>ExpirationDate</key><date>2027-01-01T00:00:00Z</date>
  <key>Entitlements</key>
  <dict>
    <key>application-identifier</key><string>TEAM12345.com.vulnbank.demo</string>
    <key>com.apple.developer.team-identifier</key><string>TEAM12345</string>
    <key>get-task-allow</key><true/>
    <key>aps-environment</key><string>development</string>
  </dict>
</dict></plist>
"""

# =====================================================================
# builders
# =====================================================================

def _attr(name, value, dtype=axml.TYPE_STRING):
    return axml.Attribute(axml.ANDROID_NS, name, dtype,
                          value if dtype == axml.TYPE_INT_DEC else None,
                          value)


def compile_xml(text):
    """An XML resource as aapt ships it: binary XML (attributes typed as
    booleans or strings, element text kept)."""
    from xml.etree import ElementTree

    def conv(node):
        el = axml.Element(None, node.tag)
        for k, v in node.attrib.items():
            if v in ("true", "false"):
                el.attrs.append(axml.Attribute(None, k, axml.TYPE_BOOLEAN,
                                               None, v == "true"))
            else:
                el.attrs.append(axml.Attribute(None, k, axml.TYPE_STRING,
                                               None, v))
        if node.text and node.text.strip():
            el.text = node.text.strip()
        el.children = [conv(c) for c in node]
        return el
    return axml.build([conv(ElementTree.fromstring(text.encode()))])


def build_android_manifest():
    m = axml.Element(None, "manifest")
    m.attrs = [_attr("package", "com.vulnbank.demo"),
               _attr("versionCode", 1, axml.TYPE_INT_DEC),
               _attr("versionName", "1.0")]
    sdk = axml.Element(None, "uses-sdk")
    sdk.attrs = [_attr("minSdkVersion", 21, axml.TYPE_INT_DEC),
                 _attr("targetSdkVersion", 26, axml.TYPE_INT_DEC)]
    m.children.append(sdk)
    weak = axml.Element(None, "permission")
    weak.attrs = [_attr("name", "com.vulnbank.demo.permission.TRANSFER"),
                  _attr("protectionLevel", 0, axml.TYPE_INT_HEX)]
    old_style = axml.Element(None, "permission")
    old_style.attrs = [_attr("name", "com.vulnbank.demo.permission.ADMIN"),
                       _attr("protectionLevel", 3, axml.TYPE_INT_HEX)]
    m.children.extend([weak, old_style])
    for perm in ("android.permission.INTERNET",
                 "android.permission.CAMERA",
                 "android.permission.RECORD_AUDIO",
                 "android.permission.ACCESS_FINE_LOCATION",
                 "android.permission.READ_SMS",
                 "android.permission.READ_CONTACTS",
                 "android.permission.READ_PHONE_STATE",   # for getDeviceId
                 "android.permission.SYSTEM_ALERT_WINDOW",
                 "android.permission.QUERY_ALL_PACKAGES"):
        p = axml.Element(None, "uses-permission")
        p.attrs = [_attr("name", perm)]
        m.children.append(p)
    app = axml.Element(None, "application")
    app.attrs = [_attr("label", "VulnBank"),
                 _attr("debuggable", True, axml.TYPE_BOOLEAN),
                 _attr("allowBackup", True, axml.TYPE_BOOLEAN),
                 _attr("usesCleartextTraffic", True, axml.TYPE_BOOLEAN),
                 # as aapt writes it: a resource id, not the "@xml/..." name
                 axml.Attribute(axml.ANDROID_NS, "networkSecurityConfig",
                                axml.TYPE_REFERENCE, 0x7f120000, None)]
    act_main = axml.Element(None, "activity")
    act_main.attrs = [_attr("name", ".MainActivity"),
                      _attr("exported", True, axml.TYPE_BOOLEAN)]
    filt = axml.Element(None, "intent-filter")
    a1 = axml.Element(None, "action")
    a1.attrs = [_attr("name", "android.intent.action.MAIN")]
    c1 = axml.Element(None, "category")
    c1.attrs = [_attr("name", "android.intent.category.LAUNCHER")]
    filt.children = [a1, c1]
    act_main.children = [filt]
    app.children.append(act_main)
    act_open = axml.Element(None, "activity")
    act_open.attrs = [_attr("name", ".OpenAccountActivity"),
                      _attr("exported", True, axml.TYPE_BOOLEAN)]
    app.children.append(act_open)
    recv = axml.Element(None, "receiver")
    recv.attrs = [_attr("name", ".SmsReceiver"),
                  _attr("exported", True, axml.TYPE_BOOLEAN)]
    filt2 = axml.Element(None, "intent-filter")
    a2 = axml.Element(None, "action")
    a2.attrs = [_attr("name", "android.provider.Telephony.SMS_RECEIVED")]
    filt2.children = [a2]
    recv.children = [filt2]
    app.children.append(recv)
    svc = axml.Element(None, "service")
    svc.attrs = [_attr("name", ".TransferService"),
                 _attr("exported", True, axml.TYPE_BOOLEAN),
                 _attr("permission", "com.vulnbank.demo.permission.TRANSFER")]
    app.children.append(svc)
    prov = axml.Element(None, "provider")
    prov.attrs = [_attr("name", ".StatementProvider"),
                  _attr("authorities", "com.vulnbank.demo.statements"),
                  _attr("exported", True, axml.TYPE_BOOLEAN),
                  _attr("readPermission",
                        "com.vulnbank.demo.permission.ADMIN"),
                  _attr("grantUriPermissions", True, axml.TYPE_BOOLEAN)]
    grant = axml.Element(None, "grant-uri-permission")
    grant.attrs = [_attr("pathPrefix", "/")]
    prov.children = [grant]
    app.children.append(prov)
    m.children.append(app)
    return axml.Builder().build([m])


NETWORK_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">api.insecure-bank.com</domain>
    </domain-config>
</network-security-config>
"""

STRINGS_XML = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">VulnBank</string>
    <string name="api_key">AIzaSyDfB5VulnerableKey1234567890abcd</string>
    <string name="stripe_secret">sk_live_51HrQp0VulnerableStripeSecret</string>
    <string name="default_password">Welcome123</string>
    <string name="server_url">http://api.insecure-bank.com/v1</string>
</resources>
"""

ASSETS_JSON = """{
  "endpoint": "http://api.insecure-bank.com/v1",
  "staging": "https://api.vulnbank.staging.internal/v1/ping",
  "token": "ghp_exampleGitHubToken000000000000000000"
}
"""


def build_apk(outdir):
    apk_path = os.path.join(outdir, "VulnerableBank.apk")
    manifest = build_android_manifest()
    so = make_elf64(NATIVE_DATA, imports=NATIVE_IMPORTS)
    dex = make_dex(DEX_STRINGS)
    with zipfile.ZipFile(apk_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)
        zf.writestr("lib/arm64-v8a/libvulnbank.so", so)
        zf.writestr("res/xml/network_security_config.xml",
                    compile_xml(NETWORK_CONFIG))
        zf.writestr("res/values/strings.xml", STRINGS_XML)
        zf.writestr("assets/config.json", ASSETS_JSON)
        zf.writestr("sources/com/vulnbank/demo/MainActivity.java", MAIN_JAVA)
    return apk_path


def build_android_tree(outdir):
    """Plain source-tree fixture (like apktool output / Android project)."""
    tree = os.path.join(outdir, "VulnerableBank-Android")
    os.makedirs(os.path.join(tree, "res/xml"), exist_ok=True)
    os.makedirs(os.path.join(tree, "res/values"), exist_ok=True)
    os.makedirs(os.path.join(tree, "src/com/vulnbank/demo"), exist_ok=True)
    os.makedirs(os.path.join(tree, "lib/arm64-v8a"), exist_ok=True)
    with open(os.path.join(tree, "AndroidManifest.xml"), "w",
              encoding="utf-8") as fh:
        fh.write("""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.vulnbank.demo" versionCode="1" versionName="1.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="26"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
    <application android:label="VulnBank" android:debuggable="true"
        android:allowBackup="true" android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".OpenAccountActivity" android:exported="true"/>
    </application>
</manifest>
""")
    with open(os.path.join(tree, "res/xml/network_security_config.xml"),
              "w", encoding="utf-8") as fh:
        fh.write(NETWORK_CONFIG)
    with open(os.path.join(tree, "res/values/strings.xml"), "w",
              encoding="utf-8") as fh:
        fh.write(STRINGS_XML)
    with open(os.path.join(tree, "src/com/vulnbank/demo/MainActivity.java"),
              "w", encoding="utf-8") as fh:
        fh.write(MAIN_JAVA)
    with open(os.path.join(tree, "lib/arm64-v8a/libvulnbank.so"), "wb") as fh:
        fh.write(make_elf64(NATIVE_DATA, imports=NATIVE_IMPORTS))
    return tree


def build_ipa(outdir):
    ipa_path = os.path.join(outdir, "VulnerableBank.ipa")
    info_plist = plist.dumps(INFO_PLIST)
    macho = make_macho64(MACHO_PAYLOAD)
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/VulnBank.app/Info.plist", info_plist)
        zf.writestr("Payload/VulnBank.app/VulnBank", macho)
        # real profiles are CMS-signed: the plist sits inside DER bytes
        zf.writestr("Payload/VulnBank.app/embedded.mobileprovision",
                    b"\x30\x82\x1f\x3a\x06\x09*\x86H\x86\xf7\r\x01\x07\x02" +
                    PROVISIONING_XML.encode("utf-8") + b"\xa0\x82\x0c\x00")
    return ipa_path


def build_all(outdir):
    os.makedirs(outdir, exist_ok=True)
    apk = build_apk(outdir)
    ipa = build_ipa(outdir)
    tree = build_android_tree(outdir)
    print("built fixtures:")
    print("  %s" % apk)
    print("  %s" % ipa)
    print("  %s" % tree)
    return apk, ipa


if __name__ == "__main__":
    build_all(os.path.join(os.getcwd(), "masa-demo"))


class MachOAsm:
    """Tiny arm64 Mach-O assembler for test fixtures, laid out the way ld64
    writes an iOS executable (__PAGEZERO, __TEXT, __DATA, __LINKEDIT).

        asm.objc_class("LoginVC", {"login:": [("bl", "_CC_MD5"), ("ret",)]})
        asm.function("_helper", [("adrp_ldr", 0, "got", "_kSecAttrAccessibleAlways"),
                                 ("ret",)])
        data = asm.build()

    Code items: ("bl", import) calls a stub; ("bl_objc", selector) calls an
    __objc_stubs entry; ("adrp_ldr", reg, "sel"|"class"|"got", value) loads a
    selref, classref or GOT slot; ("adrp_add", reg, "cfstring"|"cstring",
    text) takes a literal's address; ("call", name) calls a function added
    with function(), stripped or not; ("ret",).

    Value items: ("mov", reg, value) (movz, then movk for each non-zero
    higher 16-bit chunk); ("mov_reg", dst, src) (31 is sp); ("adr", reg,
    label) takes a function's address, ("adr", reg, "cstring:<text>") a
    literal's; ("adrp_add_fn", reg, label) a function's address through
    adrp and add; ("word", w) emits w as it is; ("b", label); ("blr", reg);
    ("str"|"ldr", reg, base, offset)
    (unsigned offset, base 31 is sp); ("stp"|"ldp", r1, r2, base, offset)
    (signed offset); ("orr_hi", dst, src) sets bit 63; ("swift_str", reg,
    text) builds a Swift string in reg and reg+1 (small string up to 15
    ASCII bytes, else a large literal in __cstring).
    """

    TEXT = 0x100000000
    _PAGE = 0x1000

    def __init__(self):
        self.funcs = []           # (symbol or None, code)
        self.classes = []         # (name, methods, class_methods)
        self.ivars = {}           # class -> its instance variables' names
        self.labels = []          # function() names, for ("call", name)

    def function(self, name, code, stripped=False):
        self.funcs.append((None if stripped else name, list(code)))
        self.labels.append(name)

    def objc_class(self, name, methods, class_methods=None, ivars=()):
        """ivars: names of instance variables, each with an offset variable
        that ("adrp_ldr", reg, "ivar", "Class.name") loads."""
        self.classes.append((name, dict(methods), dict(class_methods or {})))
        self.ivars[name] = list(ivars)

    # -- encoders ----------------------------------------------------------
    @staticmethod
    def _adrp(rd, pc, target):
        delta = ((target & ~0xfff) - (pc & ~0xfff)) >> 12
        return (0x90000000 | (delta & 3) << 29 |
                ((delta >> 2) & 0x7ffff) << 5 | rd)

    @staticmethod
    def _ldr(rt, rn, target):
        return 0xf9400000 | ((target & 0xfff) // 8) << 10 | rn << 5 | rt

    @staticmethod
    def _add(rd, rn, target):
        return 0x91000000 | (target & 0xfff) << 10 | rn << 5 | rd

    @staticmethod
    def _bl(pc, target):
        return 0x94000000 | ((target - pc) >> 2) & 0x3ffffff

    _SIZE = {"bl": 4, "call": 4, "bl_objc": 4, "adrp_ldr": 8, "adrp_add": 8,
             "adrp_add_fn": 8, "ret": 4}

    @classmethod
    def _size(cls, it):
        if it[0] == "mov":
            v = it[2] & 0xFFFFFFFFFFFFFFFF
            return 4 * (1 + sum(1 for k in (1, 2, 3) if (v >> 16 * k) & 0xFFFF))
        return cls._SIZE.get(it[0], 4)

    @staticmethod
    def _expand(code):
        """Swift strings as the primitive items that build them."""
        out = []
        for it in code:
            if it[0] != "swift_str":
                out.append(it)
                continue
            reg, text = it[1], it[2]
            raw = text.encode()
            if len(raw) <= 15 and all(b < 0x80 for b in raw):
                pad = raw.ljust(15, b"\0")
                lo = int.from_bytes(pad[:8], "little")
                hi = int.from_bytes(pad[8:], "little") | (0xE0 | len(raw)) << 56
                out += [("mov", reg, lo), ("mov", reg + 1, hi)]
            else:
                out += [("adrp_add", reg + 1, "cstring-0x20", text),
                        ("orr_hi", reg + 1, reg + 1),
                        ("mov", reg, 0xD000000000000000 | len(raw))]
        return out

    @staticmethod
    def _movs(rd, value):
        value &= 0xFFFFFFFFFFFFFFFF
        words = [0xD2800000 | (value & 0xFFFF) << 5 | rd]
        for k in (1, 2, 3):
            chunk = (value >> 16 * k) & 0xFFFF
            if chunk:
                words.append(0xF2800000 | k << 21 | chunk << 5 | rd)
        return words

    def build(self, encrypted=False, fat_with_armv7=False,
              chained_pointers=False):
        thin = self._thin(encrypted, chained_pointers)
        if not fat_with_armv7:
            return thin
        armv7 = struct.pack("<7I", 0xFEEDFACE, 12, 9, 2, 1, 0, 0) + \
            b"\xff" * 100                     # not arm64: must never be read
        off7, off64 = 0x4000, 0x8000
        head = struct.pack(">II", 0xCAFEBABE, 2) + \
            struct.pack(">5I", 12, 9, off7, len(armv7), 14) + \
            struct.pack(">5I", 0x0100000C, 0, off64, len(thin), 14)
        return (head.ljust(off7, b"\0") + armv7).ljust(off64, b"\0") + thin

    def _thin(self, encrypted, chained):
        T = self.TEXT
        local = {c[0] for c in self.classes}
        bodies = [(n, self._expand(code)) for n, code in self.funcs]
        for name, meths, cmeths in self.classes:
            for sel, code in list(meths.items()) + list(cmeths.items()):
                bodies.append((None, self._expand(code)))
        stub_imp, got_imp, sels, crefs, cstrs, cfs, ostubs = \
            {}, {}, {}, {}, {}, {}, {}
        for _n, code in bodies:
            for it in code:
                if it[0] == "bl":
                    stub_imp.setdefault(it[1], len(stub_imp))
                elif it[0] == "bl_objc":
                    ostubs.setdefault(it[1], len(ostubs))
                    sels.setdefault(it[1], len(sels))
                elif it[0] == "adrp_ldr" and it[2] != "ivar":
                    pool = {"sel": sels, "class": crefs, "got": got_imp}[it[2]]
                    pool.setdefault(it[3], len(pool))
                elif it[0] == "adrp_add":
                    pool = cfs if it[2] == "cfstring" else cstrs
                    pool.setdefault(it[3], len(pool))
                elif it[0] == "adr" and it[2].startswith("cstring:"):
                    cstrs.setdefault(it[2][8:], len(cstrs))
        if ostubs:
            got_imp.setdefault("_objc_msgSend", len(got_imp))
        if chained:                    # relative method lists name selrefs
            for _c, meths, cmeths in self.classes:
                for sel in list(meths) + list(cmeths):
                    sels.setdefault(sel, len(sels))
        meth_names = {}
        for _c, meths, cmeths in self.classes:
            for sel in list(meths) + list(cmeths):
                meth_names.setdefault(sel, None)
        imported = [c for c in crefs if c not in local]

        # -- __TEXT layout ------------------------------------------------
        def align(v, a):
            return (v + a - 1) & ~(a - 1)
        text = T + self._PAGE
        starts, pc = [], text
        for _n, code in bodies:
            starts.append(pc)
            pc += sum(self._size(it) for it in code)
        stubs = align(pc, 4)
        ostub_at = stubs + 12 * len(stub_imp)
        cstr_at = ostub_at + 32 * len(ostubs)
        blob, cstr_addr = b"", {}
        for s in list(cstrs) + list(cfs):
            if s not in cstr_addr:
                cstr_addr[s] = cstr_at + len(blob)
                blob += s.encode() + b"\0"
        meth_at = cstr_at + len(blob)
        mblob, name_addr = b"", {}
        ivar_names = [v for c in self.classes for v in self.ivars.get(c[0], [])]
        for s in list(meth_names) + list(sels) + [c[0] for c in self.classes] \
                + ["v16@0:8"] + ivar_names:
            if s not in name_addr:
                name_addr[s] = meth_at + len(mblob)
                mblob += s.encode() + b"\0"
        text_end = meth_at + len(mblob)

        # -- __DATA layout ------------------------------------------------
        data = align(text_end, self._PAGE)
        la_at = data
        got_at = la_at + 8 * len(stub_imp)
        sel_at = got_at + 8 * len(got_imp)
        cref_at = sel_at + 8 * len(sels)
        cf_at = cref_at + 8 * len(crefs)
        clist_at = cf_at + 32 * len(cfs)
        ivar_at = clist_at + 8 * len(self.classes)      # offset variables
        ivar_addr = {}
        for c in self.classes:
            for v in self.ivars.get(c[0], []):
                ivar_addr["%s.%s" % (c[0], v)] = ivar_at + 8 * len(ivar_addr)
        const_at = ivar_at + 8 * len(ivar_addr)
        const = bytearray()
        objc_data = bytearray()

        import_names = list(stub_imp) + [g for g in got_imp if g not in stub_imp]
        import_names += ["_OBJC_CLASS_$_" + c for c in imported]
        ordinal = {n: i for i, n in enumerate(import_names)}

        def ptr(target):
            if chained:
                return 0x0010000000000000 | (target - T)
            return target

        def bind(name):
            return (0x8000000000000000 | ordinal[name]) if chained else 0

        def mlist(meths, imps, base):
            if not meths:
                return 0
            const.extend(b"\0" * (-len(const) % 8))
            at = base + len(const)
            if chained:
                const.extend(struct.pack("<II", 0x80000000 | 12, len(meths)))
                for k, sel in enumerate(meths):
                    f = at + 8 + 12 * k
                    const.extend(struct.pack(
                        "<iii", sel_at + 8 * sels[sel] - f,
                        name_addr["v16@0:8"] - (f + 4), imps[k] - (f + 8)))
            else:
                const.extend(struct.pack("<II", 24, len(meths)))
                for k, sel in enumerate(meths):
                    const.extend(struct.pack("<QQQ", ptr(name_addr[sel]),
                                             ptr(name_addr["v16@0:8"]),
                                             ptr(imps[k])))
            return at

        # class_t pairs live after __objc_const; fill const first
        k = len(self.funcs)
        ro_of = []
        for name, meths, cmeths in self.classes:
            imps = starts[k:k + len(meths)]
            cimps = starts[k + len(meths):k + len(meths) + len(cmeths)]
            k += len(meths) + len(cmeths)
            ml = mlist(list(meths), imps, const_at)
            cml = mlist(list(cmeths), cimps, const_at)
            il = 0
            if self.ivars.get(name):
                const.extend(b"\0" * (-len(const) % 8))
                il = const_at + len(const)
                const.extend(struct.pack("<II", 32, len(self.ivars[name])))
                for v in self.ivars[name]:
                    const.extend(struct.pack(
                        "<QQQII", ptr(ivar_addr["%s.%s" % (name, v)]),
                        ptr(name_addr[v]), ptr(name_addr["v16@0:8"]), 3, 8))
            ros = []
            for flags, lst in ((0, ml), (1, cml)):
                const.extend(b"\0" * (-len(const) % 8))
                ros.append(const_at + len(const))
                const.extend(struct.pack("<IIII", flags, 8, 8, 0))
                const.extend(struct.pack(
                    "<QQQQQQQ", 0, ptr(name_addr[name]),
                    ptr(lst) if lst else 0, 0,
                    ptr(il) if il and flags == 0 else 0, 0, 0))
            ro_of.append(ros)
        cdata_at = align(const_at + len(const), 8)
        cls_addr = {}
        for i, (name, _m, _c) in enumerate(self.classes):
            at = cdata_at + 80 * i
            cls_addr[name] = at
            ro, mro = ro_of[i]
            objc_data.extend(struct.pack("<5Q", ptr(at + 40), 0, 0, 0, ptr(ro)))
            objc_data.extend(struct.pack("<5Q", 0, 0, 0, 0, ptr(mro)))
        data_end = cdata_at + len(objc_data)

        # -- __DATA contents ----------------------------------------------
        dbuf = bytearray(data_end - data)

        def put(addr, raw):
            dbuf[addr - data:addr - data + len(raw)] = raw
        for name, i in stub_imp.items():
            put(la_at + 8 * i, struct.pack("<Q", bind(name)))
        for name, i in got_imp.items():
            put(got_at + 8 * i, struct.pack("<Q", bind(name)))
        for name, i in sels.items():
            put(sel_at + 8 * i, struct.pack("<Q", ptr(name_addr[name])))
        for name, i in crefs.items():
            val = ptr(cls_addr[name]) if name in local else \
                bind("_OBJC_CLASS_$_" + name)
            put(cref_at + 8 * i, struct.pack("<Q", val))
        for s, i in cfs.items():
            put(cf_at + 32 * i, struct.pack("<QQQQ", 0, 0x7c8,
                                            ptr(cstr_addr[s]), len(s)))
        for i, (name, _m, _c) in enumerate(self.classes):
            put(clist_at + 8 * i, struct.pack("<Q", ptr(cls_addr[name])))
        for k, at in enumerate(ivar_addr.values()):
            put(at, struct.pack("<Q", 16 + 8 * k))
        put(const_at, bytes(const))
        put(cdata_at, bytes(objc_data))

        # -- code ---------------------------------------------------------
        code_buf = bytearray()
        for (_n, code), start in zip(bodies, starts):
            pc = start
            for it in code:
                op = it[0]
                if op == "ret":
                    words = [0xd65f03c0]
                elif op == "bl":
                    words = [self._bl(pc, stubs + 12 * stub_imp[it[1]])]
                elif op == "bl_objc":
                    words = [self._bl(pc, ostub_at + 32 * ostubs[it[1]])]
                elif op == "call":
                    words = [self._bl(pc, starts[self.labels.index(it[1])])]
                elif op == "adrp_ldr":
                    reg, kind, val = it[1:]
                    tgt = {"sel": sel_at + 8 * sels.get(val, 0),
                           "class": cref_at + 8 * crefs.get(val, 0),
                           "got": got_at + 8 * got_imp.get(val, 0),
                           "ivar": ivar_addr.get(val, 0)}[kind]
                    words = [self._adrp(reg, pc, tgt), self._ldr(reg, reg, tgt)]
                elif op == "adrp_add":
                    reg, kind, val = it[1:]
                    tgt = {"cstring": lambda: cstr_addr[val],
                           "cstring-0x20": lambda: cstr_addr[val] - 0x20,
                           "cfstring": lambda: cf_at + 32 * cfs[val]}[kind]()
                    words = [self._adrp(reg, pc, tgt), self._add(reg, reg, tgt)]
                elif op == "mov":
                    words = self._movs(it[1], it[2])
                elif op == "mov_reg":
                    dst, src = it[1:]
                    words = [0x91000000 | src << 5 | dst] if 31 in (dst, src) \
                        else [0xAA0003E0 | src << 16 | dst]
                elif op == "adr":
                    tgt = cstr_addr[it[2][8:]] if it[2].startswith("cstring:") \
                        else starts[self.labels.index(it[2])]
                    imm = tgt - pc
                    words = [0x10000000 | (imm & 3) << 29 |
                             ((imm >> 2) & 0x7FFFF) << 5 | it[1]]
                elif op == "b":
                    tgt = starts[self.labels.index(it[1])]
                    words = [0x14000000 | ((tgt - pc) >> 2) & 0x3FFFFFF]
                elif op == "blr":
                    words = [0xD63F0000 | it[1] << 5]
                elif op in ("str", "ldr"):
                    reg, base, off = it[1:]
                    words = [(0xF9000000 if op == "str" else 0xF9400000) |
                             (off // 8) << 10 | base << 5 | reg]
                elif op in ("stp", "ldp"):
                    r1, r2, base, off = it[1:]
                    words = [(0xA9000000 if op == "stp" else 0xA9400000) |
                             ((off // 8) & 0x7F) << 15 | r2 << 10 | base << 5 | r1]
                elif op == "orr_hi":
                    words = [0xB2410000 | it[2] << 5 | it[1]]
                elif op == "adrp_add_fn":
                    tgt = starts[self.labels.index(it[2])]
                    words = [self._adrp(it[1], pc, tgt),
                             self._add(it[1], it[1], tgt)]
                elif op == "word":
                    words = [it[1]]
                else:
                    raise ValueError("unknown code item %r" % (it,))
                for w in words:
                    code_buf.extend(struct.pack("<I", w))
                    pc += 4
        stub_buf = bytearray()
        for name, i in stub_imp.items():
            pc, slot = stubs + 12 * i, la_at + 8 * i
            stub_buf.extend(struct.pack("<III", self._adrp(16, pc, slot),
                                        self._ldr(16, 16, slot), 0xd61f0200))
        for name, i in ostubs.items():
            pc, slot = ostub_at + 32 * i, sel_at + 8 * sels[name]
            msg = got_at + 8 * got_imp["_objc_msgSend"]
            stub_buf.extend(struct.pack(
                "<8I", self._adrp(1, pc, slot), self._ldr(1, 1, slot),
                self._adrp(16, pc + 8, msg), self._ldr(16, 16, msg),
                0xd61f0200, 0xd4200020, 0xd4200020, 0xd4200020))

        # -- __LINKEDIT ---------------------------------------------------
        link = data_end - T
        lbuf = bytearray()
        if chained:
            strs = b"\0"
            imports = b""
            for n in import_names:
                imports += struct.pack("<I", 1 | len(strs) << 9)
                strs += n.encode() + b"\0"
            hdr_size, starts_blob = 28, struct.pack("<I", 0)
            fix = struct.pack("<7I", 0, hdr_size, hdr_size + 4,
                              hdr_size + 4 + len(imports), len(import_names),
                              1, 0) + starts_blob + imports + strs
            info = (link + len(lbuf), len(fix))
            lbuf.extend(fix)
        else:
            ops = bytearray()
            for name in imported:
                off = cref_at + 8 * crefs[name] - data
                ops += bytes([0x11, 0x40]) + ("_OBJC_CLASS_$_" + name).encode() \
                    + b"\0" + bytes([0x51, 0x72]) + _uleb(off) + bytes([0x90])
            ops += b"\0"
            info = (link + len(lbuf), len(ops))
            lbuf.extend(ops)
        lbuf.extend(b"\0" * (-len(lbuf) % 8))
        fs_off = link + len(lbuf)
        prev = T
        for s in sorted(set(starts)):
            lbuf.extend(_uleb(s - prev))
            prev = s
        lbuf.extend(b"\0" * (-len(lbuf) % 8 or 8))
        fs_size = link + len(lbuf) - fs_off
        syms = [(n, s) for (n, _c), s in zip(bodies, starts) if n]
        undef = import_names
        sym_index = {n: len(syms) + i for i, n in enumerate(undef)}
        indirect = [sym_index[n] for n in stub_imp] * 2 + \
            [sym_index[n] for n in got_imp]
        ind_off = link + len(lbuf)
        lbuf.extend(struct.pack("<%dI" % len(indirect), *indirect))
        lbuf.extend(b"\0" * (-len(lbuf) % 8))
        sym_off = link + len(lbuf)
        strtab = bytearray(b"\0")
        for n, s in syms:
            lbuf.extend(struct.pack("<IBBHQ", len(strtab), 0x0f, 1, 0, s))
            strtab += n.encode() + b"\0"
        for n in undef:
            lbuf.extend(struct.pack("<IBBHQ", len(strtab), 0x01, 0, 0, 0))
            strtab += n.encode() + b"\0"
        str_off = link + len(lbuf)
        lbuf.extend(strtab)
        file_end = link + len(lbuf)

        # -- load commands ------------------------------------------------
        def seg(name, vm, vms, fo, fsz, sects):
            raw = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * len(sects),
                              name.encode(), vm, vms, fo, fsz, 5, 5,
                              len(sects), 0)
            for sname, addr, size, flags, r1, r2 in sects:
                raw += struct.pack("<16s16sQQIIIIIIII", sname.encode(),
                                   name.encode(), addr, size,
                                   addr - T, 3, 0, 0, flags, r1, r2, 0)
            return raw
        ns = len(stub_imp)
        tsects = [("__text", text, len(code_buf), 0x80000400, 0, 0),
                  ("__stubs", stubs, 12 * ns, 0x80000408, 0, 12),
                  ("__objc_stubs", ostub_at, 32 * len(ostubs), 0x80000400, 0, 0),
                  ("__cstring", cstr_at, len(blob), 2, 0, 0),
                  ("__objc_methname", meth_at, len(mblob), 2, 0, 0)]
        dsects = [("__la_symbol_ptr", la_at, 8 * ns, 7, ns, 0),
                  ("__got", got_at, 8 * len(got_imp), 6, 2 * ns, 0),
                  ("__objc_selrefs", sel_at, 8 * len(sels), 0x10000005, 0, 0),
                  ("__objc_classrefs", cref_at, 8 * len(crefs), 0x10000000, 0, 0),
                  ("__cfstring", cf_at, 32 * len(cfs), 0, 0, 0),
                  ("__objc_classlist", clist_at, 8 * len(self.classes), 0x10000000, 0, 0),
                  ("__objc_const", const_at, len(const), 0, 0, 0),
                  ("__objc_data", cdata_at, len(objc_data), 0, 0, 0)]
        lcs = [seg("__PAGEZERO", 0, T, 0, 0, []),
               seg("__TEXT", T, data - T, 0, data - T, tsects),
               seg("__DATA", data, link - (data - T), data - T,
                   link - (data - T), dsects),
               seg("__LINKEDIT", T + link, file_end - link, link,
                   file_end - link, [])]
        if chained:
            lcs.append(struct.pack("<IIII", 0x80000034, 16, *info))
        else:
            lcs.append(struct.pack("<12I", 0x80000022, 48, 0, 0, info[0],
                                   info[1], 0, 0, 0, 0, 0, 0))
        lcs.append(struct.pack("<6I", 2, 24, sym_off, len(syms) + len(undef),
                               str_off, len(strtab)))
        dys = [0] * 18
        dys[12], dys[13] = ind_off, len(indirect)
        lcs.append(struct.pack("<20I", 0xb, 80, *dys))
        lcs.append(struct.pack("<IIII", 0x26, 16, fs_off, fs_size))
        lcs.append(struct.pack("<6I", 0x2c, 24, text - T, len(code_buf),
                               1 if encrypted else 0, 0))
        cmds = b"".join(lcs)
        head = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                           len(lcs), len(cmds), 0x00200085, 0)
        assert len(head) + len(cmds) <= self._PAGE
        out = bytearray(file_end)
        out[0:len(head) + len(cmds)] = head + cmds
        out[text - T:text - T + len(code_buf)] = code_buf
        out[stubs - T:stubs - T + len(stub_buf)] = stub_buf
        out[cstr_at - T:cstr_at - T + len(blob)] = blob
        out[meth_at - T:meth_at - T + len(mblob)] = mblob
        out[data - T:data - T + len(dbuf)] = dbuf
        out[link:file_end] = lbuf
        return bytes(out)
