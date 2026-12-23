"""A Frida script that watches, at run time, exactly the APIs masa's static
findings point at: the cipher a finding says is ECB gets its key and IV
logged, the preference key it says holds a password gets its value logged.

masa only writes the script; the tester runs it on their own device:
    frida -U -f <package or bundle id> -l hooks.js
"""

from collections import OrderedDict
from typing import Dict, Iterable, List, Optional

_ANDROID_HELPERS = r"""
function hex(bytes) {
  if (bytes === null) return "null";
  return Array.prototype.map.call(bytes, function (x) {
    return ("0" + (x & 0xff).toString(16)).slice(-2);
  }).join("");
}
function stack() {
  return Java.use("android.util.Log").getStackTraceString(
    Java.use("java.lang.Exception").$new());
}
function hookAll(cls, method, onCall) {
  var C;
  try { C = Java.use(cls); } catch (e) { return; }  // not in this app
  C[method].overloads.forEach(function (o) {
    o.implementation = function () {
      onCall.call(this, arguments);
      return o.apply(this, arguments);
    };
  });
}
"""

_IOS_HELPERS = r"""
function exp(name) {
  return Module.findGlobalExportByName ? Module.findGlobalExportByName(name)
                                       : Module.findExportByName(null, name);
}
function hexAt(p, n) {
  if (p.isNull()) return "null";
  return Array.prototype.map.call(new Uint8Array(p.readByteArray(n)),
    function (x) { return ("0" + x.toString(16)).slice(-2); }).join("");
}
function str(p) { return p.isNull() ? "nil" : new ObjC.Object(p).toString(); }
function method(cls, sel, callbacks) {
  var C = ObjC.classes[cls];
  if (C && C[sel]) Interceptor.attach(C[sel].implementation, callbacks);
}
function native(name, callbacks) {
  var p = exp(name);
  if (p) Interceptor.attach(p, callbacks);
}
"""

# hook name -> JavaScript defining function hook_<name>()
_ANDROID = {
    "cipher": r"""
function hook_cipher() {
  hookAll("javax.crypto.Cipher", "getInstance", function (a) {
    console.log("[masa] Cipher.getInstance(" + a[0] + ")\n" + stack());
  });
  hookAll("javax.crypto.Cipher", "init", function (a) {
    var key = a.length > 1 && a[1] !== null && a[1].getEncoded ?
      hex(a[1].getEncoded()) : "?";
    var iv = "";
    if (a.length > 2 && a[2] !== null) {
      try { iv = hex(Java.cast(a[2],
        Java.use("javax.crypto.spec.IvParameterSpec")).getIV()); } catch (e) {}
    }
    console.log("[masa] Cipher.init " + this.getAlgorithm() + " mode=" + a[0] +
                " key=" + key + (iv ? " iv=" + iv : ""));
  });
}""",
    "digest": r"""
function hook_digest() {
  hookAll("java.security.MessageDigest", "getInstance", function (a) {
    console.log("[masa] MessageDigest.getInstance(" + a[0] + ")\n" + stack());
  });
}""",
    "prefs": r"""
function hook_prefs() {
  hookAll("android.app.SharedPreferencesImpl$EditorImpl", "putString",
    function (a) {
      console.log("[masa] SharedPreferences.putString(" + a[0] + ", " +
                  a[1] + ")");
    });
}""",
    "log": r"""
function hook_log() {
  ["v", "d", "i", "w", "e"].forEach(function (level) {
    hookAll("android.util.Log", level, function (a) {
      console.log("[masa] Log." + level + "(" + a[0] + ", " + a[1] + ")");
    });
  });
}""",
    "sql": r"""
function hook_sql() {
  ["rawQuery", "execSQL"].forEach(function (m) {
    hookAll("android.database.sqlite.SQLiteDatabase", m, function (a) {
      console.log("[masa] SQLiteDatabase." + m + "(" + a[0] + ")");
    });
  });
}""",
    "webview": r"""
function hook_webview() {
  hookAll("android.webkit.WebView", "loadUrl", function (a) {
    console.log("[masa] WebView.loadUrl(" + a[0] + ")\n" + stack());
  });
  hookAll("android.webkit.WebView", "addJavascriptInterface", function (a) {
    console.log("[masa] WebView.addJavascriptInterface(" + a[1] + ")");
  });
}""",
    "url": r"""
function hook_url() {
  hookAll("java.net.URL", "$init", function (a) {
    var u = "" + a[a.length - 1];
    if (u.indexOf("http://") === 0) console.log("[masa] new URL(" + u + ")");
  });
}""",
    "trust": r"""
function hook_trust() {
  hookAll("javax.net.ssl.SSLContext", "init", function (a) {
    var tms = a[1] === null ? "default" :
      Array.prototype.map.call(a[1], function (t) {
        return t.$className;
      }).join(", ");
    console.log("[masa] SSLContext.init trust managers: " + tms);
  });
  hookAll("android.webkit.SslErrorHandler", "proceed", function () {
    console.log("[masa] SslErrorHandler.proceed(): TLS error ignored\n" +
                stack());
  });
}""",
    "clipboard": r"""
function hook_clipboard() {
  hookAll("android.content.ClipboardManager", "setPrimaryClip", function (a) {
    console.log("[masa] ClipboardManager.setPrimaryClip(" + a[0] + ")");
  });
}""",
    "external": r"""
function hook_external() {
  ["getExternalStorageDirectory", "getExternalStoragePublicDirectory"]
    .forEach(function (m) {
      hookAll("android.os.Environment", m, function () {
        console.log("[masa] Environment." + m + "()\n" + stack());
      });
    });
}""",
    "extras": r"""
function hook_extras() {
  hookAll("android.content.Intent", "getStringExtra", function (a) {
    console.log("[masa] Intent.getStringExtra(" + a[0] + ") = " +
                this.getExtras());
  });
}""",
    "biometric": r"""
function hook_biometric() {
  // the overload taking a CryptoObject has one more argument
  [["android.hardware.biometrics.BiometricPrompt", 3],
   ["androidx.biometric.BiometricPrompt", 1]].forEach(function (c) {
    hookAll(c[0], "authenticate", function (a) {
      console.log("[masa] " + c[0] + ".authenticate, " + (a.length > c[1] ?
        "with a CryptoObject" : "no CryptoObject: a hooked callback unlocks"));
    });
  });
}""",
}

_IOS = {
    "cccrypt": r"""
function hook_cccrypt() {
  native("CCCrypt", { onEnter: function (a) {
    var keyLen = a[4].toInt32();
    console.log("[masa] CCCrypt op=" + a[0].toInt32() + " alg=" +
                a[1].toInt32() + " options=" + a[2].toInt32() + " key=" +
                hexAt(a[3], keyLen) + " iv=" + hexAt(a[5], 16));
  }});
}""",
    "ccdigest": r"""
function hook_ccdigest() {
  ["CC_MD5", "CC_SHA1"].forEach(function (name) {
    native(name, { onEnter: function (a) {
      console.log("[masa] " + name + "(" + a[1].toInt32() + " bytes)");
    }});
  });
}""",
    "defaults": r"""
function hook_defaults() {
  method("NSUserDefaults", "- setObject:forKey:", { onEnter: function (a) {
    console.log("[masa] NSUserDefaults set " + str(a[3]) + " = " + str(a[2]));
  }});
}""",
    "keychain": r"""
function hook_keychain() {
  native("SecItemAdd", { onEnter: function (a) {
    console.log("[masa] SecItemAdd " + str(a[0]));
  }});
}""",
    "write": r"""
function hook_write() {
  method("NSData", "- writeToFile:atomically:", { onEnter: function (a) {
    console.log("[masa] NSData writeToFile:" + str(a[2]));
  }});
  method("NSDictionary", "- writeToFile:atomically:", { onEnter: function (a) {
    console.log("[masa] NSDictionary writeToFile:" + str(a[2]) + " " +
                str(a[0]));
  }});
}""",
    "nsurl": r"""
function hook_nsurl() {
  method("NSURL", "+ URLWithString:", { onEnter: function (a) {
    var u = str(a[2]);
    if (u.indexOf("http://") === 0) console.log("[masa] NSURL " + u);
  }});
}""",
    "nslog": r"""
function hook_nslog() {
  native("NSLog", { onEnter: function (a) {
    console.log("[masa] NSLog " + str(a[0]));
  }});
}""",
    "pasteboard": r"""
function hook_pasteboard() {
  method("UIPasteboard", "- setString:", { onEnter: function (a) {
    console.log("[masa] UIPasteboard setString: " + str(a[2]));
  }});
}""",
    "sqlite": r"""
function hook_sqlite() {
  native("sqlite3_prepare_v2", { onEnter: function (a) {
    console.log("[masa] sqlite3_prepare_v2 " + a[1].readUtf8String());
  }});
}""",
    "biometric": r"""
function hook_biometric() {
  method("LAContext", "- evaluatePolicy:localizedReason:reply:", {
    onEnter: function (a) {
      console.log("[masa] LAContext evaluatePolicy:" + a[2].toInt32() +
                  " (the reply block decides; no key is unlocked)");
    }});
}""",
    "webview": r"""
function hook_webview() {
  method("WKWebView", "- loadRequest:", { onEnter: function (a) {
    console.log("[masa] WKWebView loadRequest: " + str(a[2]));
  }});
  method("WKWebView", "- loadHTMLString:baseURL:", { onEnter: function (a) {
    console.log("[masa] WKWebView loadHTMLString: " + str(a[2]).slice(0, 200));
  }});
}""",
}

# rule id -> hook, per platform
RULES: Dict[str, Dict[str, str]] = {
    "android": {
        **dict.fromkeys(("CRY-001", "CRY-004", "CRY-005", "CRY-006",
                         "CRY-008", "CRY-011"), "cipher"),
        "CRY-002": "digest", "CRY-003": "digest",
        "STO-001": "prefs", "LOG-001": "log",
        "INP-001": "sql", "STO-004": "sql",
        **dict.fromkeys(("INP-004", "NET-012", "NET-013", "NET-018"),
                        "webview"),
        "NET-001": "url",
        **dict.fromkeys(("NET-004", "NET-005", "NET-007"), "trust"),
        "PRI-004": "clipboard", "STO-003": "external",
        **dict.fromkeys(("IPC-001", "INP-002", "IPC-008"), "extras"),
        "ATH-003": "biometric",
    },
    "ios": {
        **dict.fromkeys(("CRY-001", "CRY-004", "CRY-005", "CRY-006",
                         "CRY-008", "CRY-011"), "cccrypt"),
        "CRY-002": "ccdigest", "CRY-003": "ccdigest",
        "STO-006": "defaults", "STO-008": "keychain",
        "STO-007": "write", "STO-009": "write",
        "NET-001": "nsurl", "LOG-001": "nslog", "PRI-004": "pasteboard",
        "INP-001": "sqlite", "STO-004": "sqlite",
        "ATH-003": "biometric", "NET-018": "webview",
    },
}


def script(findings: Iterable, platform: str) -> Optional[str]:
    """The script for these findings, or None when none has a hook."""
    rules = RULES.get(platform, {})
    hooks: "OrderedDict[str, List]" = OrderedDict()
    for f in findings:
        hook = rules.get(f.rule.id)
        if hook:
            hooks.setdefault(hook, []).append(f)
    if not hooks:
        return None
    bodies = _ANDROID if platform == "android" else _IOS
    out = ["// Written by masa from its static findings. Run it yourself:",
           "//   frida -U -f <app id> -l <this file>",
           _ANDROID_HELPERS if platform == "android" else _IOS_HELPERS]
    for hook, found in hooks.items():
        out.append("")
        for f in found[:5]:
            where = " ".join((f.snippet or f.file or "").split())[:120]
            out.append("// %s %s: %s" % (f.rule.id, f.rule.title, where))
        if len(found) > 5:
            out.append("// ... and %d more" % (len(found) - 5))
        out.append(bodies[hook].strip("\n"))
    calls = "\n".join("  hook_%s();" % h for h in hooks)
    if platform == "android":
        out.append("\nJava.perform(function () {\n%s\n});" % calls)
    else:
        out.append("\nif (ObjC.available) {\n%s\n}" % calls)
    return "\n".join(out) + "\n"
