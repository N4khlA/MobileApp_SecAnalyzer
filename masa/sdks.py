"""Third-party SDKs an app ships, found by name: Java package prefixes in the
dex type list, and iOS framework bundles or Objective-C/Swift class names.

The list is what a reviewer asks about first (who receives data, who can
run code in the app), not every library: analytics, ads, attribution, crash
reporting, push, payments, social login, and storage or networking stacks
whose old versions have known flaws."""

import re
from typing import Dict, Iterable, List, Tuple

# name, category, Android package prefixes, iOS markers (framework bundle
# names or class-name prefixes as they appear in a Mach-O)
SDKS: List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]]] = [
    ("Firebase Analytics", "analytics", ("com/google/firebase/analytics",),
     ("FirebaseAnalytics", "FIRAnalytics")),
    ("Firebase Crashlytics", "crash reporting",
     ("com/google/firebase/crashlytics", "com/crashlytics"),
     ("FirebaseCrashlytics", "FIRCrashlytics", "Crashlytics")),
    ("Firebase Cloud Messaging", "push", ("com/google/firebase/messaging",),
     ("FirebaseMessaging", "FIRMessaging")),
    ("Google Mobile Ads (AdMob)", "ads", ("com/google/android/gms/ads",),
     ("GoogleMobileAds", "GADMobileAds")),
    ("Google Analytics", "analytics",
     ("com/google/android/gms/analytics",), ("GAITracker", "GoogleAnalytics")),
    ("Facebook SDK", "social/analytics", ("com/facebook/FacebookSdk",
                                          "com/facebook/appevents"),
     ("FBSDKCoreKit", "FBSDKAppEvents")),
    ("AppsFlyer", "attribution", ("com/appsflyer",), ("AppsFlyerLib",)),
    ("Adjust", "attribution", ("com/adjust/sdk",), ("AdjustSdk", "ADJConfig")),
    ("Branch", "attribution", ("io/branch/referral",), ("Branch.framework",
                                                        "BNCConfig")),
    ("Flurry", "analytics", ("com/flurry",), ("Flurry",)),
    ("Mixpanel", "analytics", ("com/mixpanel",), ("Mixpanel",)),
    ("Amplitude", "analytics", ("com/amplitude",), ("Amplitude",)),
    ("Segment", "analytics", ("com/segment/analytics",), ("SEGAnalytics",)),
    ("Braze", "marketing", ("com/braze", "com/appboy"), ("BrazeKit",
                                                         "Appboy")),
    ("OneSignal", "push", ("com/onesignal",), ("OneSignal",)),
    ("Sentry", "crash reporting", ("io/sentry",), ("Sentry.framework",
                                                   "SentrySDK")),
    ("Bugsnag", "crash reporting", ("com/bugsnag",), ("Bugsnag",)),
    ("AppLovin", "ads", ("com/applovin",), ("AppLovinSDK", "ALSdk")),
    ("ironSource", "ads", ("com/ironsource",), ("IronSource",)),
    ("Unity Ads", "ads", ("com/unity3d/ads",), ("UnityAds",)),
    ("Stripe", "payments", ("com/stripe/android",), ("StripePayments",
                                                     "STPAPIClient")),
    ("PayPal", "payments", ("com/paypal",), ("PayPalCheckout",
                                             "PPCheckout")),
    ("Parse", "backend", ("com/parse",), ("Parse.framework", "PFObject")),
    ("Realm", "storage", ("io/realm",), ("Realm.framework", "RLMRealm")),
    ("SQLCipher", "storage", ("net/sqlcipher", "net/zetetic"),
     ("sqlite3_key",)),
    ("OkHttp", "networking", ("okhttp3", "com/squareup/okhttp"), ()),
    ("AFNetworking", "networking", (), ("AFNetworking",
                                        "AFHTTPSessionManager")),
    ("Alamofire", "networking", (), ("Alamofire",)),
]

_ANDROID = re.compile(b"L(" + b"|".join(
    re.escape(p.encode()) for _n, _c, prefixes, _i in SDKS
    for p in prefixes) + b")[/;$]")
_BY_PREFIX = {p: name for name, _c, prefixes, _i in SDKS for p in prefixes}
# a whole class or symbol name (NUL-terminated in a Mach-O's string
# tables), not a word in a message
_IOS = re.compile(b"\\x00_?(" + b"|".join(
    re.escape(m.encode()) for _n, _c, _a, markers in SDKS
    for m in markers if not m.endswith(".framework")) +
    b")[A-Za-z0-9_]*(?=\\x00)")
_BY_MARKER = {m: name for name, _c, _a, markers in SDKS for m in markers}
_CATEGORY = {name: cat for name, cat, _a, _i in SDKS}


def _entries(names: Iterable[str]) -> List[Dict[str, str]]:
    return [{"name": n, "category": _CATEGORY[n]} for n in sorted(set(names))]


def android(dex_blobs: Iterable[Tuple[str, bytes]]) -> List[Dict[str, str]]:
    """SDKs whose classes a dex file declares or uses."""
    found = set()
    for _name, data in dex_blobs:
        found.update(_BY_PREFIX[m.group(1).decode()]
                     for m in _ANDROID.finditer(data))
    return _entries(found)


def ios(files: Dict[str, bytes], binaries: Iterable[bytes]) -> List[Dict[str, str]]:
    """SDKs bundled as frameworks or linked into the app's binaries."""
    found = set()
    for path in files:
        for part in path.split("/"):
            if part.endswith(".framework"):
                stem = part[:-len(".framework")]
                name = _BY_MARKER.get(stem) or _BY_MARKER.get(part)
                if name:
                    found.add(name)
    for data in binaries:
        found.update(_BY_MARKER[m.group(1).decode()]
                     for m in _IOS.finditer(data))
    return _entries(found)
