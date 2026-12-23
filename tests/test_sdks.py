"""Third-party SDK inventory."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from masa import sdks  # noqa: E402
from masa.report import build_report  # noqa: E402
from masa.samples import build_apk  # noqa: E402


class SdkTest(unittest.TestCase):

    def test_android_from_dex_type_names(self):
        dex = (b"\x00Lcom/appsflyer/AppsFlyerLib;\x00Lio/sentry/Sentry;"
               b"\x00Lcom/example/app/Main;\x00Lcom/flurryish/X;\x00")
        self.assertEqual(sdks.android([("classes.dex", dex)]), [
            {"name": "AppsFlyer", "category": "attribution"},
            {"name": "Sentry", "category": "crash reporting"}])

    def test_ios_from_frameworks_and_class_names(self):
        files = {"Payload/A.app/Frameworks/Realm.framework/Realm": b"",
                 "Payload/A.app/Frameworks/Lottie.framework/Lottie": b""}
        found = sdks.ios(files, [b"\x00FIRAnalytics\x00UIView\x00"])
        self.assertEqual([s["name"] for s in found],
                         ["Firebase Analytics", "Realm"])

    def test_ios_names_not_prose(self):
        # Couchbase Lite: "encryption not available (app not built with
        # SQLCipher)" says the opposite; the library's symbol says it is there
        prose = b"\x00CBL: encryption not available (app not built with SQLCipher)\x00"
        self.assertEqual(sdks.ios({}, [prose]), [])
        self.assertEqual([s["name"] for s in sdks.ios({}, [b"\x00_sqlite3_key\x00"])],
                         ["SQLCipher"])

    def test_maven_libraries_and_versions(self):
        files = {
            "META-INF/androidx.activity_activity-ktx.version": b"1.13.0\n",
            "META-INF/com.squareup.okhttp3_okhttp.version": b"4.9.0",
            "META-INF/maven/com.google.code.gson/gson/pom.properties":
                b"#Generated\nversion=2.8.5\ngroupId=com.google.code.gson\n"
                b"artifactId=gson\n",
            "META-INF/broken.version": b"",
            "res/raw/x.version": b"9.9",
        }
        self.assertEqual(sdks.libraries(files), [
            {"name": "androidx.activity:activity-ktx", "version": "1.13.0"},
            {"name": "com.google.code.gson:gson", "version": "2.8.5"},
            {"name": "com.squareup.okhttp3:okhttp", "version": "4.9.0"}])

    def test_report_lists_sdks(self):
        class Result:
            pass
        r = Result()
        r.sdks = [{"name": "OkHttp", "category": "networking"}]
        for k, v in {"platform": "android", "manifest": None, "findings": [],
                     "positives": [], "summary": {}, "notes": [],
                     "app_name": "x", "binaries": [], "permission_audit": []
                     }.items():
            setattr(r, k, v)
        from masa.coverage import Coverage
        r.coverage = Coverage()
        self.assertEqual(build_report(r)["sdks"], r.sdks)

    def test_scan_fills_sdks(self):
        import tempfile
        from masa.apk import analyze_apk
        result = analyze_apk(build_apk(tempfile.mkdtemp(prefix="masa_sdk_")),
                             use_decompiler=False)
        self.assertIsInstance(result.sdks, list)
        self.assertIsInstance(result.libraries, list)
        self.assertIn("libraries", build_report(result))


if __name__ == "__main__":
    unittest.main()
