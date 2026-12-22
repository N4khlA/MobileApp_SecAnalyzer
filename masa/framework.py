"""Cross-platform frameworks, recognized by the files they ship.

An app built with Flutter, React Native, Cordova, Capacitor, Xamarin/.NET
or Unity keeps most of its logic outside the dex or the main Mach-O, so the
report says which one it is and how much of that code masa reads.
"""

import re
from typing import Dict, Iterable, List

# name, file path regex (matched on "/" + lowercased path), what masa reads
_FRAMEWORKS = [
    ("Flutter",
     r"/libflutter\.so$|/flutter\.framework/|/flutter_assets/",
     "the app's Dart code is compiled into libapp.so (App.framework on "
     "iOS): its strings are scanned, its logic is not analysed"),
    ("React Native",
     r"/libreactnative(?:jni)?\.so$|/index\.android\.bundle$|"
     r"/main\.jsbundle$|/react\.framework/",
     "the JavaScript bundle is scanned as source (Hermes bytecode: its "
     "string table only)"),
    ("Capacitor",
     r"/capacitor\.config\.json$|/capacitor\.framework/",
     "the web app (public/) is scanned as source and capacitor.config.json "
     "is checked"),
    ("Cordova",
     r"/www/cordova\.js$|/cordova\.framework/",
     "the web app (www/) is scanned as source and config.xml is checked"),
    ("Xamarin/.NET",
     r"/libmonodroid\.so$|/libmonosgen[^/]*$|/libxamarin-app\.so$|"
     r"/assemblies/[^/]+\.dll$|/libassemblies\.[^/]+\.so$|"
     r"/assemblies/assemblies(?:\.[^/]+)?\.blob$|/libassembly-store\.so$|"
     r"/xamarin\.ios\.dll$|/microsoft\.ios\.dll$",
     "the app's .NET assemblies (not .NET's own) are scanned for string "
     "literals, embedded files and disabled certificate checks; the rest of "
     "its logic is not analysed"),
    ("Unity",
     r"/libunity\.so$|/libil2cpp\.so$|/unityframework\.framework/",
     "the game's C# is compiled by IL2CPP into libil2cpp.so "
     "(UnityFramework on iOS) or shipped as .NET assemblies (Mono): its "
     "strings are scanned, its logic is not analysed"),
]
_COMPILED = [(name, re.compile(rx), detail) for name, rx, detail in _FRAMEWORKS]


def detect(paths: Iterable[str]) -> List[Dict[str, str]]:
    """The frameworks whose files appear among paths, as {name, detail}.
    Capacitor ships Cordova's plugin layer, so it hides Cordova."""
    low = ["/" + p.replace("\\", "/").lower() for p in paths]
    found = [{"name": name, "detail": detail}
             for name, rx, detail in _COMPILED
             if any(rx.search(p) for p in low)]
    if any(f["name"] == "Capacitor" for f in found):
        found = [f for f in found if f["name"] != "Cordova"]
    return found
