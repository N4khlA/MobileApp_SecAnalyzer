"""What changed between two versions of an app: permissions, what other apps
can reach (exported components, URL schemes), endpoints and findings."""

import re
from typing import Any, Dict, List

from .models import SEVERITY_ORDER

_URL_RULES = ("NET-001", "NET-010")
# scheme, host and path: a query string may carry a key
_URL = re.compile(r"[a-z][a-z0-9+.-]*://[^\s?#'\"<>]+", re.I)


def facts(result: Any) -> Dict[str, Any]:
    """The facts of one scan that a release reviewer compares."""
    m = getattr(result, "manifest", None)
    summary = getattr(result, "summary", None) or {}
    if m is not None:
        permissions = set(m.permissions)
        exported = {"%s %s" % (c["type"], c["name"])
                    for c in m.components if c.get("exported")}
    else:                           # iOS: Info.plist's view of the same
        permissions = set(summary.get("usage_descriptions") or ())
        exported = {"URL scheme %s" % s
                    for s in summary.get("url_schemes") or ()}
    endpoints = set()
    for f in result.findings:
        if f.rule.id in _URL_RULES:
            hit = _URL.search(f.snippet or "") or _URL.search(f.match or "")
            if hit:
                endpoints.add(hit.group().rstrip(".,;)"))
    found = {f.fingerprint(): {"rule": f.rule.id, "severity": f.severity,
                               "title": f.rule.title, "file": f.file,
                               "snippet": " ".join((f.snippet or "").split())[:160]}
             for f in result.findings}
    return {"permissions": permissions, "exported": exported,
            "endpoints": endpoints,
            "sdks": {s["name"] for s in getattr(result, "sdks", None) or ()},
            "libraries": {"%s %s" % (lib["name"], lib["version"]) for lib in
                          getattr(result, "libraries", None) or ()},
            "findings": found}


def compare(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in ("permissions", "exported", "endpoints", "sdks", "libraries"):
        out[key] = {"added": sorted(new[key] - old[key]),
                    "removed": sorted(old[key] - new[key])}

    def ordered(fps, side):
        return sorted((side[fp] for fp in fps), key=lambda f: (
            SEVERITY_ORDER.index(f["severity"]), f["rule"], f["snippet"]))
    out["findings"] = {
        "new": ordered(new["findings"].keys() - old["findings"].keys(),
                       new["findings"]),
        "fixed": ordered(old["findings"].keys() - new["findings"].keys(),
                         old["findings"])}
    return out


def render(d: Dict[str, Any]) -> str:
    titles = (("permissions", "Permissions"),
              ("exported", "Reachable by other apps"),
              ("endpoints", "Endpoints"),
              ("sdks", "Third-party SDKs"),
              ("libraries", "Library versions"))
    lines: List[str] = []
    for key, title in titles:
        added, removed = d[key]["added"], d[key]["removed"]
        lines.append("%s: %d added, %d removed" % (title, len(added),
                                                   len(removed)))
        lines += ["  + %s" % x for x in added] + ["  - %s" % x for x in removed]
    for key, sign in (("new", "+"), ("fixed", "-")):
        items = d["findings"][key]
        lines.append("Findings %s: %d" % (key, len(items)))
        lines += ["  %s [%s] %s %s: %s" % (sign, f["severity"], f["rule"],
                                           f["file"] or "", f["snippet"][:100])
                  for f in items]
    return "\n".join(lines)


def gate(d: Dict[str, Any], fail_on: str) -> int:
    """1 when a new finding is at or above fail_on, else 0."""
    if fail_on == "none":
        return 0
    limit = SEVERITY_ORDER.index(fail_on)
    return int(any(SEVERITY_ORDER.index(f["severity"]) <= limit
                   for f in d["findings"]["new"]))
