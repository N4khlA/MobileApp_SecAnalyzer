"""Opt-in lookup of the app's library versions in OSV.dev (`--osv`).

Only the library names and versions leave the machine, in one POST to the
public OSV API; nothing about the app itself is sent."""

import json
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

from .models import Finding

API = "https://api.osv.dev/v1/querybatch"
_BATCH = 1000                       # the API's limit per request


def check(libraries: List[Dict[str, str]], rules: Dict,
          opener: Optional[Callable] = None,
          timeout: float = 30) -> Tuple[List[Finding], Optional[str]]:
    """(SCP-005 findings, a note for the report) for Maven libraries."""
    if not libraries or "SCP-005" not in rules:
        return [], None
    opener = opener or urllib.request.urlopen
    findings = []
    try:
        for at in range(0, len(libraries), _BATCH):
            batch = libraries[at:at + _BATCH]
            body = json.dumps({"queries": [
                {"package": {"ecosystem": "Maven", "name": lib["name"]},
                 "version": lib["version"]} for lib in batch]}).encode()
            request = urllib.request.Request(
                API, data=body, headers={"Content-Type": "application/json"})
            with opener(request, timeout=timeout) as response:
                results = json.load(response).get("results") or []
            for lib, result in zip(batch, results):
                ids = sorted({v["id"] for v in (result or {}).get("vulns") or []
                              if v.get("id")})
                if ids:
                    text = "%s %s: %s" % (lib["name"], lib["version"],
                                          ", ".join(ids[:10]))
                    findings.append(Finding(
                        rules["SCP-005"], file="(libraries)", snippet=text,
                        match=lib["name"], evidence_type="config",
                        extra={"library": lib["name"],
                               "version": lib["version"]}))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [], "OSV lookup failed (%s); library vulnerabilities not " \
                   "checked" % exc
    return findings, "OSV: %d libraries checked, %d with known " \
                     "vulnerabilities" % (len(libraries), len(findings))
