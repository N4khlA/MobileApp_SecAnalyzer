"""Detection rules for the Mobile App Security Analyzer.

The rules live as data in masa/data/rules/<category>.toml (format in
docs/RULES.md): id, severity, OWASP Mobile Top 10 (2023) category, CWE and
MASVS ids, an optional regex with pattern-not / pattern-inside refinements,
and vulnerable/safe fixtures that `masa rules --test` runs. Rules without a
pattern are programmatic checks (manifest, permissions, binary structure,
bytecode) implemented in apk.py / ipa.py / native.py / dexcode.py, which
reuse the ids defined here.
"""

import os
import re
import tomllib
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from .models import OWASP_2023, SEVERITY_ORDER, Rule

RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "data", "rules")
# file order = report and `masa rules` order
CATEGORIES = ("secrets", "crypto", "storage", "network", "logging", "auth",
              "input", "privacy", "config", "supplychain", "permissions",
              "binary", "ipc", "native")

# ---------------------------------------------------------------- scoping
# Which file kinds (scanner.file_kind) each pattern rule runs on. Rules that
# look for API calls only make sense in code: in compiled dex/Mach-O/ELF
# strings, in source, or in text files without a known extension. Secrets
# and endpoints are reported wherever they ship, documentation included.

CODE_KINDS: FrozenSet[str] = frozenset(
    {"source", "native_source", "dex", "native", "other"})
NATIVE_KINDS: FrozenSet[str] = frozenset({"native_source", "native", "other"})
SOURCE_KINDS: FrozenSet[str] = frozenset({"source", "native_source"})
_KINDS = {"source", "native_source", "dex", "native", "other", "config",
          "doc", "resource"}
_GROUPS: Dict[str, FrozenSet[str]] = {"code": CODE_KINDS,
                                      "native": NATIVE_KINDS,
                                      "sources": SOURCE_KINDS}

_TARGETS_BY_CATEGORY: Dict[str, FrozenSet[str]] = {
    "crypto": CODE_KINDS,
    "storage": CODE_KINDS,
    "logging": CODE_KINDS,
    "auth": CODE_KINDS,
    "input": SOURCE_KINDS,   # new File(...) never survives compilation
    "ipc": CODE_KINDS,
    "supplychain": CODE_KINDS,
    "privacy": CODE_KINDS | {"config"},
    "native": NATIVE_KINDS,
    # resource strings (resources.arsc) are mostly UI text: links shown to
    # users, help text in many languages; endpoints and analytics names in
    # them are noise, secrets and staging hosts are not
    "network": frozenset(_KINDS - {"resource"}),
}

# ---------------------------------------------------------------- loading

_REQUIRED = {"id", "title", "severity", "owasp", "description",
             "remediation"}
_OPTIONAL = {"category", "cwe", "masvs", "pattern", "pattern-not",
             "pattern-inside", "targets", "note", "test"}
_TEST_KEYS = {"vulnerable", "safe", "file"}


class RuleFileError(ValueError):
    """A rule file that does not parse or breaks the format."""


def _check(cond, where, msg):
    if not cond:
        raise RuleFileError("%s: %s" % (where, msg))


def _targets(names, where):
    out = set()
    for n in names:
        _check(n in _KINDS or n in _GROUPS, where, "unknown target %r" % n)
        out |= _GROUPS.get(n, {n})
    return frozenset(out)


def _rule(d, category, where):
    _check(isinstance(d, dict), where, "each [[rule]] must be a table")
    where = "%s (%s)" % (where, d.get("id", "?"))
    missing = _REQUIRED - set(d)
    _check(not missing, where, "missing %s" % ", ".join(sorted(missing)))
    unknown = set(d) - _REQUIRED - _OPTIONAL
    _check(not unknown, where, "unknown key %s" % ", ".join(sorted(unknown)))
    for k in _REQUIRED | (_OPTIONAL - {"targets", "test"}):
        _check(k not in d or isinstance(d[k], str), where,
               "%s must be a string" % k)
    _check(re.fullmatch(r"[A-Z][A-Z0-9]*-\d{3}", d["id"]) is not None, where,
           "id must look like ABC-123")
    _check(d["severity"] in SEVERITY_ORDER, where,
           "severity must be one of %s" % ", ".join(SEVERITY_ORDER))
    _check(d["owasp"] in OWASP_2023, where, "owasp must be M1..M10")
    for k in ("pattern", "pattern-not", "pattern-inside"):
        if k in d:
            try:
                re.compile(d[k], re.MULTILINE)
            except re.error as exc:
                raise RuleFileError("%s: bad %s: %s" % (where, k, exc))
    _check("pattern" in d or not ({"pattern-not", "pattern-inside", "test"}
                                  & set(d)), where,
           "pattern-not, pattern-inside and test need a pattern")
    rule = Rule(d["id"], d["title"], d["severity"], d["owasp"],
                d.get("category", category), d.get("pattern"),
                d["description"], d["remediation"], d.get("note", ""))
    rule.pattern_not = d.get("pattern-not")
    rule.pattern_inside = d.get("pattern-inside")
    rule.cwe, rule.masvs = d.get("cwe"), d.get("masvs")
    if rule.pattern:
        if "targets" in d:
            _check(isinstance(d["targets"], list), where,
                   "targets must be a list")
            rule.targets = _targets(d["targets"], where)
        else:
            rule.targets = _TARGETS_BY_CATEGORY.get(rule.category)
    test = d.get("test", {})
    _check(isinstance(test, dict) and not set(test) - _TEST_KEYS, where,
           "test takes vulnerable, safe and file")
    for k in ("vulnerable", "safe"):
        _check(all(isinstance(x, str) for x in test.get(k, [])), where,
               "test.%s must be a list of strings" % k)
    rule.tests = test
    return rule


def load_rule_file(path: str) -> List[Rule]:
    """Rules from one TOML file; the category defaults to the file name."""
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuleFileError("%s: %s" % (path, exc))
    rules = data.get("rule", [])
    _check(isinstance(rules, list) and set(data) <= {"rule"}, path,
           "expected only [[rule]] tables")
    category = os.path.splitext(os.path.basename(path))[0]
    return [_rule(d, category, "%s rule %d" % (path, i + 1))
            for i, d in enumerate(rules)]


def load_rules(paths: Iterable[str]) -> List[Rule]:
    """Rules from files and directories (every *.toml inside, sorted)."""
    out: List[Rule] = []
    for p in paths:
        if os.path.isdir(p):
            names = sorted(n for n in os.listdir(p) if n.endswith(".toml"))
            out += load_rules(os.path.join(p, n) for n in names)
        else:
            out += load_rule_file(p)
    return out


def merge(base: Iterable[Rule], extra: Iterable[Rule]) -> Tuple[Rule, ...]:
    """base + extra rules; an extra rule may not reuse an existing id."""
    rules = list(base)
    seen = {r.id for r in rules}
    for r in extra:
        if r.id in seen:
            raise RuleFileError("duplicate rule id %s" % r.id)
        seen.add(r.id)
        rules.append(r)
    return tuple(rules)


ALL_RULES: Tuple[Rule, ...] = merge((), load_rules(
    os.path.join(RULES_DIR, c + ".toml") for c in CATEGORIES))

BY_ID = {r.id: r for r in ALL_RULES}


def fixture_failures(rules: Iterable[Rule]) -> List[str]:
    """Run each rule's [rule.test] fixtures; one message per failure."""
    from .scanner import Scanner
    out = []
    for r in rules:
        if not r.pattern:
            continue
        test = r.tests or {}
        if not test.get("vulnerable"):
            out.append("%s: no vulnerable fixture" % r.id)
        name = test.get("file") or (
            "fixture.c" if r.category == "native" else "Fixture.java")
        scanner = Scanner([r])
        for want, key in ((True, "vulnerable"), (False, "safe")):
            for text in test.get(key, []):
                got = bool(scanner.scan_text(text, name, []))
                if got != want:
                    out.append("%s: %s fixture %s: %r" % (
                        r.id, key, "missed" if want else "matched",
                        text[:80]))
    return out


def get_rule(rule_id: str) -> Optional[Rule]:
    return BY_ID.get(rule_id)


def rules_for_category(category: str) -> List[Rule]:
    return [r for r in ALL_RULES if r.category == category]


def rules_for_owasp(owasp_id: str) -> List[Rule]:
    return [r for r in ALL_RULES if r.owasp == owasp_id]
