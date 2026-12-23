"""Command-line interface for the Mobile App Security Analyzer."""

import argparse
import hashlib
import json
import os
import sys
import zipfile
from typing import Any, Dict, Optional, Sequence

from . import __version__, diff, frida, osv, policy
from .apk import analyze_apk
from .ipa import analyze_ipa
from .models import SEVERITY_ORDER
from .report import (
    build_report,
    console_summary,
    write_html,
    write_json,
    write_markdown,
    write_sarif,
)
from .rules import ALL_RULES, fixture_failures, load_rules, merge

# Exit codes, matching Semgrep and Bandit. argparse already exits 2 on bad usage.
EXIT_OK = 0
EXIT_GATE = 1     # --fail-on threshold reached, or incomplete scan with --strict
EXIT_ERROR = 2    # bad arguments or input that could not be analysed


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_platform(path: str) -> str:
    base = os.path.basename(os.path.normpath(path)).lower()
    if base.endswith(".apk"):
        return "android"
    if base.endswith(".ipa") or base.endswith(".app"):
        return "ios"
    if os.path.isdir(path):
        for name in os.listdir(path):
            low = name.lower()
            if low == "androidmanifest.xml":
                return "android"
            if low.endswith(".app") or low == "info.plist":
                return "ios"
        for dirpath, _d, fns in os.walk(path):
            for fn in fns:
                if fn.lower() == "androidmanifest.xml":
                    return "android"
                if fn.lower() == "info.plist":
                    return "ios"
    raise ValueError("cannot detect platform for %r (expected .apk, .ipa, "
                     "an Android project dir or an iOS .app bundle)" % path)


def _load_policy(args: argparse.Namespace):
    """Read the config file and baseline before the (slow) scan, so a typo
    fails fast."""
    config = None
    path = getattr(args, "config", None) or policy.find_config()
    if path:
        config = policy.load_config(path)
    baseline = None
    if getattr(args, "baseline", None):
        baseline = policy.load_baseline(args.baseline)
    return config, baseline


def _analyze(path: str, no_decompile: bool, rules) -> Any:
    if detect_platform(path) == "android":
        return analyze_apk(path, use_decompiler=not no_decompile, rules=rules)
    return analyze_ipa(path, rules=rules)


def cmd_analyze(args: argparse.Namespace) -> Dict[str, Any]:
    config, baseline = _load_policy(args)
    rules = merge(ALL_RULES, load_rules(getattr(args, "rules", None) or ()))
    result = _analyze(args.input, args.no_decompile, rules)
    if getattr(args, "osv", False):
        found, note = osv.check(getattr(result, "libraries", []),
                                {r.id: r for r in rules})
        result.findings.extend(found)
        if note:
            result.notes.append(note)
    meta: Dict[str, Any] = {"path": os.path.abspath(args.input)}
    try:
        meta["sha256"] = _sha256(args.input)
    except OSError:
        meta["sha256"] = None
    if config:
        policy.apply_ignores(result.findings, config["ignore"])
        result.notes.append("config: %s (%d ignore rule(s))" %
                            (config["path"], len(config["ignore"])))
    rules_ref = [r.to_dict() for r in rules]
    report = build_report(result, meta, rules_ref, baseline=baseline,
                          baseline_path=getattr(args, "baseline", None))
    print(console_summary(report))
    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True)
        base = os.path.splitext(os.path.basename(args.input))[0]
        write_json(report, os.path.join(args.outdir, base + ".report.json"))
        write_markdown(report, os.path.join(args.outdir, base + ".report.md"))
        write_html(report, os.path.join(args.outdir, base + ".report.html"))
        print("\nReports written to %s" % os.path.abspath(args.outdir))
    if getattr(args, "sarif", None):
        sarif_path = os.path.abspath(args.sarif)
        os.makedirs(os.path.dirname(sarif_path), exist_ok=True)
        write_sarif(report, sarif_path)
        print("\nSARIF written to %s" % sarif_path)
    if getattr(args, "frida", None):
        js = frida.script([f for f in result.findings if not f.suppression],
                          result.platform)
        if js is None:
            print("\nNo finding has a Frida hook; no script written")
        else:
            path = os.path.abspath(args.frida)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(js)
            print("\nFrida script written to %s" % path)
    args.exit_code = gate(report, getattr(args, "fail_on", "none"),
                          getattr(args, "strict", False))
    return report


def gate(report: Dict[str, Any], fail_on: str = "none",
         strict: bool = False) -> int:
    """Return EXIT_GATE (and say why on stderr) if the report fails the gate."""
    reasons = []
    if fail_on and fail_on != "none":
        limit = SEVERITY_ORDER.index(fail_on)
        hits = [f for f in report["findings"]
                if SEVERITY_ORDER.index(f["severity"]) <= limit]
        if hits:
            reasons.append("%d finding(s) at or above %s" %
                           (len(hits), fail_on))
    cov = report.get("coverage") or {}
    if strict and not cov.get("complete", True):
        reasons.append("scan incomplete: %d file(s) not analysed (--strict)" %
                       cov.get("files_skipped", 0))
    for reason in reasons:
        print("masa: gate failed: %s" % reason, file=sys.stderr)
    return EXIT_GATE if reasons else EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    rules = load_rules(args.paths) if args.paths else ALL_RULES
    if args.category:
        rules = [r for r in rules if r.category == args.category]
    if args.test:
        failures = fixture_failures(rules)
        for line in failures:
            print("FAIL %s" % line)
        n = sum(len(r.tests.get(k, [])) for r in rules
                for k in ("vulnerable", "safe"))
        print("%d rules, %d fixtures, %d failure(s)" % (
            len(rules), n, len(failures)))
        return EXIT_GATE if failures else EXIT_OK
    for r in rules:
        print("%-9s %-8s %-4s %-9s %-19s %s" % (
            r.id, r.severity, r.owasp, r.cwe or "-", r.masvs or "-", r.title))
    print("\n%d rules (category filter: %s)" % (len(rules),
                                                args.category or "all"))
    print("OWASP Mobile Top 10 2023 categories: M1-M10")
    print("Legacy (2016) mapping is stored per rule.")
    return EXIT_OK


def cmd_demo(args: argparse.Namespace) -> int:
    """Build the vulnerable sample fixtures and analyze them end-to-end."""
    from .samples import build_all

    out = args.outdir or os.path.join(os.getcwd(), "masa-demo")
    apk_path, ipa_path = build_all(out)
    print("== Vulnerable Android sample ==")
    cmd_analyze(argparse.Namespace(
        input=apk_path, outdir=os.path.join(out, "reports"),
        no_decompile=True))
    print("\n== Vulnerable iOS sample ==")
    cmd_analyze(argparse.Namespace(
        input=ipa_path, outdir=os.path.join(out, "reports"),
        no_decompile=True))
    print("\nDemo complete. Sample fixtures and reports are in %s" %
          os.path.abspath(out))
    return EXIT_OK


def cmd_diff(args: argparse.Namespace) -> int:
    rules = merge(ALL_RULES, load_rules(args.rules or ()))
    sides = [diff.facts(_analyze(p, args.no_decompile, rules))
             for p in (args.old, args.new)]
    d = diff.compare(*sides)
    print(diff.render(d))
    if args.json:
        folder = os.path.dirname(os.path.abspath(args.json))
        os.makedirs(folder, exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
    return diff.gate(d, args.fail_on_new)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="masa",
        description="Mobile App Security Analyzer - static security "
                    "assessment of Android APKs and iOS IPAs with OWASP "
                    "Mobile Top 10 compliance reporting.")
    parser.add_argument("--version", action="version",
                        version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command")

    pa = sub.add_parser("analyze", help="analyze an APK, IPA or app directory")
    pa.add_argument("input", help="path to .apk, .ipa, Android project or "
                                  ".app bundle")
    pa.add_argument("-o", "--outdir", help="directory for report files "
                                           "(json/md/html)")
    pa.add_argument("--no-decompile", action="store_true",
                    help="skip apktool/jadx decompilation even if installed")
    pa.add_argument("--sarif", metavar="PATH",
                    help="write a SARIF 2.1.0 report for CI/code scanning")
    pa.add_argument("--osv", action="store_true",
                    help="look up the library versions in OSV.dev (sends "
                         "only library names and versions)")
    pa.add_argument("--frida", metavar="PATH",
                    help="write a Frida script that hooks the APIs the "
                         "findings point at (masa does not run it)")
    pa.add_argument("--fail-on", choices=SEVERITY_ORDER + ["none"],
                    default="none", metavar="LEVEL",
                    help="exit 1 when a finding at or above LEVEL exists "
                         "(critical, high, medium, low, info; default: none)")
    pa.add_argument("--strict", action="store_true",
                    help="exit 1 when any input file could not be analysed")
    pa.add_argument("--baseline", metavar="REPORT",
                    help="earlier masa JSON report: findings already in it "
                         "are kept as known and do not fail the gate")
    pa.add_argument("--config", metavar="PATH",
                    help="suppression config (default: .masa.toml or "
                         ".masa.json in the current directory)")
    pa.add_argument("--rules", metavar="PATH", action="append",
                    help="extra rule file or directory of *.toml rules "
                         "(repeatable; format in docs/RULES.md)")
    pa.set_defaults(func=cmd_analyze)

    pf = sub.add_parser("diff", help="what changed between two versions of "
                                     "an app")
    pf.add_argument("old", help="the earlier .apk, .ipa or app directory")
    pf.add_argument("new", help="the later one")
    pf.add_argument("--json", metavar="PATH", help="also write the changes "
                                                   "as JSON")
    pf.add_argument("--fail-on-new", choices=SEVERITY_ORDER + ["none"],
                    default="none", metavar="LEVEL",
                    help="exit 1 when a new finding is at or above LEVEL")
    pf.add_argument("--no-decompile", action="store_true",
                    help="skip apktool/jadx decompilation even if installed")
    pf.add_argument("--rules", metavar="PATH", action="append",
                    help="extra rule file or directory (repeatable)")
    pf.set_defaults(func=cmd_diff)

    pr = sub.add_parser("rules", help="list (or --test) detection rules")
    pr.add_argument("paths", nargs="*", metavar="PATH",
                    help="rule files or directories instead of the built-in "
                         "rules")
    pr.add_argument("--test", action="store_true",
                    help="run each rule's vulnerable/safe fixtures; exit 1 "
                         "on a failure")
    pr.add_argument("--category", help="filter by category "
                                       "(secrets/crypto/storage/network/ipc/"
                                       "auth/config/privacy/native/...)")
    pr.set_defaults(func=cmd_rules)

    pd = sub.add_parser("demo", help="build vulnerable sample APK/IPA and "
                                     "analyze them")
    pd.add_argument("-o", "--outdir", help="output directory for fixtures")
    pd.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    try:
        res = args.func(args)
        if isinstance(res, int):
            return res
        return getattr(args, "exit_code", EXIT_OK)
    except (ValueError, OSError, KeyError, zipfile.BadZipFile) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())

