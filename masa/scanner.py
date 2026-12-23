"""Regex-based source/binary scanner over the rule set."""

import re
from re import _constants as _C
from re import _parser as _P
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .models import Finding, Rule, mask_secret

_TEXT_EXTS: Set[str] = {
    "java", "kt", "kts", "smali", "swift", "m", "mm", "h", "cpp", "cc", "c",
    "js", "ts", "json", "xml", "yml", "yaml", "properties", "gradle", "plist",
    "config", "cfg", "ini", "txt", "md", "html", "htm", "css", "sh", "py",
    "rb", "php", "proto", "toml", "mjs", "cjs",
}


_KINDS_BY_EXT: Dict[str, str] = {}
for _kind, _exts in {
    "source": ("java", "kt", "kts", "smali", "swift", "js", "jsx", "ts", "tsx",
               "mjs", "cjs",
               "bundle", "jsbundle",
               "dart", "py", "rb", "php", "sh"),
    "native_source": ("c", "cc", "cpp", "cxx", "h", "hpp", "m", "mm"),
    "config": ("json", "xml", "yml", "yaml", "properties", "gradle", "plist",
               "config", "cfg", "ini", "toml", "proto", "xcconfig",
               "mf", "sf"),  # META-INF signature manifests: digests only
    "doc": ("md", "txt", "html", "htm", "css"),
}.items():
    for _ext in _exts:
        _KINDS_BY_EXT[_ext] = _kind


_I18N_DIRS = {"locale", "locales", "i18n", "l10n", "lang", "langs",
              "translations"}
_I18N_EXTS = {"json", "properties", "po", "yml", "yaml", "arb", "ftl"}


def file_kind(name: str) -> str:
    """Classify a text file by extension: source, native_source, config, doc
    or other. A suffix like "AndroidManifest.xml (normalized)" is ignored."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].split(" (", 1)[0]
    # LICENSE, LICENSE_OFL, NOTICE-ASL: an upper-case doc name, any suffix
    stem = re.split(r"[._-]", base, maxsplit=1)[0]
    if base.upper() in _DOC_NAMES or (stem.isupper() and stem in _DOC_NAMES):
        return "doc"
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    # translated UI text (help text, example URLs), not code or config
    if ext in _I18N_EXTS and _I18N_DIRS & set(
            name.replace("\\", "/").lower().split("/")[:-1]):
        return "doc"
    return _KINDS_BY_EXT.get(ext, "other")


_IGNORE = re.compile(
    r"masa-ignore(?::?\s*((?:[A-Z]+-\d+)(?:\s*,\s*[A-Z]+-\d+)*))?"
    r"(?:\s*(?:--|:)\s*(.*?))?\s*(?:\*/|-->)?\s*$")


# the Public Suffix List, bundled by most HTTP stacks: public registry
# metadata whose comments name every registry's (http) website
_PUBLIC_DATA = {"public_suffix_list.dat", "effective_tld_names.dat",
                "public-suffix-list.txt",
                # generated credits list (AboutLibraries): names, links, licenses
                "aboutlibraries.json"}
_DOC_NAMES = {"README", "CHANGES", "CHANGELOG", "LICENSE", "LICENCE", "NOTICE",
              "COPYING", "AUTHORS", "DEPENDENCIES"}
# AboutLibraries credits JSON, whatever resource shrinking renamed it to
_CREDITS = re.compile(r'"uniqueId"\s*:.*?"(?:artifactVersion|licenses|developers)"', re.S)
# a license text is documentation, whatever its file name
_LICENSE_TEXT = re.compile(
    r"GNU (?:LESSER |AFFERO )?GENERAL PUBLIC LICENSE|Apache License,?\s+Version|"
    r"Mozilla Public License|Eclipse Public License|MIT License|"
    r"Redistribution and use in source and binary forms")
# URL rules skip comment-only lines: a link in a comment is documentation
_URL_RULES = {"NET-001", "NET-010"}

# shortcut: known crypto libraries by file name, for the weak-crypto *string*
# rules (CRY-*); NAT-002 already uses ELF imports (native.elf_imports)
_CRYPTO_LIBS = ("libconscrypt", "libcrypto", "libssl", "libboringssl",
                "libsqlcipher", "libwolfssl", "libmbedcrypto", "libmbedtls",
                "BouncyCastle.")             # .NET BouncyCastle.Cryptography.dll

_COMMENT_STARTS = ("//", "#", "/*", "*", "<!--", ";", "--")


def inline_suppression(lines: List[str], line_no: int,
                       rule_id: str) -> Optional[str]:
    """Return the justification when the finding's line, or the line above
    it, carries ``masa-ignore`` (all rules) or ``masa-ignore: ID[, ID]``
    (those rules), optionally followed by ``-- reason``. None otherwise."""
    for idx in (line_no - 1, line_no - 2):
        if not 0 <= idx < len(lines):
            continue
        # the line above only counts when it is a comment on its own, so a
        # trailing ignore on one statement does not leak onto the next
        if idx == line_no - 2 and not lines[idx].lstrip().startswith(
                _COMMENT_STARTS):
            continue
        m = _IGNORE.search(lines[idx])
        if not m:
            continue
        ids = m.group(1)
        if ids and rule_id not in {i.strip() for i in ids.split(",")}:
            continue
        return (m.group(2) or "").strip() or "suppressed inline"
    return None


def _need(items) -> Optional[Set[str]]:
    """Lowercased literals one of which every match must contain, or None."""
    best: Optional[Set[str]] = None
    run: List[str] = []

    def take(cand: Optional[Set[str]]) -> None:
        nonlocal best
        if cand and (best is None or min(map(len, cand)) > min(map(len, best))):
            best = cand

    def flush() -> None:
        if run:
            take({"".join(run).lower()})
            run.clear()
    for op, av in items:
        if op is _C.LITERAL:
            run.append(chr(av))
            continue
        flush()  # lookarounds, classes, anchors etc. just end the literal run
        if op is _C.SUBPATTERN:
            take(_need(av[-1]))
        elif op is _C.ATOMIC_GROUP:
            take(_need(av))
        elif op is _C.BRANCH:
            alts = [_need(b) for b in av[1]]
            if all(alts):
                take(set().union(*alts))
        elif op in (_C.MAX_REPEAT, _C.MIN_REPEAT, _C.POSSESSIVE_REPEAT) and av[0]:
            take(_need(av[2]))
    flush()
    return best


# (?i) also matches dotless i to i and long s to s, which lower() keeps
# apart (Kelvin K and dotted I already lower to k and i); checked against
# every code point in tests
_FOLD = {0x131: "i", 0x17F: "s"}


def _fold(text: str) -> str:
    low = text.lower()
    return low if text.isascii() else low.translate(_FOLD)


def anchors(pattern: str) -> Optional[Tuple[str, ...]]:
    """Cheap prefilter for a regex: any match contains one of these (in a
    string folded by _fold). None means no safe anchor, always run it."""
    try:
        need = _need(_P.parse(pattern))
    except Exception:  # private sre API: if it moves, just skip the prefilter
        return None
    # _fold is only proven for ASCII anchors
    if not need or not all(a.isascii() for a in need):
        return None
    return tuple(sorted(need))


_MINIFIED = 240  # longer lines are treated as minified code
_TABLE_LINES = 5
_KEY = re.compile(r"""([\w.$-]+)['"]?\s*[:=]\s*['"`]""")


def _clip(line: str, col: int, size: int, width: int = 240) -> str:
    """The snippet for a match at col: the line itself, or on a long
    (minified) line the window around the match when it falls past the
    first `width` characters, so fingerprints of visible matches stay."""
    snippet = line.strip()[:width]
    lead = len(line) - len(line.lstrip())
    if col - lead + size <= width:
        return snippet
    start = max(0, col - width // 3)
    return line[start:start + width].strip()


class CompiledRule:
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.re = re.compile(rule.pattern, re.MULTILINE) if rule.pattern else None
        self.not_re = re.compile(rule.pattern_not, re.MULTILINE) \
            if rule.pattern_not else None
        self.inside_re = re.compile(rule.pattern_inside, re.MULTILINE) \
            if rule.pattern_inside else None
        self.anchors = anchors(rule.pattern) if rule.pattern else None
        self.targets = rule.targets

    def applies_to(self, kind: str) -> bool:
        return self.targets is None or kind in self.targets


class Scanner:
    """Scans text files line-by-line and binary blobs for rule matches."""

    def __init__(self, rules: Iterable[Rule]) -> None:
        self.compiled: Dict[str, CompiledRule] = {r.id: CompiledRule(r) for r in rules}

    # ---- text (line-oriented, with snippet context) ----

    def scan_text(self, content: str, filename: str, findings: List[Finding]) -> List[Finding]:
        """content: str, filename: display path. Appends Findings."""
        if filename.replace("\\", "/").rsplit("/", 1)[-1].lower() in _PUBLIC_DATA \
                or _CREDITS.search(content[:2000]):
            return findings
        lines = content.split("\n")
        kind = file_kind(filename)
        if kind != "doc" and _LICENSE_TEXT.search(content[:600]):
            kind = "doc"
        has_ignore = "masa-ignore" in content
        low = _fold(content)
        for rid, cr in self.compiled.items():
            if not cr.re or not cr.applies_to(kind):
                continue
            if cr.anchors and not any(
                    a in low for a in cr.anchors):
                continue
            spans = [x.span() for x in cr.inside_re.finditer(content)] \
                if cr.inside_re else None
            mine: List[Tuple[Finding, str]] = []
            tables: Dict[str, Set[int]] = {}
            for m in cr.re.finditer(content):
                if spans is not None and not any(
                        a <= m.start() and m.end() <= b for a, b in spans):
                    continue
                line_no = content.count("\n", 0, m.start()) + 1
                line = lines[line_no - 1] if line_no <= len(lines) else ""
                match = m.group(0)
                col = m.start() - content.rfind("\n", 0, m.start()) - 1
                snippet = _clip(line, col, len(match))
                minified = len(line) > _MINIFIED
                # on a minified line "the line" is the window around the match
                if cr.not_re and cr.not_re.search(snippet if minified else line):
                    continue
                if rid in _URL_RULES and line.lstrip().startswith(
                        _COMMENT_STARTS):
                    continue
                key = _KEY.match(match) if minified else None
                key = key.group(1).lower() if key else ""
                if key:
                    tables.setdefault(key, set()).add(line_no)
                finding = Finding(
                    cr.rule, file=filename, line=line_no, snippet=snippet,
                    match=mask_secret(match),
                    extra={"context": self._context(lines, line_no, snippet)})
                if has_ignore:
                    reason = inline_suppression(lines, line_no, rid)
                    if reason is not None:
                        finding.suppression = {"kind": "inSource",
                                               "justification": reason}
                mine.append((finding, key))
            # one key with a value on 5+ minified lines is a translation or
            # lookup table (password:"Passwort", password:"Senha", ...)
            findings.extend(f for f, key in mine
                            if len(tables.get(key, ())) < _TABLE_LINES)
        return findings

    @staticmethod
    def _context(lines: List[str], line_no: int, snippet: str = "",
                 radius: int = 1) -> str:
        start = max(0, line_no - 1 - radius)
        end = min(len(lines), line_no + radius)
        return "\n".join("%4d | %s" % (i + 1, (
            snippet if i == line_no - 1 and len(lines[i]) > 160
            else lines[i].strip())[:160]) for i in range(start, end))

    # ---- binary blobs (dex, .so, Mach-O): scan extracted strings ----

    def scan_strings(self, strings: List[str], filename: str, findings: List[Finding],
                     offset_base: int = 0, kind: Optional[str] = None) -> List[Finding]:
        """Scan a list of extracted strings; findings are binary evidence."""
        kind = kind or ("dex" if filename.lower().endswith(".dex") else "native")
        # a crypto library is not judged on the primitives it implements
        crypto_lib = filename.replace("\\", "/").rsplit("/", 1)[-1].startswith(
            _CRYPTO_LIBS)
        active = [cr for cr in self.compiled.values()
                  if cr.re and cr.applies_to(kind)
                  and not (crypto_lib and cr.rule.owasp == "M10")]
        low = [_fold(x) for x in strings]
        hits = []
        for rank, cr in enumerate(active):
            if cr.anchors is None:
                cand: Iterable[int] = range(len(strings))
            else:
                found: Set[int] = set()
                for a in cr.anchors:
                    found.update(i for i, x in enumerate(low) if a in x)
                cand = sorted(found)
            for i in cand:
                s = strings[i]
                m = cr.re.search(s)
                if m and not (cr.not_re and cr.not_re.search(s)) and not (
                        cr.inside_re and not cr.inside_re.search(s)):
                    hits.append((i, rank, Finding(
                        cr.rule, file=filename, line=offset_base + i,
                        snippet=s, match=mask_secret(m.group(0)),
                        evidence_type="binary")))
        hits.sort(key=lambda h: h[:2])  # same order as string-by-string
        findings.extend(h[2] for h in hits)
        return findings

    def scan_all(self, files: List[Tuple[str, str]], findings: Optional[List[Finding]] = None) -> List[Finding]:
        """files: list of (display_name, text_content). Returns findings."""
        if findings is None:
            findings = []
        for name, content in files:
            self.scan_text(content, name, findings)
        return findings


def is_text_ext(name: str) -> bool:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext in _TEXT_EXTS


def decode_text(raw: bytes) -> str:
    for enc in ("utf-8", "utf-16-le", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, ValueError):
            continue
    return raw.decode("utf-8", "replace")

