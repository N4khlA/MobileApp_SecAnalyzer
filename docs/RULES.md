# Writing masa rules

masa's pattern rules are data: one TOML file per category in
[`masa/data/rules/`](../masa/data/rules/). You can add your own without
touching Python and run them with `masa analyze app.apk --rules my-rules/`.

```toml
[[rule]]
id = "ACME-001"                 # LETTERS-123, unique across all rules
title = "Internal debug host"
severity = "medium"             # critical | high | medium | low | info
owasp = "M8"                    # OWASP Mobile Top 10 (2023): M1..M10
cwe = "CWE-489"                 # optional
masvs = "MASVS-CODE-4"          # optional
pattern = 'debug\.acme\.internal'
pattern-not = '//\s*allowed'    # optional: drop a match whose line matches
pattern-inside = 'release\s*\{[^}]*\}'  # optional: keep only matches inside
targets = ["code", "config"]    # optional: file kinds the rule runs on
description = "A debug host ships in the build."
remediation = "Strip it from release builds."

[rule.test]
vulnerable = ['String h = "debug.acme.internal";']    # must match
safe = ['String h = "debug.acme.internal"; // allowed']  # must not
file = "Fixture.java"           # optional: name the fixtures are scanned as
```

## Fields

| Field | Meaning |
|---|---|
| `id`, `title`, `severity`, `owasp`, `description`, `remediation` | Required. |
| `category` | Defaults to the file name (`crypto.toml` -> `crypto`). Built-in categories pick default targets (crypto, storage and IPC rules only run on code). |
| `pattern` | A Python regex, applied with `re.MULTILINE` to each text file and to each string extracted from dex and native binaries. Use TOML literal strings (`'...'` or `'''...'''`) so backslashes need no escaping. A rule without a pattern only names a check implemented in code. |
| `pattern-not` | A match is dropped when its line (or, in binaries, its string) also matches. On a minified line (over 240 characters) the 240 characters around the match stand in for the line. |
| `pattern-inside` | A match is kept only when it lies inside a match of this regex in the same file (in binaries: the string must match it). |
| `targets` | File kinds: `source`, `native_source`, `dex`, `native`, `config`, `doc` (docs, license texts, and translation files under `locales/`, `i18n/`, `l10n/`, `lang/` or `translations/`), `resource` (the string values compiled into an APK's `resources.arsc`; network rules skip them by default, since they are mostly UI text), `other`, or the groups `code` (source and binaries), `native`, `sources`. |
| `[rule.test]` | Fixtures: every `vulnerable` text must produce a finding, no `safe` text may. Scanned as `Fixture.java` (`fixture.c` for the `native` category) unless `file` says otherwise. |

Unknown keys, a bad regex, a severity or OWASP id outside the lists, or an id
that clashes with a built-in rule are errors: masa refuses the file and
names the rule.

## Checking a rule

```bash
masa rules --test my-rules/          # run the fixtures, exit 1 on a failure
masa rules my-rules/                 # list them
masa analyze app.apk --rules my-rules/ --fail-on high
```

`masa rules --test` with no path checks the built-in rules; CI runs it on
every change. A rule that changes the benchmark numbers should also be
measured with `python bench/run.py` (see `bench/BENCHMARK.md`).
