"""Input followed into SQL through .NET IL (masa.ilflow), on assemblies built
by the C# compiler from tests/data/SqlChecks.cs."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from masa import cil, ilflow  # noqa: E402
from masa.apk import analyze_apk  # noqa: E402
from masa.samples import build_apk  # noqa: E402

FORMS, DROID = "InputView.Text", "TextView.Text"
EXTRA = "Intent.GetStringExtra"
EXPECTED = {
    "BadConcat": ("SQLiteConnection.Execute", FORMS),
    "BadInterpolated": ("SQLiteConnection.Execute", FORMS),
    "BadFormatMany": ("SQLiteConnection.Execute", FORMS),
    "BadBuilder": ("SQLiteDatabase.RawQuery", DROID),
    "BadBranch": ("SQLiteDatabase.ExecSQL", FORMS),
    "BadCommandText": ("SqliteCommand.CommandText", EXTRA),
    "BadCommandNew": ("new SqliteCommand", EXTRA),
    "BadHelper": ("SQLiteConnection.Query", FORMS),
    "BadAsync": ("SQLiteAsyncConnection.QueryAsync", FORMS),
    "BadField": ("SQLiteConnection.Execute", FORMS),
    "BadReturn": ("SQLiteConnection.Execute", FORMS),
    "Repo.Find": ("SQLiteConnection.Execute", FORMS),        # by interface
    "SqlStore.Drop": ("SQLiteConnection.Execute", FORMS),    # by base class
}


def _data(name):
    with open(os.path.join(HERE, "data", name), "rb") as fh:
        return fh.read()


class TestSql(unittest.TestCase):

    def test_input_in_sql(self):
        for name in ("SqlChecks.dll", "SqlChecksDebug.dll"):
            with self.subTest(name):
                found = ilflow.sql_from_input(cil.Assembly(_data(name)))
                self.assertEqual(
                    {where.replace("BankApp.", "").replace("Page.", ""): text
                     for where, text in found},
                    {m: "%s with %s in the SQL" % (sink, src)
                     for m, (sink, src) in EXPECTED.items()})
                self.assertEqual(len(found), len(EXPECTED))

    def test_an_assembly_without_sql_calls(self):
        self.assertEqual(
            ilflow.sql_from_input(cil.Assembly(_data("PrefChecks.dll"))), [])

    def test_damaged_code_does_not_raise(self):
        good = _data("SqlChecks.dll")
        for at in range(0x200, len(good), 13):
            bad = good[:at] + b"\xff\xff\xff" + good[at + 3:]
            try:
                ilflow.sql_from_input(cil.Assembly(bad))
            except ValueError:
                pass                # what the caller expects and reports

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stdout(io.StringIO()):
            path = build_apk(tmp)
            with zipfile.ZipFile(path, "a") as zf:
                zf.writestr("assemblies/SqlChecks.dll", _data("SqlChecks.dll"))
            result = analyze_apk(path, use_decompiler=False)
        found = [f for f in result.findings if f.rule.id == "INP-001" and
                 f.file == "assemblies/SqlChecks.dll"]
        self.assertEqual(len(found), len(EXPECTED))
        self.assertIn("BankApp.Page.BadConcat: SQLiteConnection.Execute with "
                      "InputView.Text in the SQL", [f.snippet for f in found])


if __name__ == "__main__":
    unittest.main()
