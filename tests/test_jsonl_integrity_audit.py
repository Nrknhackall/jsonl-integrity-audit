import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from jsonl_integrity_audit import inspect_stream, inspect_file

ROOT = Path(__file__).resolve().parents[1]

class JsonlAuditTests(unittest.TestCase):
    def check(self, data, **kwargs):
        return inspect_stream(io.BytesIO(data), "synthetic.jsonl", **kwargs)

    def test_valid_rows_and_final_without_newline(self):
        r = self.check(b'{"a":1}\n[true, null]\n"last"')
        self.assertEqual((r.lines, r.valid, r.invalid), (3, 3, 0))

    def test_malformed_row_does_not_stop_following_rows(self):
        r = self.check(b'{"ok":1}\nSECRET-NOT-JSON\n{"ok":2}\n')
        self.assertEqual((r.valid, r.invalid), (2, 1))
        self.assertEqual(r.issues[0].line, 2)

    def test_blank_line_flagged(self):
        r = self.check(b'{"x":1}\n \t\n')
        self.assertEqual(r.issues[0].code, "blank_line")

    def test_nested_duplicate_key_flagged_without_key_disclosure(self):
        r = self.check(b'{"safe":{"private-key":1,"private-key":2}}')
        self.assertEqual(r.issues[0].code, "duplicate_key")
        self.assertNotIn("private-key", json.dumps(r.__dict__, default=lambda x: x.__dict__))

    def test_nonstandard_nan_rejected(self):
        self.assertEqual(self.check(b'{"n":NaN}').issues[0].code, "invalid_json")

    def test_invalid_utf8(self):
        self.assertEqual(self.check(b'{"x":"\xff"}').issues[0].code, "invalid_utf8")

    def test_bom_flagged_and_offset_zero(self):
        r = self.check(b'\xef\xbb\xbf{"secret":1}\n')
        self.assertEqual((r.issues[0].code, r.issues[0].byte_offset), ("utf8_bom", 0))

    def test_oversized_line_is_drained_and_offset_tracks_next_line(self):
        r = self.check(b'123456789\nx\n', max_line_bytes=4)
        self.assertEqual(r.issues[0].code, "line_too_large")
        self.assertEqual((r.lines, r.invalid, r.issues[1].byte_offset), (2, 2, 10))

    def test_line_limit_excludes_lf_and_crlf_terminators(self):
        lf = self.check(b'1\n', max_line_bytes=1)
        crlf = self.check(b'1\r\n', max_line_bytes=1)
        self.assertEqual((lf.valid, lf.invalid, lf.oversized), (1, 0, 0))
        self.assertEqual((crlf.valid, crlf.invalid, crlf.oversized), (1, 0, 0))

    def test_lone_cr_without_lf_counts_as_line_content(self):
        oversized = self.check(b'1\r', max_line_bytes=1)
        within_limit = self.check(b'1\r', max_line_bytes=2)
        self.assertEqual((oversized.valid, oversized.invalid, oversized.oversized), (0, 1, 1))
        self.assertEqual((within_limit.valid, within_limit.invalid, within_limit.oversized), (1, 0, 0))

    def test_oversized_crlf_line_is_drained_and_offset_tracks_next_line(self):
        r = self.check(b'12\r\n1\n', max_line_bytes=1)
        self.assertEqual((r.lines, r.valid, r.invalid, r.oversized), (2, 1, 1, 1))
        self.assertEqual((r.issues[0].code, r.issues[0].byte_offset), ("line_too_large", 0))

    def test_issue_cap_counts_omitted(self):
        r = self.check(b'x\ny\nz', max_errors=1)
        self.assertEqual((len(r.issues), r.omitted_issues, r.invalid), (1, 2, 3))

    def test_diagnostics_never_include_record_values(self):
        r = self.check(b'{"password":"TOP-SECRET"}\nnot-json-TOP-SECRET\n')
        self.assertNotIn("TOP-SECRET", json.dumps(r.__dict__, default=lambda x: x.__dict__))

    def test_file_is_not_modified(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "input.jsonl"
            data = b'{"a":1}\n'
            p.write_bytes(data)
            inspect_file(p)
            self.assertEqual(p.read_bytes(), data)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.jsonl"
            bad = Path(td) / "bad.jsonl"
            good.write_bytes(b'{"a":1}\n')
            bad.write_bytes(b'BAD-SECRET\n')
            ok = subprocess.run([sys.executable, str(ROOT / "jsonl_integrity_audit.py"), str(good)], capture_output=True, text=True, errors="replace")
            ng = subprocess.run([sys.executable, str(ROOT / "jsonl_integrity_audit.py"), str(bad)], capture_output=True, text=True, errors="replace")
            self.assertEqual(ok.returncode, 0)
            self.assertEqual(ng.returncode, 1)
            self.assertNotIn("BAD-SECRET", ng.stdout)

    def test_invalid_limits_rejected(self):
        with self.assertRaises(ValueError):
            self.check(b'{}', max_line_bytes=0)
        with self.assertRaises(ValueError):
            self.check(b'{}', max_errors=-1)

if __name__ == "__main__":
    unittest.main()

