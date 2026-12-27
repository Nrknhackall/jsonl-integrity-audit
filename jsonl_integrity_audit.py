"""Bounded-memory JSON Lines validation with sanitized diagnostics."""
from __future__ import annotations
import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO

DEFAULT_MAX_LINE_BYTES = 8 * 1024 * 1024

@dataclass
class Issue:
    line: int
    byte_offset: int
    code: str

@dataclass
class Report:
    path: str
    lines: int
    valid: int
    invalid: int
    oversized: int
    issues: list[Issue]
    omitted_issues: int

def _pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result

def _reject_constant(_value):
    raise ValueError("non-standard numeric constant")

def _read_bounded_line(stream: BinaryIO, limit: int) -> tuple[bytes, bool, int]:
    """Bound line content bytes, excluding LF or CRLF terminators."""
    data = stream.readline(limit + 2)
    has_lf = data.endswith(b"\n")
    content = data[:-1] if has_lf else data
    if has_lf and content.endswith(b"\r"):
        content = content[:-1]
    too_large = len(content) > limit
    if not too_large or data.endswith(b"\n"):
        return data, too_large, len(data)
    consumed = len(data)
    while True:
        tail = stream.readline(65536)
        consumed += len(tail)
        if not tail or tail.endswith(b"\n"):
            break
    return data, True, consumed

def inspect_stream(stream: BinaryIO, path: str, max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
                   max_errors: int = 100) -> Report:
    if max_line_bytes < 1 or max_errors < 0:
        raise ValueError("limits must be non-negative (line limit must be positive)")
    lines = valid = invalid = oversized_count = omitted = 0
    issues: list[Issue] = []
    offset = 0
    while True:
        raw, too_large, consumed = _read_bounded_line(stream, max_line_bytes)
        if not raw:
            break
        lines += 1
        start = offset
        # The stream advances by the entire physical line, even when only its prefix was retained.
        if too_large:
            offset += consumed
            oversized_count += 1
            invalid += 1
            code = "line_too_large"
        else:
            offset += len(raw)
            has_lf = raw.endswith(b"\n")
            content = raw[:-1] if has_lf else raw
            if has_lf and content.endswith(b"\r"):
                content = content[:-1]
            code = ""
            if not content.strip():
                code = "blank_line"
            else:
                if lines == 1 and content.startswith(b"\xef\xbb\xbf"):
                    content = content[3:]
                    code = "utf8_bom"
                try:
                    decoded = content.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    code = code or "invalid_utf8"
                else:
                    try:
                        json.loads(decoded, object_pairs_hook=_pairs_no_duplicates,
                                   parse_constant=_reject_constant)
                    except ValueError as exc:
                        code = code or ("duplicate_key" if str(exc) == "duplicate key" else "invalid_json")
                    except (json.JSONDecodeError, RecursionError):
                        code = code or "invalid_json"
            if code:
                invalid += 1
            else:
                valid += 1
        if code:
            if len(issues) < max_errors:
                issues.append(Issue(lines, start, code))
            else:
                omitted += 1
    return Report(path, lines, valid, invalid, oversized_count, issues, omitted)

def inspect_file(path: Path, max_line_bytes=DEFAULT_MAX_LINE_BYTES, max_errors=100) -> Report:
    with path.open("rb") as stream:
        return inspect_stream(stream, str(path), max_line_bytes, max_errors)

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Validate JSON Lines without printing record contents.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--max-line-bytes", type=int, default=DEFAULT_MAX_LINE_BYTES)
    parser.add_argument("--max-errors", type=int, default=100)
    args = parser.parse_args(argv)
    if args.max_line_bytes < 1 or args.max_errors < 0:
        parser.error("--max-line-bytes must be positive and --max-errors must not be negative")
    try:
        report = inspect_file(args.file, args.max_line_bytes, args.max_errors)
    except OSError as exc:
        print(f"error: cannot read input ({exc.__class__.__name__})", file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    return 1 if report.invalid else 0

if __name__ == "__main__":
    raise SystemExit(main())

