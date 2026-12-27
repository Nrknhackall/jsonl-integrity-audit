# JSONL Integrity Audit

A small Python 3.11+ command line tool that validates JSON Lines files using only the standard library. It checks records one physical line at a time with a configurable byte limit, rejects duplicate object keys and non-standard numeric constants, and reports sanitized issue codes with line numbers and byte offsets. Record values are never included in reports. Input files are read only.

## Usage

```powershell
python jsonl_integrity_audit.py events.jsonl
python jsonl_integrity_audit.py events.jsonl --max-line-bytes 1048576 --max-errors 25
```

The command prints a JSON summary. Exit codes are `0` when all records are valid, `1` when one or more records are invalid, and `2` when the input cannot be read. Oversized physical lines are drained without buffering the full line, allowing later records to be checked. The byte limit applies to JSON content and excludes LF or CRLF line terminators. The default maximum is 8 MiB per line.

Each issue contains only a one-based line number, zero-based byte offset, and a stable code (`blank_line`, `utf8_bom`, `invalid_utf8`, `duplicate_key`, `invalid_json`, or `line_too_large`). UTF-8 BOM on the first record is reported as an issue. Empty files are valid. A final record does not need a newline.

## Test

```powershell
python -m unittest discover -s tests -v
```

No network access, external packages, or file modifications are used.

## License

MIT. See [LICENSE](LICENSE).
