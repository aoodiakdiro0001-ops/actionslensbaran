# ActionsLensBaran

Local-first GitHub Actions workflow security and CI cost auditor.
Zero external dependencies. Zero telemetry. Python 3.10+ stdlib only.

## Checks
- Unpinned third-party actions (not pinned to a 40-char commit SHA)
- Script injection via untrusted github.event or inputs expressions inside run blocks
- Missing top-level permissions or overly broad write-all permissions
- Missing job timeout-minutes (defaults to 360 min runaway bill)
- Missing top-level concurrency block (wasted CI minutes on superseded runs)
- Potential hardcoded secret tokens

## Usage
    python3 actionslensbaran.py scan .
    python3 actionslensbaran.py scan .github/workflows/ci.yml --json
    python3 actionslensbaran.py scan . --fail-on high

## Tests
    python3 -m unittest discover -s tests -v

## License
MIT License - Baran Avisat (2027)
