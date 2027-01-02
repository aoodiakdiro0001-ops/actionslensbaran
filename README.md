# ActionsLensBaran

**Local-first GitHub Actions security & CI-cost auditor.**
Scans workflow YAML files on your disk — no GitHub API, no uploads, no
account. Python 3.10+ standard library only (also runs on 3.8+);
Windows/macOS/Linux.

![cover](assets/cover.png)

> Scope note (v1.0, honest): ActionsLensBaran audits **workflow files**
> (`.github/workflows/*.yml|yaml`). It does not download or parse Actions
> run logs — that is a different job and is not claimed here.

## Why

Most workflow risk is static and obvious once you look: third-party actions
pinned to movable tags instead of commit SHAs, `${{ github.event… }}`
expressions interpolated straight into `run:` shell blocks (script
injection), `permissions: write-all`, jobs with no `timeout-minutes`
(→ the 360-minute default burning billable minutes on a hung run), and no
top-level `concurrency:` block (→ superseded runs keep billing instead of
being cancelled). ActionsLensBaran flags all of these in one local pass.

## Quick start

```bash
python3 actionslensbaran.py scan .                       # audit a whole repo
python3 actionslensbaran.py scan .github/workflows/ci.yml --json
python3 actionslensbaran.py scan . --fail-on high        # CI gate: exit 1 on high+
```

## Checks

- **Unpinned actions** — third-party `uses:` not pinned to a 40-char commit SHA
- **Script injection** — untrusted `github.event` / `inputs` expressions inside `run:` blocks
- **Permissions** — missing top-level `permissions:` or overly broad `write-all`
- **Runaway cost** — missing job `timeout-minutes` (defaults to 360 min)
- **Wasted minutes** — missing top-level `concurrency:` block
- **Hardcoded secrets** — token-shaped strings in workflow files

Findings carry severities (low/medium/high); `--fail-on` turns the tool
into a pre-push/CI gate with exit code 1.

## Demo

`assets/demo.mp4` runs the tool against two tiny demo repos in `examples/`:
`bad-repo` (unpinned action, event injection into `run:`, `write-all`,
no timeout/concurrency, a fake token) and `good-repo` (SHA-pinned,
least-privilege permissions, timeout + concurrency) — findings vs clean.

## Tests

`python3 -m unittest discover -s tests -v`

## Buy

$19 one-time (launch code **LAUNCH25** = 25% off → $14.25) at
https://baranavi.gumroad.com/l/vzsjh — you are paying for the packaged release,
support and updates; the source here is MIT-licensed. Original clean-room
tool; not affiliated with GitHub.
