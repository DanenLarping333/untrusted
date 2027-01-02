# CI and Pre-Commit Integration

Use `scripts/scan-secrets.mjs` as a bounded, read-only first pass before commits and pull requests. It requires Node.js 22+ with zero external dependencies and makes no network requests.

## Exit Code Handling

Treat exit codes explicitly in hooks and CI:

| Exit code | Meaning | Recommended gate action |
|---:|---|---|
| `0` | Scan completed with zero findings and zero skipped unreadable/oversized files | Allow commit or pass check |
| `1` | One or more potential secrets detected | Block and inspect redacted locations |
| `2` | Invalid arguments, Git error, oversized/unreadable file warning, or fail-closed promisor check on older Git | Fail closed (do not treat as clean) |

Never collapse exit `2` into a pass. On partial-clone repositories using older Git versions without `--no-lazy-fetch`, the scanner intentionally exits `2` before reading staged objects rather than triggering a lazy fetch.

## Local Pre-Commit Hook (Trusted Repos Only)

Only install Git hooks in repositories you already trust. Never run or copy hook files supplied by an unfamiliar repository; see [skills/untrusted-repo/SKILL.md](../skills/untrusted-repo/SKILL.md).

Example `.git/hooks/pre-commit` script pointing to a trusted local copy of `scan-secrets.mjs`:

```sh
#!/bin/sh
set -eu

SCANNER="/path/to/trusted/untrusted/scripts/scan-secrets.mjs"

if [ ! -f "$SCANNER" ]; then
  echo "pre-commit: scanner not found at $SCANNER" >&2
  exit 2
fi

node "$SCANNER" --staged
```

Why `--staged`:
- Scans the exact blobs staged in the Git index, independent of unstaged working-tree edits.
- Ignores `refs/replace` replacement refs and disables `core.fsmonitor`, `--no-ext-diff`, and `--no-textconv`.
- Prints only redacted matches (`path:line: rule-name (****abcd)` or `****`), keeping raw values out of terminal scrollback.

## GitHub Actions Example

Run the scanner in a read-only workflow job without persisting Git credentials:

```yaml
name: Secret Scan

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: 22
      - name: Run read-only working-tree scan
        run: node path/to/untrusted/scripts/scan-secrets.mjs .
```

## Parsing `--json` Output

When integrating into automated checks, use `--json` to receive one JSON object on `stdout`:

```json
{
  "mode": "staged",
  "findings": [],
  "warnings": [],
  "error": null,
  "exitCode": 0
}
```

- Check `exitCode` and `error` first; inspect `warnings` even when `findings` is empty.
- Treat `exitCode === 0` as "no pattern match within `1 MiB` / depth `64` static scope", not proof that a repository contains no secrets. See [SECURITY.md](../SECURITY.md) for detection limits.
