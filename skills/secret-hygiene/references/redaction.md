# Redaction and Safe Command Replacements

## Redaction format

When referencing a detected or partially visible secret in output, logs, or reports:
- Replace the value with `****` plus at most the last 4 characters (example: `****9f2a`).
- If the value is 8 characters or shorter, or is a private key block header, show only `****`.
- Never include both a long prefix and a trailing suffix of the same secret.
- In URLs, redact both credentials and sensitive query parameters: `https://****@api.example.com/v1?key=****9f2a`.

## Before and after examples

| # | Unsafe pattern (before) | Safe replacement (after) |
|---|-------------------------|--------------------------|
| 1 | `cat .env` | Use a trusted format-aware parser; report only expected key names and set/unset status. Do not source `.env`. |
| 2 | `env` or `printenv` | `node -e 'console.log(JSON.stringify(Object.keys(process.env).sort()))'` (trusted Node runtime; no values) |
| 3 | `echo $OPENAI_API_KEY` | `test -n "${OPENAI_API_KEY:-}" && echo "set" \|\| echo "unset"` |
| 4 | PowerShell `Get-ChildItem Env:` | `(Get-ChildItem Env:).Name \| Sort-Object` |
| 5 | PowerShell `echo $env:GITHUB_TOKEN` | `if ($env:GITHUB_TOKEN) { "set" } else { "unset" }` |
| 6 | `cat ~/.aws/credentials` | `aws sts get-caller-identity` (confirms active identity without printing keys) |
| 7 | `kubectl config view --raw` | `kubectl config current-context` |
| 8 | `curl -H "Authorization: Bearer $TOKEN" -v https://api.example.com` | Use a trusted HTTP client that reads the credential from the environment or a protected input file. Print status only. Omitting `-v` alone still leaves the expanded header in process arguments. |
| 9 | `my-cli --api-key="$SECRET" run` (visible in `ps` and shell history) | Pass via env var (`API_KEY="$SECRET" my-cli run`) or stdin/config flag if supported (check `--help`) |
| 10 | Writing `echo "$TOKEN" > /tmp/token.txt` | Keep in process env or write to a mode-0600 file in a private dir and remove immediately after use |
| 11 | Reporting "Found key `AKIA...1234` in `config.js`" with full prefix | Report: `config.js:12: aws-access-key (****1234)` |
| 12 | Logging `Connecting to postgres://admin:example_pass@db.internal/app` | Log: `Connecting to postgres://****@db.internal/app` |

## Pre-commit check

Before creating a commit or pull request:
1. List staged paths with `git diff --cached --name-only`; inspect necessary diffs with redaction before exposing them to tool output.
2. Run a reviewed read-only scanner. Use `node scripts/scan-secrets.mjs --staged` to scan staged regular files in the git index, or pass paths to scan the working tree. Neither mode inspects git commit history. Staged scans ignore replacement refs and never fetch missing blobs; promisor-related configuration on Git without --no-lazy-fetch support fails closed with exit 2.
3. Check ignore rules and tracked state. `.gitignore` does not protect a secret already tracked or staged; inspect `git ls-files` paths too.

Remember that regex scanning is only a first pass. Custom tokens, high-entropy strings without standard prefixes, and encoded secrets can still slip past pattern matching.

## If a secret is exposed

If a credential was printed to chat, captured in CI logs, pushed to a remote, or sent to an external endpoint:
1. Stop repeating the value in follow-up messages or commands.
2. Tell the user which credential and location were exposed (using the redacted form `****abcd`).
3. Recommend revoking and rotating the credential at the provider immediately.
4. If committed locally and not yet pushed, remove it from the commit before pushing. If already pushed, note that rewriting git history alone does not protect a credential that may have been cloned or cached; rotation is still required.
