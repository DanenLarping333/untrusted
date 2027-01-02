# Security Policy

## Security Model and Scope

`untrusted` provides two distinct layers with different trust guarantees:

1. **Behavioral Agent Skills** ([skills/untrusted-input/SKILL.md](skills/untrusted-input/SKILL.md), [skills/secret-hygiene/SKILL.md](skills/secret-hygiene/SKILL.md), [skills/untrusted-repo/SKILL.md](skills/untrusted-repo/SKILL.md)):
   - Written guidance for coding agents on data/instruction separation, credential hygiene, and untrusted repository triage.
   - Not an OS sandbox, permission boundary, or guarantee against prompt injection. Models can still fail under adversarial input; pair these skills with real isolation (containers, scoped credentials, and human approval for high-impact actions).

2. **Read-Only Local Scripts** (`scripts/scan-secrets.mjs`, `scripts/validate.mjs`):
   - Zero third-party dependencies (Node.js standard library only) and zero network calls.
   - Intended as bounded first-pass helpers, not proof that a repository is free of secrets or compliant with every upstream specification.

## Hardening Controls in `scripts/scan-secrets.mjs`

The scanner enforces the following defensive boundaries:

- **Bounded reads and traversal**: `1 MiB` per-file/blob read cap (reported as warnings / exit `2`), directory recursion cap of `64`, and automatic skipping of symbolic links and submodules. NUL-containing files are scanned as bytes; a symbolic link or special file named as a target produces a warning.
- **Safe staged Git inspection (`--staged`)**:
  - Reads exact blob object IDs recorded in the index while ignoring `refs/replace` replacement refs.
  - Disables lazy object fetching (`--no-lazy-fetch` / `GIT_NO_LAZY_FETCH=1`) and interactive Git prompts. On older Git builds without `--no-lazy-fetch`, promisor-related config keys cause an immediate fail-closed exit `2` before reading objects; effective config key names are checked without reading credential-bearing values.
  - Disables external Git hooks/helpers during inspection (`core.fsmonitor=false`, `--no-ext-diff`, `--no-textconv`).
- **Redacted, terminal-safe output**: matched secret values are never printed in full (`****abcd` for values longer than 8 characters; `****` for shorter values and private key headers). Control and bidi override characters in text output and CLI errors are escaped.

## Known Limits

- Does not scan Git commit history or parse `.gitignore`.
- Pattern-based detection can miss custom token formats, encoded/split credentials, multiline secrets, or unstructured high-entropy keys.
- `scripts/validate.mjs` checks this repository's frontmatter, line limits, and relative Markdown links; it is not a full YAML/CommonMark parser or behavioral security evaluation.

## Reporting a Vulnerability

If you find a security bug in `scripts/scan-secrets.mjs`, `scripts/validate.mjs`, or a flaw in the skill guidance (such as a secret-leakage path, Git command-injection vector, or scanner bypass):

- **Do not include real credentials, live API tokens, or private repository data** in public issues or pull requests.
- Use GitHub Private Vulnerability Reporting (Security tab -> Report a vulnerability) when available, or open a minimal report using strictly synthetic placeholder data.
- Include the affected file, Node.js and Git versions, OS, minimal reproduction steps, expected vs actual behavior, and exit code.
