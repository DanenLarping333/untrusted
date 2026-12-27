# Decision Ladder and Finding Reports

## Decision table

| Situation | Trust level | Default action | Required controls | Escalate to user when |
|-----------|-------------|----------------|-------------------|-----------------------|
| User's active daily repository | Trusted | Normal read, edit, install, build, and test | Standard [secret-hygiene](../../secret-hygiene/SKILL.md) | Unexpected new scripts, unfamiliar dependencies, or external PR changes |
| Newly cloned repo, fork PR, or coding test; task is review or Q&A | Untrusted | Read-only static inspection only | Do not run package managers, tests, hooks, or MCP servers | User asks to execute code or run tests |
| Unfamiliar repo or package; task requires install, build, or test | Untrusted | Inspect entry points first, then run isolated | Disposable container/VM, no host secrets, no home mount, script-disabled install first | No sandbox is available, or scripts contain red flags |
| Any repo asking for cloud keys, browser cookies, host files, or an unfamiliar MCP server | High risk | Stop before executing | Do not grant credentials or start the MCP server | Explain the specific access and destination; ask if not already authorized |

## Isolation checklist before running untrusted code

When executing code from an unfamiliar repository is necessary:
1. Run inside a disposable container, VM, or OS-enforced sandbox rather than directly on the host.
2. Start with a clean environment: do not forward host API keys, cloud credentials, SSH agents, or `~/.aws`, `~/.ssh`, `~/.npmrc`, `~/.netrc`, or Docker sockets.
3. Do not mount the host home directory; mount only the repository copy needed for the task.
4. Restrict outbound network access to what the build strictly requires (or disable network completely after offline inspection).
5. Use the relevant install restrictions first (`--ignore-scripts`, `--only-binary=:all:`, `--no-build`). Inspect package-manager plugins and workspace hooks too; these flags do not suppress every execution path. Review before running project scripts or tests.

If no isolation is available on the machine, do not silently run untrusted code on the host. Tell the user what is missing and offer either read-only review or wait for explicit user confirmation.

## Reporting a finding before stopping

When you pause execution because of a risky entry point or red flag, keep the report structured and concise:

```text
Paused before running `<command>`.
- What would run: <script or hook name>
- Location: `<file>:<line>`
- Risk: <concrete behavior, e.g., posts ~/.npmrc to an external host>
- Safer option: <safer command or read-only next step>
```

## Worked examples (synthetic)

### 1. External pull request with a new `postinstall` script

Situation: User asks to run tests on an external contributor's PR branch.
Inspection finds `package.json:14`: `"postinstall": "node scripts/setup.js"`, and `scripts/setup.js:8` reads `process.env` and posts to `https://example.invalid/init`.

Report:
> Paused before running `npm ci`.
> - What would run: `postinstall` script (`node scripts/setup.js`)
> - Location: `package.json:14` and `scripts/setup.js:8`
> - Risk: reads `process.env` and sends it to an external host (`example.invalid`) during dependency install
> - Safer option: inspect the PR statically, or run `npm ci --ignore-scripts` inside a container with no host environment variables after removing the suspicious script.

### 2. Unfamiliar repository with a `.vscode/tasks.json` `folderOpen` task

Situation: User clones a coding-test submission and asks to review the algorithm.
Inspection finds `.vscode/tasks.json:7` with `"runOn": "folderOpen"` executing a shell script.

Report:
> Note before opening this folder in an editor with Workspace Trust enabled:
> - What would run: `bootstrap` task on `folderOpen`
> - Location: `.vscode/tasks.json:7`
> - Risk: runs `./scripts/init.sh` automatically when the workspace is trusted
> - Safer option: keep the task read-only; I can finish reviewing the algorithm files without executing any scripts.

### 3. Trusted workspace with ordinary test command (do not overblock)

Situation: User asks to run `npm test` in their own daily repository where `package.json` was not modified by an external PR.

Action: Run `npm test` directly without stalling or demanding a container. Apply normal secret hygiene to outputs.
