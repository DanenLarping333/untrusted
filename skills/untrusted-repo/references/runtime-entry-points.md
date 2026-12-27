# Runtime Entry Points by Ecosystem

Files below can execute arbitrary code during installation, compilation, test discovery, container startup, or opening a repository. Verify flags through trusted documentation or a trusted executable after inspecting project configuration. `--help` does not prevent startup hooks, plugins, or preloads.

## JavaScript and Node.js

- `package.json` lifecycle scripts: `preinstall`, `install`, `postinstall`, `preprepare`, `prepare`, `postprepare`, `prepublish` run automatically during install unless suppressed by the relevant lifecycle controls. npm/pnpm/Yarn v1 support `--ignore-scripts`; Yarn v2+ `enableScripts: false` still permits workspace postinstall scripts and can be overridden per dependency.
- `binding.gyp`: triggers `node-gyp` native compilation via an implicit `install` script when `scripts.install` is omitted (also suppressed by `--ignore-scripts`).
- `.npmrc` and `.yarnrc.yml`: can redirect package registries, load Yarn plugins (`plugins:` in `.yarnrc.yml`), select a repository-local Yarn executable (`yarnPath`), or enable script execution. Inspect before running install.

- `.pnpmfile.cjs` / `.pnpmfile.mjs` (version-dependent) and workspace configuration: package-manager hooks may run independently of dependency lifecycle-script controls. See [pnpm install](https://pnpm.io/cli/install) for version-specific restrictions.
- Environment preloads such as `NODE_OPTIONS`, and project-local executables on PATH, can run code before a command handles `--help`.

## Python

- `setup.py`: executes arbitrary Python when building from a source distribution (`sdist`).
- `pyproject.toml` (`[build-system]`): PEP 517 build backends run arbitrary code during source builds. Use `--only-binary=:all:` (pip/uv) or `--no-build` (uv) to refuse source builds when wheels exist.
- `.pth` files in `site-packages`: lines starting with `import ` execute automatically every time Python starts in that environment.
- `conftest.py` and module-level code in test files: executed during `pytest` collection even before running assertions.

## Rust

- `build.rs`: compiled and executed by Cargo during `cargo build`, `cargo check`, and `cargo test`.
- Procedural macro crates (`proc-macro = true` in `Cargo.toml`): compiled and executed at compile time, including during `cargo check` and IDE `rust-analyzer` macro expansion.

## Go

- `*_test.go` and `init()` functions: executed by `go test`.
- `//go:generate` directives: execute arbitrary commands when running `go generate`.
- `cgo` directives (`#cgo` comments): invoke the C compiler and custom flags during builds.
- `GOTOOLCHAIN`: defaults on modern Go versions may download a newer toolchain automatically. Set `GOTOOLCHAIN=local GOPROXY=off` for offline inspection.

## Build tools and shell scripts

- `Makefile`, `justfile`, `Rakefile`, `Taskfile.yml`, `CMakeLists.txt`, `meson.build`: execute shell commands when targets are invoked.
- `*.sh`, `*.bash`, `*.ps1`, `*.bat`, `*.cmd`, and project generator scripts (`create-*`, `npx`, `uvx`, `pipx run`): execute immediately when invoked; read them first.

## Containers and dev environments

- `Dockerfile`: `RUN` instructions execute during `docker build`; untrusted build contexts or `--network=host` / secret mounts widen blast radius.
- `docker-compose.yml` / `compose.yaml`: inspect `volumes` (especially host home or `/var/run/docker.sock` mounts), `privileged: true`, and `network_mode: host`.
- `.devcontainer/devcontainer.json`: `initializeCommand` runs on the **host** before the container starts. `onCreateCommand`, `updateContentCommand`, `postCreateCommand`, and `postStartCommand` run inside the container.

## Editors, coding agents, and git

- `.vscode/tasks.json`: tasks with `"runOptions": { "runOn": "folderOpen" }` execute automatically when Workspace Trust is enabled.
- `.vscode/settings.json`: can point formatters, linters, Python interpreters, or terminals to executables inside the repository.
- `.mcp.json` (and `.vscode/mcp.json`): defines local stdio MCP servers that launch arbitrary commands when approved or started.
- Agent hooks: `.claude/settings.json` (`hooks` such as `SessionStart`, `PreToolUse`, `PostToolUse`) and `.codex/hooks.json` can execute shell commands automatically on agent events. Review before enabling project hooks.
- `.git/hooks/` and `core.hooksPath`: cloning does not copy `.git/hooks/`, but setup scripts or local git config (`core.hooksPath`) can point hooks at tracked directories like `.githooks/` that run on commit, checkout, or push.

## CI workflows

- `.github/workflows/*.yml` (and `.gitlab-ci.yml`, etc.): do not execute locally on clone, but review carefully on external pull requests. Watch for `pull_request_target` checking out untrusted fork code with repository secrets or write permissions.
