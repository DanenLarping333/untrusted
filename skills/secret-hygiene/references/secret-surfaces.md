# Secret Surfaces

This reference lists common locations where credentials live on developer machines and CI runners, along with safe ways to verify configuration without printing secret values.

## 1. Process environment and shell startup files

Surfaces:
- Process environment (`env`, `printenv`, `set`, PowerShell `Env:` drive)
- Shell configs (`~/.bashrc`, `~/.zshrc`, `~/.profile`, PowerShell `$PROFILE`)

Safe checks:
- Print names through a trusted runtime API, not line-based filtering: `node -e 'console.log(JSON.stringify(Object.keys(process.env).sort()))'`. Multiline values can escape `env | cut` pipelines.
- Check one variable's presence: `test -n "${GITHUB_TOKEN:-}" && echo set || echo unset`
- PowerShell presence check: `if ($env:GITHUB_TOKEN) { "set" } else { "unset" }`

## 2. Project `.env` and local secret files

Surfaces:
- `.env`, `.env.local`, `.env.development.local`, `.env.production`, `.env.test`
- Local certificate or key files: `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `service-account*.json`

Safe checks:
- Use a trusted parser for the actual `.env` format. Report only expected key names and set/unset status; do not source the file or print multiline values.
- Compare keys against `.env.example` without printing values.
- Check ignore rules with `git check-ignore -v .env` and tracked state with `git ls-files -- .env`. Ignore rules do not protect already tracked files.

## 3. SSH and GPG keys

Surfaces:
- `~/.ssh/id_*` (private keys without `.pub`), `~/.ssh/config` (sometimes holds identity paths or jump hosts)
- `~/.gnupg/private-keys-v1.d/`

Safe checks:
- Check permissions and filenames only: `ls -la ~/.ssh`
- Check loaded agent identities (fingerprints, not key material): `ssh-add -l`
- Reading public keys (`*.pub`) is generally safe; never read private key files.

## 4. Cloud provider and Kubernetes configs

Surfaces:
- AWS: `~/.aws/credentials`, `~/.aws/sso/cache/`
- Google Cloud: `~/.config/gcloud/credentials.db`, `application_default_credentials.json`
- Azure: `~/.azure/accessTokens.json`, `~/.azure/msal_token_cache.*`
- Kubernetes: `~/.kube/config` (often embeds client certificates or bearer tokens)

Safe checks:
- Verify active identity through provider CLIs rather than reading files: `aws sts get-caller-identity`, `gcloud auth list`, `kubectl config current-context` (check `--help` on your installed CLI versions).
- Never run `kubectl config view --raw` or `cat ~/.aws/credentials`.

## 5. Package managers, git, and container registries

Surfaces:
- `~/.npmrc` (`_authToken`)
- `~/.pypirc` (PyPI tokens)
- `~/.netrc` (HTTP/git passwords)
- `~/.git-credentials` (plaintext git tokens)
- `~/.docker/config.json` (`auths` base64 credentials)
- `~/.config/gh/hosts.yml` (GitHub CLI tokens)

Safe checks:
- Use status commands that hide tokens: `gh auth status`, `npm whoami`.
- Check whether a config file exists (`test -f ~/.npmrc`) instead of dumping it.

## 6. Browser state, CI secrets, and AI/MCP configs

Surfaces:
- Browser profile directories (cookies, session storage, saved logins)
- CI environment variables and secret files in GitHub Actions, GitLab CI, etc.
- Local AI/editor/MCP client configs that store API keys or OAuth tokens

Safe checks:
- Never inspect browser cookie databases during normal coding tasks.
- In CI workflows, avoid `set -x` around steps handling secrets and never echo secret expressions into logs or step summaries.
- When debugging an MCP connection, check server names and error codes without printing `env` blocks from client config files.
