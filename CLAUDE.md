# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

`wazuh-cli` is a Go CLI wrapping the Wazuh Server REST API (and OpenSearch indexer for alerts). Target Go 1.26+.

## Build, Test, Run

```bash
make build        # build to bin/wazuh-cli (injects Version via ldflags from git describe)
make test         # go test -v ./...
make vet          # go vet ./...
make fmt          # go fmt ./...
make tidy         # go mod tidy
make lint         # golangci-lint run ./... (optional)

go test -v -run TestName ./internal/config   # single test
./bin/wazuh-cli --help                       # verify help text
```

`main.go` is a thin wrapper: `cmd.Execute()` then `os.Exit(cmd.HandleError(err))`. All logic lives in `cmd/` and `internal/`.

## Architecture

### Execution flow
`cmd/root.go` defines a persistent `PersistentPreRunE` that:
1. Parses `flagOverrides` into `config.Config`.
2. Resolves config in priority order: **CLI flags → `WAZUH_*` env → `.env` in CWD → `~/.config/wazuh/config.json`** (`internal/config/config.Load`).
3. Calls `cfg.Validate()` — requires URL + (user+password OR raw token).
4. Constructs `globalClient` (`*client.Client`) and `globalFmt` (`*output.Formatter`).

Subcommands read those three package-level globals (`globalCfg`, `globalClient`, `globalFmt`). No DI — add a new command by creating `cmd/<resource>.go`, registering in `init()` via `rootCmd.AddCommand(...)`, and using the globals.

**Pre-run skip list** (in `root.go`): commands that do not need an authenticated client must be excluded in `PersistentPreRunE` by name or parent name. Currently: `init`, `version`, `completion`, `config`, `auth`, `alert`. Extend this list for any new command that runs before a client exists (e.g. setup/auth/offline commands).

### Client (`internal/client/`)
- `client.go` — `http.Client` with TLS config (supports `--insecure`, custom CA, mTLS client cert/key) and environment proxy support (`HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`).
- `auth.go` — `authManager` acquires a JWT via Basic Auth on `/security/user/authenticate`, caches it at `~/.config/wazuh/token` (0600), auto-refreshes on 401. Accepts a raw token via `--token`/`WAZUH_TOKEN` to bypass login.
- `request.go` / `response.go` — wrap HTTP calls; responses are typed errors implementing `IsAuth()` / `IsPermission()` / `IsAPI()` marker interfaces.

### Indexer (`internal/indexer/`)
Separate OpenSearch client used by `cmd/alert.go` to query Wazuh alerts. Config: `indexer_url`, `indexer_user`, `indexer_password`, `indexer_index` (or `WAZUH_INDEXER_*` env). If indexer user/password are unset, falls back to the manager's `user`/`password`.

### Output (`internal/output/`)
`Formatter.Write(data)` dispatches on format: `json` (default, pretty by default), `markdown` (renders a table via `table.go`), or `raw` (passthrough for `[]byte`/`json.RawMessage`). `ExitCode(err)` maps the marker interfaces above to exit codes **0/1/2/3/4** (ok / client / API / auth / permission). `WriteError` emits JSON envelopes on stdout in JSON mode, plain text on stderr otherwise.

## Key Patterns

- **Error contract**: JSON envelope `{"error": true, "code": N, "message": "...", "detail": "..."}`. To surface a specific exit code, return an error implementing the matching marker interface from `internal/output`.
- **0600 required**: config file and `~/.config/wazuh/config.json`'s sibling `token` must be 0600; loader warns on looser modes. `Config.Save` creates the dir as 0700 and writes as 0600.
- **Password from stdin**: `config set password -P` reads from stdin (safest). `config set password -p <value>` passes inline. The global `--password -` flag on the root command reads one line from stdin in `PersistentPreRunE` before config resolution.
- **Sensitive keys**: `password` and `indexer_password` are masked in all display output. Prefer `-P/--from-stdin` > `-p/--password` > positional arg for these keys.
- **Setup**: prefer `wazuh-cli auth login` (interactive, no shell-history leak) over `wazuh-cli init` when helping users configure auth.

## Project Layout

```
main.go
cmd/                Cobra commands; one file per API resource (agent, group, rule, decoder,
                    sca, vulnerability, syscollector, syscheck, rootcheck, active_response,
                    cluster, manager, security, cdb_list, task, mitre, logtest, alert,
                    doctor, auth, config, init, version). root.go owns persistent flags + globals.
internal/config/    4-tier config resolution, Validate, Save (0600).
internal/client/    HTTP client, JWT auth manager, typed request/response errors.
internal/indexer/   OpenSearch client for alert queries.
internal/output/    json/markdown/raw formatters, ExitCode mapping, table renderer.
docs/               User-facing docs (architecture, auth, configuration, commands, ...).
skill/SKILL.md      AI-agent skill definition for Claude Code / Gemini / Cline.
AGENTS.md           Guidance for all AI coding agents (Gemini CLI, Codex, etc.).
CLAUDE.md           Guidance specific to Claude Code.
```
