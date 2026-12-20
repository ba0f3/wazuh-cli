# Architecture Overview

`wazuh-cli` is designed as a production-grade, non-interactive command-line interface for the Wazuh API, optimized for both human developers and autonomous AI agents.

## Design Philosophy

- **Zero Interactivity**: All commands (except `init` and `auth login`) are strictly flag-driven. This ensures compatibility with automated orchestration and headless environments.
- **Machine-First Output**: JSON is the default output format, ensuring that results can be easily parsed by `jq` or LLM tools.
- **Security by Design**: 
  - Configuration and token files are created with `0600` permissions.
  - Sensitive data (passwords) is masked in debug logs and `config list` output.
  - Multi-method authentication fallbacks ensure connectivity across different server versions.

## Component Structure

```mermaid
graph TD
    CLI[Root Command] --> Sub[Resource Commands: agent, rule, etc.]
    Sub --> Client[Internal API Client]
    Client --> Auth[Auth Manager]
    Auth --> Cache[Token Cache: ~/.config/wazuh/token]
    Auth --> API[Wazuh API Server]
    Config[Config Resolver] --> CLI
    Config --> Client
```

### Internal Packages

- `cmd/`: Command definitions using `spf13/cobra`. Handles flag parsing and output formatting. The `doctor` command detects the Manager API version (4.x/5.x), probes version-appropriate read endpoints, and verifies Indexer search access directly on alert/findings and (on 5.x) threatintel rules/decoders indices, emitting a structured health/permission report.
- `internal/config/`: Hierarchical configuration resolution (CLI > Env > .env > JSON).
- `internal/client/`: Wazuh-specific HTTP client wrapper with TLS/mTLS, environment proxy (`HTTPS_PROXY`) support, and typed API/auth/permission errors.
- `internal/indexer/`: OpenSearch client for alert queries (also used by `doctor`).
- `internal/output/`: Standardized JSON/Markdown/Raw output handlers and exit code mapping.

## AI Agent Integration

The CLI includes a built-in `skill/SKILL.md` that defines the tool's interface for AI agents. This allows agents to:
1. Understand the command hierarchy.
2. Resolve authentication requirements automatically.
3. Parse structured JSON responses for downstream tasks.
