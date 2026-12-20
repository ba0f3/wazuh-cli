# Authentication and Security

`wazuh-cli` implements a robust authentication system to ensure secure and reliable communication with the Wazuh API.

## Authentication Flow

The CLI uses JWT (JSON Web Tokens) for all API requests. The flow for obtaining and using a token is:

1. **Check Cache**: Look for a valid JWT in `~/.config/wazuh/token`.
2. **Re-authenticate**: If no valid token exists, perform a fresh login using credentials.
3. **Persist**: Save the new JWT to the disk cache with `0600` permissions.

## Authentication Methods (Fallbacks)

Wazuh servers across different versions (4.x, 5.x) and configurations (Proxies, WAFs) handle authentication differently. To maximize compatibility, the CLI tries the following methods in order:

1. **GET with Basic Auth**: Standard for most Wazuh 4.x+ installations.
2. **POST with Basic Auth**: Used when proxies or older API versions expect POST.
3. **POST with JSON Body**: Fallback for APIs that require credentials in the request body.

## Security Features

### Credential Masking
- **Debug Logs**: When running with `--debug`, the password is NEVER printed. Instead, the password length is shown to help with troubleshooting.
- **Config Output**: `wazuh-cli config list` masks the `password` and `indexer_password` values.
- **Set Feedback**: `wazuh-cli config set password` confirms the update without echoing the secret.

### Supplying Passwords Securely (`config set`)
`config set` accepts explicit flags to control how secrets for `password` and
`indexer_password` are supplied:

| Flag | Short | Safety |
|---|---|---|
| `--from-stdin` | `-P` | **Best** — value never appears in shell history or process list |
| `--password` | `-p` | Good — not in shell history, but visible in `ps` output |
| positional arg | _(none)_ | Avoid — visible in shell history |

```bash
# Best: redirect a secrets file
wazuh-cli config set password -P < /run/secrets/wazuh_pass

# Best: interactive read (no echo)
read -rs PASS && printf '%s' "$PASS" | wazuh-cli config set password -P

# Acceptable: inline flag
wazuh-cli config set password -p "s3cr3t"
```

### Interactive Login
The `wazuh-cli auth login` command uses a secure terminal prompt (masked input) to read passwords. This prevents secrets from being stored in shell history files (e.g., `.bash_history` or `.fish_history`) or exposed via process lists.

### Token Lifecycle
- Tokens are cached for 14 minutes (Wazuh default expiry is 15 minutes).
- `wazuh-cli auth logout` (planned) or deleting the token file manually invalidates the session locally.

### Verifying Permissions
Run `wazuh-cli doctor` to verify that the current credentials/token can authenticate and read Manager resources. On Wazuh 4.x it checks manager info, agents, rules, and decoders on the Manager API; on Wazuh 5.x it checks cluster local info and agents on the Manager API, and checks rules/decoders on the Indexer (`wazuh-threatintel-rules` and `wazuh-threatintel-decoders`).

When `indexer_url` is configured, `doctor` also verifies read access by searching the alert/findings index pattern (`wazuh-alerts-4.x-*` on 4.x, `wazuh-findings-v5*` with fallback to `wazuh-events-v5*` on 5.x, unless `indexer_index` is set). It does not require `GET /` or `cluster:monitor/main` on the Indexer. Permission denials are reported with `"category": "permission"` and exit code `4`.

## Certificate Handling
- **--insecure (-k)**: Disables TLS verification for servers using self-signed certificates.
- **--ca-cert**: Allows providing a custom Root CA for private certificate authorities.
- **mTLS**: Supports `--client-cert` and `--client-key` for environments requiring mutual TLS.

## Proxy Handling
The Manager API and Indexer HTTP clients respect `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY` environment variables (including lowercase variants). This applies to authentication, API requests, `doctor`, and alert queries.

```bash
export HTTPS_PROXY=http://proxy.internal:3128
export NO_PROXY=localhost,127.0.0.1
```

## OpenSearch Indexer Authentication

When running `wazuh-cli alert` commands, the CLI communicates directly with the Wazuh Indexer (OpenSearch), not the Manager API. OpenSearch uses its own internal security plugin (Basic Auth), which requires appropriate permissions.

### Credential Fallback
If you configure `indexer_url` but omit `indexer_user` and `indexer_password`, the CLI automatically falls back to using the Manager API `user` and `password`. This works well for default installations where both services use `admin` credentials.

### Indexer Permissions Setup

If you use a specific API user (like `wazuh-cli`) and encounter a `403 Forbidden` error during alert queries, your CLI user lacks the necessary read permissions on the OpenSearch indices.

To fix this, you must map your user to a role with proper index permissions:

1. Log into the **Wazuh/OpenSearch Dashboards** using an admin account.
2. Go to **Security** -> **Roles** and click **Create role** (e.g., `wazuh_cli_reader`).
3. Under **Index permissions**:
   - **Wazuh 4.x**: `wazuh-alerts-*`
   - **Wazuh 5.x**: `wazuh-findings-v5*`, `wazuh-events-v5*`, `wazuh-threatintel-rules`, `wazuh-threatintel-decoders`
   - **Permissions**: Add `indices:data/read/search` (or select the `read` action group; `alert get` also uses `indices:data/read/get`).
4. Save the role.
5. Go to **Mapped users** for this role and add your CLI user (e.g., `wazuh-cli`).

Alternatively, you can bypass role mapping by explicitly configuring the CLI to use an admin indexer account while keeping the Manager API account restricted:

```bash
wazuh-cli config set indexer_user admin
wazuh-cli config set indexer_password "admin_password"
```
