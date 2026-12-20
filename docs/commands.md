# Command Reference

`wazuh-cli` provides comprehensive coverage of the Wazuh API. Commands are grouped by resource type.

## Global Flags

These flags apply to all commands:
- `-u, --url`: API URL
- `--user`: Username
- `--password`: Password (use `-` for stdin)
- `-k, --insecure`: Skip TLS verification
- `-o, --output`: Format (`json`, `markdown`, `raw`)
- `--debug`: Verbose logging

## Core Commands

### Infrastructure
- `auth`: Interactive login and token management.
- `init`: Setup wizard for initial configuration.
- `config`: Manage the local `config.json` file.
- `doctor`: Verify connectivity, authentication, and read permissions for the Manager API and Indexer.
- `manager`: Server information, logs, and configuration.
- `cluster`: Cluster status and node management.

### Agents
- `agent`: List, get, add, delete, and upgrade agents.
- `group`: Manage agent groups and assignments.

### Alerts (Wazuh Indexer)
- `alert list`: List recent alerts (`wazuh-alerts-4.x-*`) or v5 findings (`wazuh-findings-v5*`).
- `alert get <id>`: Get a specific alert/finding by document ID.
- `alert stats`: Aggregate alerts/findings by level, agent, or rule.

When `indexer_index`/`--index` is not set, the index pattern is auto-detected.
On Wazuh 5.x, numeric `--level` filters are mapped to severity keywords.

### Security Monitoring
- `syscheck`: File Integrity Monitoring (FIM) scans and results.
- `rootcheck`: Policy and anomaly detection.
- `sca`: Security Configuration Assessment results.
- `vulnerability`: Query vulnerability detection data.
- `syscollector`: Hardware and software inventory.

### Rules & Decoders
- `rule`: List, get, and test rules.
- `decoder`: List, get, and test decoders.
- `cdb-list`: Manage Constant Database (CDB) lists.
- `logtest`: Interactive or file-based log analysis testing.

### Threat Intelligence & Frameworks
- `mitre`: Query MITRE ATT&CK framework mappings.
- `ciscat`: CIS-CAT assessment results.

## Health Checks

```bash
# Verify Manager auth/read permissions and Indexer alert read access
wazuh-cli doctor
```

`doctor` prints a JSON report (`status`, `manager`, `indexer`, `summary`). Each
check has a `status` (`ok`, `failed`, `skipped`) and failed checks include a
`category` (`permission`, `auth`, `api`, `connection`, `data`, `client`).

The command detects the Wazuh Manager API version via `GET /` and chooses
version-appropriate endpoints:

- **Wazuh 4.x:** `manager_info`, `agents_read`, `rules_read`, `decoders_read` on the Manager API.
- **Wazuh 5.x:** `cluster_info` (`GET /cluster/local/info`) and `agents_read` on the Manager API; `rules_read` and `decoders_read` are checked on the Indexer via `wazuh-threatintel-rules` and `wazuh-threatintel-decoders`.

Indexer checks use `_search` on the data indices directly (avoiding the
`cluster:monitor/main` permission required by `GET /`). When `indexer_index` is
not set, 4.x uses `wazuh-alerts-4.x-*` and 5.x uses `wazuh-findings-v5*`
(falling back to `wazuh-events-v5*`). Indexer checks are skipped when
`indexer_url` is not configured.

## Output Formats

### JSON (Default)
Optimized for AI agents and `jq`.
```bash
wazuh-cli agent list --output json
```

### Markdown
Generates clean tables for reports.
```bash
wazuh-cli vulnerability list 001 --output markdown
```

### Raw
Returns the exact response from the Wazuh API without processing.
```bash
wazuh-cli manager info --output raw
```
