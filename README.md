# LinuxOps — Linux System Operations Toolkit (v1.2.0)

**Linux-first system observability, diagnostics, safe allowlisted operations, and Pi-NOC interop toolkit.**  
Built as the host-layer companion to **NetWatch** (network-layer monitoring). Deploys natively as a hardened, non-root `systemd` service while keeping Docker strictly for reproducible CI and isolated testing.

---

## Capabilities

- **System Inventory:** Hostname, OS/distro, kernel, architecture, CPU model/cores, RAM/swap totals, boot time, uptime, and primary IP.
- **Resource & Storage Telemetry:** CPU %, load averages (1/5/15m), RAM/swap %, per-mount capacity, **inode exhaustion (`statvfs`)**, read-only filesystem detection (`/proc/mounts`), top processes, and zombie counts.
- **Systemd Service Inspector:** Lists services with active/sub/enabled states, highlights failed units, and tracks watched critical units.
- **Safe Allowlisted Service Control (`v1.1.0`):** `restart` and `reload` restricted strictly to `.service` units listed in env-only `LINUXOPS_CONTROL_ALLOWLIST`, protected by constant-time token verification (`LINUXOPS_API_TOKEN`) and authorized on Linux via scoped **Polkit rules** (no `sudo`, no SUID, `NoNewPrivileges=true` preserved). Fails closed (`503`) if unconfigured.
- **Immutable Operations Audit Log (`v1.1.0`):** Append-only `audit_events` SQLite table recording every `success`, `denied`, and `failed` control and auth attempt (`GET /api/v1/audit`, `linuxops audit`, and dashboard Audit tab).
- **Journald Log Analyzer:** Queries `journalctl --output=json` (`shell=False`, bounded timeout, strict unit-name regex) by unit, syslog level, time window, and keyword.
- **Sustained Alert Engine & Transition Webhooks (`v1.1.0`):** Evaluates CPU, RAM, disk, inode, read-only mount, zombie, and failed-watched-unit rules with sustained-poll hysteresis, `OPEN`/`RESOLVED` persistence in SQLite, and transition-only outbound webhooks (**Generic JSON**, **Discord**, **Telegram**).
- **Prometheus Exporter (`v1.2.0`):** Zero-dependency OpenMetrics/Prometheus text exposition at `GET /metrics` and `linuxops metrics` covering CPU, load, RAM/swap, per-mount disk/inode/read-only flags, service states, open alerts, and scheduler counters.
- **Diagnostic Bundles (`v1.2.0`):** One-click `.tar.gz` troubleshooting archives via `GET /api/v1/diagnostics/bundle`, `linuxops diag-bundle`, and the dashboard—always excluding secrets and supporting `--sanitize` / `?sanitize=true` to redact hostnames and IPv4 addresses.
- **Pi-NOC / NetWatch Interop (`v1.2.0`):** Compact `GET /api/v1/host-summary` host-health contract for NetWatch plus optional peer connectivity monitoring via env-only `LINUXOPS_NETWATCH_URL` (`GET /api/v1/integrations/netwatch`).
- **Interfaces:** FastAPI `/api/v1/*` backend, zero-CDN minimalist dark Web UI, and Typer + Rich CLI (`--json` and `--direct` fallback).

---

## Releases

| Version | Focus | Status |
| --- | --- | --- |
| **v1.0.0** | Read-only observability daemon, `/api/v1/*`, dark Web UI, 4-command CLI, hardened `systemd` unit | Released |
| **v1.1.0** | Fail-closed allowlisted service controls (Polkit), immutable audit log, transition-only webhooks | Released |
| **v1.2.0** | Diagnostic export bundle (`diag-bundle`), Prometheus `/metrics`, Pi-NOC / NetWatch host-health link | Released |

---

## Quickstart (Local Dev / WSL2)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run checks
ruff check .
pytest -v

# Start in read-only mode ([http://127.0.0.1:8080](http://127.0.0.1:8080))
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8080
```

To test allowlisted controls and simulated fixtures locally:

```bash
LINUXOPS_COLLECTOR_MODE=simulated \
LINUXOPS_API_TOKEN=dev-local-token \
LINUXOPS_CONTROL_ALLOWLIST=cron,netwatch \
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8080
```

---

## CLI Usage

Queries the local daemon API by default (`http://127.0.0.1:8080` or `LINUXOPS_API_URL`). Pass `--direct` if the daemon is down, and `--json` for scripting (`jq`, cron).

```bash
# Observability
linuxops status
linuxops status --direct --top 10
linuxops status --json | jq '.snapshot.cpu_percent'

linuxops services --watched
linuxops services --failed

linuxops logs --unit ssh --level err --since 24h
linuxops logs --search inode --limit 25 --json

linuxops alerts --open
linuxops alerts --resolved

# Safe Operations & Audit (v1.1.0)
linuxops restart cron --token "$LINUXOPS_API_TOKEN"
linuxops reload netwatch --token "$LINUXOPS_API_TOKEN" --json
linuxops audit --outcome denied
linuxops audit --direct --limit 20

# Diagnostics & Prometheus Interop (v1.2.0)
linuxops diag-bundle --sanitize --window 24h --log-since 6h
linuxops diag-bundle --direct --sanitize -o ./support.tar.gz --json
linuxops metrics
linuxops metrics --direct
```

---

## REST API & Interop Endpoints

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/metrics` | Read | Prometheus text exposition (`404` when `LINUXOPS_METRICS_ENABLED=false`) |
| `GET` | `/api/v1/health` | Read | Version, collector mode, SQLite status, scheduler & webhook status |
| `GET` | `/api/v1/host-summary` | Read | Compact Pi-NOC / NetWatch host-health summary (`ok`/`degraded`/`critical`) |
| `GET` | `/api/v1/integrations/netwatch` | Read | Optional NetWatch peer health check (`/api/health` → `/health` fallback) |
| `GET` | `/api/v1/diagnostics/bundle` | Read | Secret-free `.tar.gz` troubleshooting bundle (`?sanitize=true&window=24h&log_since=6h`) |
| `GET` | `/api/v1/system/inventory` | Read | Host OS, kernel, CPU, RAM, uptime, and primary IP |
| `GET` | `/api/v1/metrics/current` | Read | Live snapshot (`?top_n=5`), mounts, inodes, read-only flags, top processes |
| `GET` | `/api/v1/metrics/history` | Read | Rolling SQLite time-series (`?window=1h\|6h\|24h\|72h&mountpoint=/`) |
| `GET` | `/api/v1/services` | Read | `systemd` units (`?state=all\|failed\|watched`) + summary counts |
| `POST` | `/api/v1/services/{unit}/{action}` | Bearer / `X-API-Key` | Execute `restart` or `reload` on an allowlisted `.service` unit (`503`/`401`/`403`) |
| `GET` | `/api/v1/logs` | Read | Filtered `journald` entries (`?unit=&level=err&since=1h&search=&limit=100`) |
| `GET` | `/api/v1/alerts` | Read | Alert history (`?status=open\|resolved\|all&limit=100`) |
| `POST` | `/api/v1/webhooks/test` | Bearer / `X-API-Key` | Dispatch a synthetic test payload to the configured webhook |
| `GET` | `/api/v1/audit` | Read | Immutable operations audit log (`?outcome=success\|denied\|failed&limit=100`) |
| `GET` | `/api/v1/settings` | Read | Effective runtime config, `locked_by_env` flags, alert rules, non-secret feature status |
| `PATCH` | `/api/v1/settings` | Runtime | Update unlocked runtime settings or alert rules (`409` if env-locked) |

---

## Prometheus Scrape Example

```yaml
scrape_configs:
  - job_name: "linuxops"
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

---

## Configuration & Precedence

Settings resolve in strict order: **Environment Variables (`LINUXOPS_*`) > SQLite Runtime Settings > Hardcoded Defaults**. Security, notification, and interop keys are **env-only** and cannot be injected or read back in full via SQLite or the API.

| Variable | Default | DB-Editable | Purpose |
| --- | --- | --- | --- |
| `LINUXOPS_COLLECTOR_MODE` | `linux` | No | `linux` or `simulated` |
| `LINUXOPS_DB_PATH` | `./data/linuxops.db` | No | SQLite database file path (WAL mode) |
| `LINUXOPS_HOST` | `127.0.0.1` | No | Bind address (loopback-only by default) |
| `LINUXOPS_PORT` | `8080` | No | HTTP listen port |
| `LINUXOPS_POLL_INTERVAL_SEC` | `15` | Yes | Polling cadence in seconds (`5–3600`) |
| `LINUXOPS_RETENTION_HOURS` | `72` | Yes | Rolling SQLite retention window (`1–720`) |
| `LINUXOPS_WATCHED_SERVICES` | `ssh,cron,systemd-journald` | Yes | Comma-separated critical `systemd` units |
| `LINUXOPS_API_TOKEN` | *(unset)* | No | Required Bearer/`X-API-Key` secret for control & webhook-test endpoints |
| `LINUXOPS_CONTROL_ALLOWLIST` | *(empty)* | No | Comma-separated `.service` units permitted for `restart`/`reload` |
| `LINUXOPS_WEBHOOK_URL` | *(unset)* | No | Outbound HTTP/HTTPS endpoint notified on `OPEN`/`RESOLVED` transitions |
| `LINUXOPS_WEBHOOK_FORMAT` | `generic` | No | Payload format: `generic`, `discord`, or `telegram` |
| `LINUXOPS_WEBHOOK_TIMEOUT_SEC` | `5.0` | No | Outbound HTTP timeout (`1.0–30.0`) |
| `LINUXOPS_TELEGRAM_CHAT_ID` | *(unset)* | No | Target chat ID when `LINUXOPS_WEBHOOK_FORMAT=telegram` |
| `LINUXOPS_METRICS_ENABLED` | `true` | No | Enable or disable Prometheus `GET /metrics` exposition |
| `LINUXOPS_NETWATCH_URL` | *(unset)* | No | Optional peer NetWatch base URL for Pi-NOC health linking |
| `LINUXOPS_NETWATCH_TIMEOUT_SEC` | `3.0` | No | Outbound HTTP timeout for NetWatch peer checks (`1.0–15.0`) |

---

## Native Deployment (Ubuntu / Debian / Raspberry Pi OS)

```bash
# 1. Create dedicated non-root system user with read-only journal access
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin --groups systemd-journal linuxops

# 2. Install application into /opt/linuxops
sudo mkdir -p /opt/linuxops /etc/linuxops
sudo cp -r app pyproject.toml /opt/linuxops/
sudo python3 -m venv /opt/linuxops/.venv
sudo /opt/linuxops/.venv/bin/pip install --upgrade pip
sudo /opt/linuxops/.venv/bin/pip install /opt/linuxops
sudo chown -R root:linuxops /opt/linuxops
sudo chmod -R o-w /opt/linuxops

# 3. Install environment config (edit to add token, allowlist, webhook, or NetWatch URL)
sudo cp deploy/linuxops.env.example /etc/linuxops/linuxops.env
sudo chown root:linuxops /etc/linuxops/linuxops.env
sudo chmod 640 /etc/linuxops/linuxops.env

# 4. (Optional) Install Polkit rule to authorize allowlisted service restarts without sudo
# Edit deploy/50-linuxops.rules first so allowedUnits matches LINUXOPS_CONTROL_ALLOWLIST.
sudo cp deploy/50-linuxops.rules /etc/polkit-1/rules.d/50-linuxops.rules
sudo chown root:root /etc/polkit-1/rules.d/50-linuxops.rules
sudo chmod 644 /etc/polkit-1/rules.d/50-linuxops.rules

# 5. Install, enable, and verify systemd service
sudo cp deploy/linuxops.service /etc/systemd/system/linuxops.service
sudo systemctl daemon-reload
sudo systemctl enable --now linuxops.service
sudo systemctl status linuxops.service

# 6. Audit sandboxing posture and live endpoints
systemd-analyze security linuxops.service
curl -s [http://127.0.0.1:8080/api/v1/health](http://127.0.0.1:8080/api/v1/health) | python3 -m json.tool
curl -s [http://127.0.0.1:8080/api/v1/host-summary](http://127.0.0.1:8080/api/v1/host-summary) | python3 -m json.tool
```

### Why Polkit Instead of `sudo`?

`deploy/linuxops.service` enforces `NoNewPrivileges=true`, `CapabilityBoundingSet=`, and `RestrictSUIDSGID=true`. Calling `sudo` inside that sandbox fails by design. Installing `deploy/50-linuxops.rules` lets `systemctl --no-ask-password restart <unit>` authorize directly with `systemd` over D-Bus strictly for user `linuxops` on the allowlisted units and verbs—with zero SUID binaries and zero privilege escalation.

---

## Docker (Simulated Mode / CI Testing)

```bash
docker compose up --build -d
curl -s [http://127.0.0.1:8080/api/v1/health](http://127.0.0.1:8080/api/v1/health) | python3 -m json.tool
curl -s [http://127.0.0.1:8080/metrics](http://127.0.0.1:8080/metrics) | head -n 15
docker compose down
```

