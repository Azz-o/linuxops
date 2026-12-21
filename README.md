# LinuxOps — Linux System Operations Toolkit (v1.0.0)

**Linux-first, read-only system observability and diagnostics toolkit.**  
Designed as the host-layer companion to **NetWatch** (network-layer monitoring). Deploys natively as a hardened, non-root `systemd` service while keeping Docker strictly for reproducible CI and isolated testing.

---

## What v1.0.0 Does

- **System Inventory:** Hostname, OS/distro, kernel, architecture, CPU model/cores, RAM/swap totals, boot time, uptime, and primary IP.
- **Resource & Storage Telemetry:** CPU %, load averages (1/5/15m), RAM/swap %, per-mount capacity, **inode exhaustion (`statvfs`)**, read-only filesystem detection (`/proc/mounts`), top processes, and zombie counts.
- **Systemd Service Inspector:** Lists services with active/sub/enabled states, highlights failed units, and tracks watched critical units.
- **Journald Log Analyzer:** Queries `journalctl --output=json` (`shell=False`, bounded timeout, strict unit-name regex) by unit, syslog level, time window, and keyword.
- **Alert Engine:** Evaluates CPU, RAM, disk, inode, read-only mount, zombie, and failed-watched-unit rules with sustained-poll hysteresis and `OPEN`/`RESOLVED` persistence in SQLite.
- **Interfaces:** FastAPI `/api/v1/*` backend, zero-CDN minimalist dark Web UI, and a 4-command Typer + Rich CLI (`--json` and `--direct` fallback).

> **Design boundary:** `v1.0.0` is strictly read-only on host OS state. Service control actions (`restart`/`reload` behind auth, explicit `sudoers` allowlists, and audit logging) belong in `v1.1.0`.

---

## Roadmap

| Version | Focus |
| --- | --- |
| **v1.0.0** | Read-only observability daemon, `/api/v1/*`, dark Web UI, 4-command CLI, hardened `systemd` unit |
| **v1.1.0** | Authenticated allowlisted service controls, action audit log, webhook notifications |
| **v1.2.0** | Diagnostic export bundle (`diag-bundle`), Prometheus `/metrics`, NetWatch host-health link |

---

## Quickstart (Local Dev / WSL2)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run checks
ruff check .
pytest -v

# Start the API and dark-mode dashboard ([http://127.0.0.1:8080](http://127.0.0.1:8080))
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8080
```

To test without host permissions or on non-systemd environments, switch to deterministic simulated fixtures:

```bash
LINUXOPS_COLLECTOR_MODE=simulated uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8080
```

---

## CLI Usage

Queries the local daemon API by default (`http://127.0.0.1:8080` or `LINUXOPS_API_URL`). Pass `--direct` if the daemon is down, and `--json` for scripting (`jq`, cron).

```bash
linuxops status
linuxops status --direct --top 10
linuxops status --json | jq '.snapshot.cpu_percent'

linuxops services --watched
linuxops services --failed

linuxops logs --unit ssh --level err --since 24h
linuxops logs --search inode --limit 25 --json

linuxops alerts --open
linuxops alerts --resolved
```

---

## REST API (`/api/v1/`)

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Version, collector mode, SQLite status, scheduler poll count & last error |
| `GET` | `/api/v1/system/inventory` | Static host OS, kernel, CPU, RAM, uptime, and primary IP |
| `GET` | `/api/v1/metrics/current` | Live snapshot (`?top_n=5`), mounts, inodes, read-only flags, top processes |
| `GET` | `/api/v1/metrics/history` | Rolling SQLite time-series (`?window=1h\|6h\|24h\|72h&mountpoint=/`) |
| `GET` | `/api/v1/services` | `systemd` units (`?state=all\|failed\|watched`) + summary counts |
| `GET` | `/api/v1/logs` | Filtered `journald` entries (`?unit=&level=err&since=1h&search=&limit=100`) |
| `GET` | `/api/v1/alerts` | Alert history (`?status=open\|resolved\|all&limit=100`) |
| `GET` | `/api/v1/settings` | Effective runtime config, `locked_by_env` flags, and alert rules |
| `PATCH` | `/api/v1/settings` | Update unlocked runtime settings or alert rules (`409` if env-locked) |

---

## Configuration & Precedence

Settings resolve in strict order: **Environment Variables (`LINUXOPS_*`) > SQLite Runtime Settings > Hardcoded Defaults**.

| Variable | Default | DB-Editable | Purpose |
| --- | --- | --- | --- |
| `LINUXOPS_COLLECTOR_MODE` | `linux` | No | `linux` or `simulated` |
| `LINUXOPS_DB_PATH` | `./data/linuxops.db` | No | SQLite database file path (WAL mode) |
| `LINUXOPS_HOST` | `127.0.0.1` | No | Bind address (loopback-only by default) |
| `LINUXOPS_PORT` | `8080` | No | HTTP listen port |
| `LINUXOPS_POLL_INTERVAL_SEC` | `15` | Yes | Polling cadence in seconds (`5–3600`) |
| `LINUXOPS_RETENTION_HOURS` | `72` | Yes | Rolling SQLite retention window (`1–720`) |
| `LINUXOPS_WATCHED_SERVICES` | `ssh,cron,systemd-journald` | Yes | Comma-separated critical `systemd` units |

Infrastructure variables cannot be edited from the API/UI. Runtime variables pinned via environment variables return `409 Conflict` on `PATCH /api/v1/settings`.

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

# 3. Install optional environment config
sudo cp deploy/linuxops.env.example /etc/linuxops/linuxops.env
sudo chown root:linuxops /etc/linuxops/linuxops.env
sudo chmod 640 /etc/linuxops/linuxops.env

# 4. Install, enable, and verify systemd service
sudo cp deploy/linuxops.service /etc/systemd/system/linuxops.service
sudo systemctl daemon-reload
sudo systemctl enable --now linuxops.service
sudo systemctl status linuxops.service

# 5. Audit sandboxing posture and live API health
systemd-analyze security linuxops.service
curl -s [http://127.0.0.1:8080/api/v1/health](http://127.0.0.1:8080/api/v1/health) | python3 -m json.tool
```

*(Note: Keep `LINUXOPS_HOST=127.0.0.1` for SSH port-forwarding unless you intentionally place LinuxOps on a trusted LAN or behind a reverse proxy.)*

---

## Docker (Simulated Mode / CI Testing)

```bash
docker compose up --build -d
curl -s [http://127.0.0.1:8080/api/v1/health](http://127.0.0.1:8080/api/v1/health) | python3 -m json.tool
docker compose down
```

