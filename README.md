# portainer-export

A read-only, zero-dependency Python script that exports Portainer-managed configuration, stacks, `.env` files, templates, and metadata to disk for semi-manual migration to **Arcane**.

No Arcane API access is required, and no third-party Python packages are needed (standard library only, Python 3.9+). Docker-native objects—containers, images, volumes, networks, Swarm services/tasks, configs, and secrets—are intentionally skipped because they already live in Docker.

## Compatibility

* **Targeted versions:** Portainer Business Edition **2.45.1 LTS** → Arcane **3.5.1** on Docker Swarm
* **Other Portainer versions:** Other 2.x BE/CE releases will generally work; optional BE-only or version-specific endpoints return HTTP 403/404/405/501 and are recorded as skipped in `MIGRATION_REPORT.md` rather than aborting.
* **Runtime:** Python 3.9+ on Linux, macOS, or WSL (no `pip install`).

## What It Exports vs. Skips

| Category | Status | Notes |
|---|---|---|
| Stacks (Swarm, Compose, Kubernetes) | Exported | `compose.yaml`, `.env` (from `Env[]`), `metadata.json`, orphaned stacks included |
| Stack/template sidecar files | Optional | Pass `--portainer-data-dir` to copy files from Portainer's `/data` volume |
| Environments, groups, tags | Exported | `Snapshots` telemetry stripped (Docker-native data) |
| GitOps workflows | Exported | Uses `/api/gitops/workflows` when present |
| Edge groups, jobs, stacks, configs | Exported | Metadata, compose files, and config archives |
| Custom templates | Exported | `metadata.json` and `compose.yaml` (plus optional sidecars) |
| Registries, cloud/Git creds, webhooks | Exported (metadata) | Sensitive tokens/passwords are omitted by Portainer's GET APIs |
| RBAC & alerting | Exported | Users, teams, memberships, roles, embedded `ResourceControl` objects, alerting settings/rules |
| System & global settings | Exported | Status, info, node count, settings, SSL/LDAP metadata, license metadata |
| Native Portainer DB backup | Optional | Pass `--include-backup` to download `POST /api/backup` `.tar.gz` as a rollback snapshot |
| Docker-native objects | Skipped | Containers, images, volumes, networks, Swarm services/configs/secrets |

## Quick Start

1. **Create an Administrator access token in Portainer**
   *In Portainer:* **My account → Access tokens → Add access token** (token starts with `ptr_`). An admin account is required to read global settings, registries, RBAC, and `/api/backup`.

2. **Locate Portainer's `/data` host path (optional, for sidecar/multi-file stacks)**
   ```bash
   docker inspect "$(docker ps -q -f name=portainer | head -n1)" \
     --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}'
   ```

3. **Run the exporter**
   ```bash
   chmod +x export_portainer.py
   export PORTAINER_API_KEY="ptr_your_token_here"

   python3 export_portainer.py \
     --url [https://portainer.example.com:9443](https://portainer.example.com:9443) \
     --portainer-data-dir /var/lib/docker/volumes/portainer_data/_data \
     --include-backup

   unset PORTAINER_API_KEY
   ```
   For self-signed certificates, prefer `--ca-bundle /path/to/ca.pem` (or pass `--insecure` / `-k`).

4. **Review the report before migrating**
   ```bash
   cat portainer-export-*/MIGRATION_REPORT.md
   find portainer-export-*/stacks -maxdepth 4 | sort
   ```

## CLI Options

| Flag | Env Var | Description |
|---|---|---|
| `--url URL` | `PORTAINER_URL` | Portainer base URL (required via flag or env var; `http://` or `https://`) |
| `--api-key-file PATH` | — | Read Portainer access token from a file (recommended over `--api-key`) |
| `--api-key TOKEN` | `PORTAINER_API_KEY` | Portainer access token (prefer env var or `--api-key-file`) |
| `--username USER` | `PORTAINER_USER` | Alternative JWT login username (prompts for password) |
| `--out DIR` | — | Output directory (default: `./portainer-export-YYYYMMDD-HHMMSS`) |
| `--overwrite` | — | Allow writing into an existing non-empty `--out` directory |
| `--portainer-data-dir DIR` | — | Local path to Portainer's `/data` volume for copying relative/override files |
| `--include-backup` | — | Download native `.tar.gz` DB backup via `POST /api/backup` |
| `--backup-password-file PATH` | — | Read encryption password for `--include-backup` from a file |
| `--backup-unencrypted` | — | Skip encryption for `--include-backup` (not recommended) |
| `--ca-bundle PATH` | — | Custom CA PEM bundle for verifying TLS certificates |
| `--insecure`, `-k` | — | Disable TLS certificate verification |
| `--timeout SEC` | — | HTTP timeout per request in seconds (default: `30`; backup uses `max(timeout, 300)`) |
| `--version` | — | Print exporter version and exit |

If neither an API key nor `--username` is supplied, the script prompts interactively.

## Output Directory Layout

```text
portainer-export-YYYYMMDD-HHMMSS/
├── MIGRATION_REPORT.md          # Inventory table, warnings, manual checks, skipped API calls
├── manifest.json                # Counts, sanitized URL, exporter version, full API audit log
├── system/                      # status, info, nodes, settings, ssl, ldap, licenses
├── environments/                # endpoints (Snapshots stripped), details/, endpoint_groups, tags
├── stacks/
│   ├── _index.json
│   └── <swarm|compose|kubernetes>/
│       └── <endpoint_id>_<name>/
│           └── <stack_name>/
│               ├── compose.yaml
│               ├── .env         # Generated from stack Env[] when non-empty
│               ├── metadata.json
│               └── sidecar_files/  # Present when --portainer-data-dir copies files
├── gitops/                      # workflows.json
├── edge/                        # groups, jobs, stacks/, configurations/
├── custom_templates/            # _index.json and <id>_<title>/
├── registries/                  # _index.json and <id>_<name>.json
├── credentials/                 # cloud_credentials.json, shared_git_credentials.json
├── webhooks/                    # webhooks.json
├── rbac/                        # users, teams, team_memberships, roles, resource_controls_extracted
├── alerting/                    # settings.json, rules.json
└── portainer_native_backup/     # portainer-backup-*.tar.gz (only with --include-backup)
```

## Semi-Manual Migration Notes (Arcane 3.5.1 / Docker Swarm)

1. **Avoid dual control:** After recreating a stack in Arcane, stop editing or redeploying it in Portainer.
2. **Registries first:** Re-create private registries in Arcane before enabling *Send registry authentication* on stack deploys.
3. **Migrate one stack at a time:** Open **Swarm → Stacks → Create Stack**, select the manager Agent, paste `compose.yaml`, and attach `.env` via **Add .env file** if present.
4. **Arcane source layout:** Arcane 3.5.1 stores Swarm stack sources at `/app/data/swarm/sources/<agent_id>/<stack_name>/compose.yaml` (plus optional `.env`).
5. **Immutable Docker resources:** Arcane prefixes declared resource names with the stack name and hashes config/secret names by content to avoid altering existing Docker objects. Verify shared/external networks, volumes, configs, and secrets stay marked `external: true`.
6. **Prune behavior:** *Prune removed services* defaults to off in Arcane.

## Known API Limitations

* **Redacted secrets:** Portainer's GET APIs omit registry passwords/tokens, shared Git PATs/SSH keys, cloud credentials, OAuth/LDAP secrets, alerting/SMTP secrets, and scheduled backup credentials. Re-enter those directly in Arcane.
* **Limited-control Swarm stacks:** Stacks originally deployed via `docker stack deploy` outside Portainer do not have compose YAML stored in Portainer, so `/api/stacks/{id}/file` won't return one. They are flagged in `MIGRATION_REPORT.md` so you can recover them from their original repo/host.
* **Standalone resource controls:** Portainer does not expose a global `GET /api/resource_controls` list endpoint; only embedded `ResourceControl` objects attached to exported stacks, edge stacks, custom templates, and registries are collected.

## Security Notes

* All exported directories are created with mode `0700` and files with mode `0600`.
* Exported `.env` files contain plaintext stack variables, and an unencrypted `--include-backup` archive stores Portainer's database, TLS keys, and stored credentials. Keep exports encrypted and delete them after completing your migration.
* Never commit `portainer-export-*/` directories to Git (see `.gitignore`).
* Cross-origin redirects automatically strip `X-API-Key` and `Authorization` headers.
* Symlinks inside `--portainer-data-dir` are preserved as symlinks (not dereferenced) and any `ProjectPath` escaping `/data` or pointing to broad root folders (`/data`, `/data/compose`, `/data/stacks`) is skipped.
* Double-quoted `.env` entries containing `$` are flagged with a `# CHECK:` comment because some dotenv parsers expand `$VAR` inside double quotes.

## Exit Codes & Troubleshooting

* **`0`**: Export finished (check `MIGRATION_REPORT.md` for `[SKIP]` or `[WARN]` items).
* **`1`**: Fatal configuration, TLS, authentication, or core endpoint error (`/api/endpoints` or `/api/stacks`).
* **`2`**: Invalid CLI arguments.
* **`130`**: Interrupted with `Ctrl+C`.

Common fixes:
* **`CERTIFICATE_VERIFY_FAILED`**: Pass `--ca-bundle /path/to/ca.pem` (or `--insecure` for temporary local access).
* **`HTTP 401` / `403` on `/api/settings` or `/api/backup`**: Verify you are using an Administrator access token.
* **`HTTP 404` on `/api/gitops/workflows` or `/api/observability/alerting/*`**: Expected on older Portainer versions or CE instances where those endpoints don't exist.

## Alternatives

This tool intentionally remains read-only and Portainer-only. If you want automated push-based migration directly into Arcane via API, look for community migration scripts that talk to both APIs.

## License

Add your preferred license file (for example, MIT) before publishing.