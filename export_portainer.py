#!/usr/bin/env python3
"""
Read-only Portainer Business Edition (2.45.x LTS) configuration & stack exporter.
Uses only the Python standard library (Python 3.9+, no pip dependencies, no Arcane API access).
Skips Docker-native resources (containers, images, volumes, networks, swarm services/configs/secrets).

Usage:
  export PORTAINER_API_KEY="ptr_..."
  python3 export_portainer.py --url https://portainer.example.com:9443

Run with --help for all options (--portainer-data-dir, --include-backup, --ca-bundle, etc.).
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"

STACK_TYPES = {1: "swarm", 2: "compose", 3: "kubernetes"}
STACK_STATUS = {1: "active", 2: "inactive", 3: "deploying", 4: "error"}
BROAD_DATA_PATHS = {"/data", "/data/compose", "/data/stacks"}
SENSITIVE_HEADERS = {"authorization", "x-api-key"}


def normalize_base_url(raw_url: str) -> tuple[str, str]:
    """Validate HTTP(S) URL and return (request_url, sanitized_display_url)."""
    parts = urllib.parse.urlsplit(raw_url.strip())
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.netloc or not parts.hostname:
        raise ValueError(f"Invalid --url (expected http:// or https://): {raw_url!r}")
    path = parts.path.rstrip("/")
    request_url = urllib.parse.urlunsplit((scheme, parts.netloc, path, "", ""))
    host_display = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc_display = f"{host_display}:{parts.port}" if parts.port is not None else host_display
    display_url = urllib.parse.urlunsplit((scheme, netloc_display, path, "", ""))
    return request_url, display_url


def _origin_key(url: str) -> tuple[str, str, int]:
    try:
        parts = urllib.parse.urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
        return (scheme, host, port)
    except (ValueError, AttributeError):
        return ("", "", -1)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip auth credentials if a server redirects to a different origin."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if _origin_key(req.full_url) != _origin_key(new_req.full_url):
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in [k for k in hdr_map if k.lower() in SENSITIVE_HEADERS]:
                    del hdr_map[key]
        return new_req


def read_secret_file(path_str: str, label: str) -> str:
    path = Path(path_str).expanduser()
    if not path.is_file():
        raise ValueError(f"{label} not found: {path}")
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise ValueError(f"{label} is empty: {path}")
    return value


def slugify(value: str, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", (value or "").strip()).strip("._")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:100]


def stack_dirname(name: str, stack_id: int) -> str:
    # Keep exact Swarm/Compose stack names when filesystem-safe so they match Arcane's sources layout.
    raw = (name or "").strip()
    if raw and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}", raw) and raw not in {".", ".."}:
        return raw
    return f"{slugify(raw, 'stack')}_{stack_id}"


def md_cell(value: Any, limit: int = 160) -> str:
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("|", "/")
    text = text.strip()
    return text[:limit] if limit and len(text) > limit else text


def ensure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    return path


def write_private_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    ensure_dir(path.parent)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        f = os.fdopen(fd, "wb")
    except Exception:
        os.close(fd)
        raise
    with f:
        f.write(data)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def write_private_text(path: Path, text: str, mode: int = 0o600) -> None:
    write_private_bytes(path, text.encode("utf-8"), mode=mode)


def write_json(path: Path, payload: Any, mode: int = 0o600) -> None:
    write_private_text(path, json.dumps(payload, indent=2, sort_keys=False) + "\n", mode=mode)


def format_env_file(env_list: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        "# Exported from Portainer stack Env[] metadata.",
        "# Review quoting if any value contains newlines, quotes, or literal '$' characters.",
    ]
    for entry in env_list:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        if not name:
            continue
        if any(ch in name for ch in ("=", "\n", "\r")):
            safe_name = name.replace("\n", "\\n").replace("\r", "\\r")
            lines.append(f"# SKIPPED invalid env var name: {safe_name}")
            continue
        val = "" if entry.get("value") is None else str(entry.get("value"))
        if val != "" and re.fullmatch(r"[A-Za-z0-9_./:@=+,%-]+", val):
            lines.append(f"{name}={val}")
        elif "'" not in val and "\n" not in val and "\r" not in val:
            lines.append(f"{name}='{val}'")
        else:
            if "$" in val:
                lines.append(f"# CHECK: '{name}' contains '$' inside double quotes (may expand in dotenv parsers).")
            escaped = (
                val.replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r\n", "\\n")
                .replace("\n", "\\n")
                .replace("\r", "\\n")
            )
            lines.append(f'{name}="{escaped}"')
    return "\n".join(lines) + "\n"


def strip_docker_snapshots(obj: Any) -> Any:
    """Remove Docker-native Snapshots telemetry from Portainer endpoint records."""
    if isinstance(obj, list):
        return [strip_docker_snapshots(item) for item in obj]
    if isinstance(obj, dict):
        return {
            k: ("<omitted: Docker-native snapshot data>" if k == "Snapshots" else strip_docker_snapshots(v))
            for k, v in obj.items()
        }
    return obj


def copy_portainer_sidecars(project_path: str | None, data_dir: Path | None, dest_dir: Path) -> str | None:
    if not data_dir or not project_path:
        return None
    norm = project_path.replace("\\", "/")
    if norm.rstrip("/") in BROAD_DATA_PATHS:
        return f"skipped (broad Portainer data path: {project_path})"
    if not norm.startswith("/data/"):
        return f"skipped (non-/data ProjectPath: {project_path})"
    rel = norm[len("/data/") :].lstrip("/")
    root = data_dir.resolve()
    try:
        src = (data_dir / rel).resolve()
        src.relative_to(root)
    except ValueError:
        return f"skipped (path escapes data dir: {project_path})"
    if not src.exists():
        return f"missing on disk: {src}"
    try:
        if src.is_dir():
            if dest_dir.exists():
                shutil.rmtree(dest_dir)
            shutil.copytree(src, dest_dir, symlinks=True)
            try:
                os.chmod(dest_dir, 0o700)
            except OSError:
                pass
            return f"copied directory from {src}"
        ensure_dir(dest_dir)
        shutil.copy2(src, dest_dir / src.name)
        try:
            os.chmod(dest_dir / src.name, 0o600)
        except OSError:
            pass
        return f"copied file from {src}"
    except (OSError, shutil.Error) as exc:
        return f"copy failed ({exc})"


class PortainerClient:
    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        jwt: str | None = None,
        ca_bundle: str | None = None,
        insecure: bool = False,
        timeout: int = 30,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.jwt = jwt
        self.timeout = timeout
        if insecure:
            ssl_ctx = ssl._create_unverified_context()
        elif ca_bundle:
            ssl_ctx = ssl.create_default_context(cafile=str(Path(ca_bundle).expanduser()))
        else:
            ssl_ctx = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl_ctx),
            _SameOriginRedirectHandler(),
        )
        self.audit: list[dict[str, Any]] = []

    def _headers(self, accept: str = "application/json", content_type: str | None = None) -> dict[str, str]:
        headers = {"Accept": accept}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        elif self.jwt:
            headers["Authorization"] = f"Bearer {self.jwt}"
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def login_jwt(self, username: str, password: str) -> None:
        url = f"{self.base_url}/api/auth"
        body = json.dumps({"Username": username, "Password": password}).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with self.opener.open(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        token = data.get("jwt")
        if not token:
            raise RuntimeError("POST /api/auth succeeded but returned no 'jwt' field.")
        self.jwt = token

    def get_raw(self, path: str, params: dict[str, str] | None = None) -> tuple[int, bytes, str, str | None]:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers=self._headers(accept="*/*"), method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read()
                ctype = resp.headers.get("Content-Type", "")
                self.audit.append({"endpoint": path, "params": params, "status": resp.status, "ok": True})
                return resp.status, raw, ctype, None
        except urllib.error.HTTPError as err:
            detail = ""
            try:
                detail = err.read().decode("utf-8", errors="replace").strip()[:300]
            except Exception:
                pass
            self.audit.append(
                {"endpoint": path, "params": params, "status": err.code, "ok": False, "error": detail}
            )
            return err.code, b"", "", detail
        except Exception as exc:
            self.audit.append({"endpoint": path, "params": params, "status": 0, "ok": False, "error": str(exc)})
            return 0, b"", "", str(exc)

    def get_json(self, path: str, params: dict[str, str] | None = None) -> tuple[int, Any, str | None]:
        status, raw, _ctype, err = self.get_raw(path, params=params)
        if status != 200:
            return status, None, err
        if not raw:
            return status, None, None
        try:
            return status, json.loads(raw.decode("utf-8")), None
        except Exception as exc:
            return status, None, f"JSON parse error: {exc}"

    def download_backup(self, out_path: Path, password: str | None) -> tuple[int, str | None]:
        url = f"{self.base_url}/api/backup"
        payload = {"password": password} if password else {}
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers=self._headers(accept="*/*", content_type="application/json"),
            method="POST",
        )
        created = False
        try:
            with self.opener.open(req, timeout=max(self.timeout, 300)) as resp:
                ensure_dir(out_path.parent)
                fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                created = True
                try:
                    f = os.fdopen(fd, "wb")
                except Exception:
                    os.close(fd)
                    raise
                with f:
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                try:
                    os.chmod(out_path, 0o600)
                except OSError:
                    pass
                self.audit.append({"endpoint": "/api/backup", "method": "POST", "status": resp.status, "ok": True})
                return resp.status, None
        except urllib.error.HTTPError as err:
            if created and out_path.exists():
                out_path.unlink(missing_ok=True)
            detail = ""
            try:
                detail = err.read().decode("utf-8", errors="replace").strip()[:300]
            except Exception:
                pass
            self.audit.append(
                {"endpoint": "/api/backup", "method": "POST", "status": err.code, "ok": False, "error": detail}
            )
            return err.code, detail
        except Exception as exc:
            if created and out_path.exists():
                out_path.unlink(missing_ok=True)
            self.audit.append({"endpoint": "/api/backup", "method": "POST", "status": 0, "ok": False, "error": str(exc)})
            return 0, str(exc)


def collect_resource_control(rc: Any, source: str, target_list: list[dict[str, Any]]) -> None:
    if isinstance(rc, dict) and rc:
        target_list.append({"_source": source, "ResourceControl": rc})


def export_optional_json(
    client: PortainerClient, api_path: str, out_file: Path, label: str
) -> tuple[bool, Any, int]:
    status, data, err = client.get_json(api_path)
    if status == 200 and data is not None:
        write_json(out_file, data)
        print(f"  [OK]   {label} ({api_path})")
        return True, data, status
    if status in (403, 404, 405, 501):
        print(f"  [SKIP] {label} ({api_path}) -> HTTP {status}")
    else:
        print(f"  [WARN] {label} ({api_path}) -> HTTP {status}: {err or 'no data'}")
    return False, None, status


def build_report(
    out_dir: Path,
    version_info: Any,
    stack_rows: list[dict[str, Any]],
    counts: dict[str, int],
    audit: list[dict[str, Any]],
    backup_note: str | None,
    used_data_dir: bool,
) -> None:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Portainer BE -> Arcane Migration Export Report",
        "",
        f"- **Exporter version:** {__version__}",
        f"- **Exported at:** {now}",
        f"- **Portainer version info:** `{json.dumps(version_info)}`",
        f"- **Sidecar `--portainer-data-dir` copied:** {'Yes' if used_data_dir else 'No'}",
        f"- **Native DB backup archive:** {backup_note or 'Not requested (run with --include-backup for a rollback snapshot)'}",
        "",
        "## Export Summary",
        "",
    ]
    for k, v in counts.items():
        lines.append(f"- **{k}:** {v}")

    lines += [
        "",
        "## Stacks Inventory",
        "",
        "| ID | Name | Endpoint | Type | Status | Source | Env Vars | Additional Files | Compose Exported | Sidecars |",
        "|---:|---|---|---|---|---|---:|---|---|---|",
    ]
    warnings: list[str] = []
    for row in stack_rows:
        add_files = ", ".join(row["additional_files"]) if row["additional_files"] else "-"
        lines.append(
            f"| {row['id']} | `{md_cell(row['name'])}` | `{md_cell(row['endpoint'])}` | {md_cell(row['type'])} "
            f"| {md_cell(row['status'])} | {md_cell(row['source'])} | {row['env_count']} "
            f"| {md_cell(add_files)} | {md_cell(row['file_status'])} | {md_cell(row['sidecar'])} |"
        )
        if row["file_status"] != "OK":
            warnings.append(
                f"Stack `{md_cell(row['name'])}` (ID {row['id']}, {row['type']}): compose file not returned by API "
                f"({md_cell(row['file_status'])}). If it is a limited-control Swarm stack deployed outside Portainer, "
                "recover the YAML from its original repo or host."
            )
        if row["additional_files"] and not used_data_dir:
            warnings.append(
                f"Stack `{md_cell(row['name'])}` (ID {row['id']}) lists `AdditionalFiles` ({md_cell(add_files)}). "
                "Re-run with `--portainer-data-dir` or pull those files from Git or Portainer's `/data` volume."
            )
        if row["sidecar"] and row["sidecar"].startswith(("skipped", "missing", "copy failed")):
            warnings.append(
                f"Stack `{md_cell(row['name'])}` (ID {row['id']}) sidecar copy note: {md_cell(row['sidecar'])}."
            )
        if row["has_git"]:
            warnings.append(
                f"Stack `{md_cell(row['name'])}` (ID {row['id']}) is Git-backed. Verify repository credentials, branch, "
                "and compose path in `metadata.json` when configuring Arcane Git Sync."
            )

    lines += [
        "",
        "## Secrets Redacted or Unavailable via Portainer REST API",
        "",
        "Portainer omits sensitive credentials from read API responses. Re-enter these manually in Arcane:",
        "- Private container registry passwords / tokens (`registries/*.json`)",
        "- Shared Git credentials / PATs / SSH keys (`credentials/shared_git_credentials.json`)",
        "- Cloud credentials (`credentials/cloud_credentials.json`)",
        "- OAuth / OIDC client secrets & LDAP bind passwords (`system/settings.json`)",
        "- Alerting / notification channel secrets & SMTP / webhook keys (`alerting/settings.json`)",
        "- Scheduled backup S3 / Azure credentials (`system/settings.json`)",
        "",
        "## Warnings & Manual Checks",
        "",
    ]
    if warnings:
        for w in warnings:
            lines.append(f"- {w}")
    else:
        lines.append("- No stack-level warnings detected.")

    lines += [
        "",
        "## Arcane 3.5.1 Semi-Manual Import Notes (Docker Swarm)",
        "",
        "1. **Avoid dual control:** Once you recreate a stack in Arcane, stop editing or redeploying it in Portainer.",
        "2. **Registries first:** Re-create private registries in Arcane before enabling *Send registry authentication* on stack deploys.",
        "3. **Deploy one stack at a time:** Open **Swarm -> Stacks -> Create Stack**, choose the manager Agent, paste `compose.yaml`, and attach `.env` via **Add .env file** if present.",
        "4. **Source directory convention:** Arcane 3.5.1 stores Swarm stack sources at `/app/data/swarm/sources/<agent_id>/<stack_name>/compose.yaml` (and optional `.env`).",
        "5. **Resource naming:** Arcane prefixes declared resource names with the stack name and hashes config/secret names by content to avoid modifying Docker's immutable originals. Verify external networks, volumes, configs, and secrets remain marked `external: true` where intended.",
        "6. **Prune flag:** *Prune removed services* is off by default in Arcane.",
        "",
        "## Non-OK API Calls (Skipped / Failed)",
        "",
    ]
    non_ok = [a for a in audit if not a.get("ok")]
    if non_ok:
        lines.append("| Endpoint | Status | Detail |")
        lines.append("|---|---:|---|")
        for a in non_ok:
            lines.append(f"| `{md_cell(a['endpoint'])}` | {a['status']} | {md_cell(a.get('error', ''), limit=120)} |")
    else:
        lines.append("- All queried API endpoints returned HTTP 200.")

    write_private_text(out_dir / "MIGRATION_REPORT.md", "\n".join(lines) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Read-only exporter for Portainer BE 2.45.x -> Arcane 3.5.1 semi-manual migration."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("PORTAINER_URL"),
        required=not bool(os.environ.get("PORTAINER_URL")),
        help="Portainer base URL, e.g. https://portainer.example.com:9443 (or set PORTAINER_URL).",
    )
    auth_group = parser.add_mutually_exclusive_group()
    auth_group.add_argument(
        "--api-key-file",
        default=None,
        help="Path to a file containing the Portainer access token (recommended over --api-key).",
    )
    auth_group.add_argument(
        "--api-key",
        default=None,
        help="Portainer access token (prefer PORTAINER_API_KEY env var or --api-key-file to keep it out of process args).",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("PORTAINER_USER"),
        help="Alternative JWT login username (prompts for password; also reads PORTAINER_USER).",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output directory (default: ./portainer-export-YYYYMMDD-HHMMSS).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow writing into an existing non-empty --out directory.",
    )
    parser.add_argument(
        "--portainer-data-dir",
        default=None,
        help="Optional local path to Portainer's /data volume (copies relative compose/override/template sidecars).",
    )
    parser.add_argument(
        "--include-backup",
        action="store_true",
        help="Also download Portainer's native .tar.gz DB backup via POST /api/backup.",
    )
    backup_group = parser.add_mutually_exclusive_group()
    backup_group.add_argument(
        "--backup-password-file",
        default=None,
        help="Path to a file containing the encryption password for --include-backup.",
    )
    backup_group.add_argument(
        "--backup-unencrypted",
        action="store_true",
        help="Allow downloading /api/backup without a password (not recommended).",
    )
    tls_group = parser.add_mutually_exclusive_group()
    tls_group.add_argument(
        "--ca-bundle",
        default=None,
        help="Path to a custom CA certificate bundle (PEM) for internal/self-signed CAs.",
    )
    tls_group.add_argument(
        "--insecure",
        "-k",
        action="store_true",
        help="Disable TLS certificate verification (use only if --ca-bundle is not practical).",
    )
    parser.add_argument("--timeout", type=int, default=30, help="HTTP request timeout in seconds (default: 30).")
    return parser.parse_args()


def main() -> int:
    if sys.version_info < (3, 9):
        print("[FATAL] Python 3.9 or newer is required.", file=sys.stderr)
        return 1

    args = parse_args()

    try:
        request_url, display_url = normalize_base_url(args.url)
    except ValueError as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return 1

    if args.backup_password_file and not args.include_backup:
        print("[FATAL] --backup-password-file requires --include-backup.", file=sys.stderr)
        return 1
    if args.backup_unencrypted and not args.include_backup:
        print("[FATAL] --backup-unencrypted requires --include-backup.", file=sys.stderr)
        return 1

    api_key: str | None = None
    jwt_username = args.username
    try:
        if args.api_key_file:
            api_key = read_secret_file(args.api_key_file, "--api-key-file")
        elif args.api_key:
            print(
                "[WARN] --api-key passed via command line may be visible in shell history or process lists. "
                "Prefer PORTAINER_API_KEY or --api-key-file.",
                file=sys.stderr,
            )
            api_key = args.api_key.strip()
        elif os.environ.get("PORTAINER_API_KEY"):
            api_key = os.environ["PORTAINER_API_KEY"].strip()
    except ValueError as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return 1

    if not api_key and not jwt_username:
        entered = getpass.getpass("Portainer API Key (leave blank to use username/password): ").strip()
        if entered:
            api_key = entered
        else:
            jwt_username = input("Portainer username: ").strip()
            if not jwt_username:
                print("[FATAL] No API key or username provided.", file=sys.stderr)
                return 1

    if args.ca_bundle and not Path(args.ca_bundle).expanduser().is_file():
        print(f"[FATAL] --ca-bundle not found: {args.ca_bundle}", file=sys.stderr)
        return 1

    data_dir = Path(args.portainer_data_dir).expanduser().resolve() if args.portainer_data_dir else None
    if data_dir and not data_dir.is_dir():
        print(f"[FATAL] --portainer-data-dir is not a directory: {data_dir}", file=sys.stderr)
        return 1

    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = Path(args.out or f"./portainer-export-{ts}").expanduser().resolve()
    if out_dir.exists() and not out_dir.is_dir():
        print(f"[FATAL] --out exists and is not a directory: {out_dir}", file=sys.stderr)
        return 1
    if out_dir.exists() and any(out_dir.iterdir()) and not args.overwrite:
        print(
            f"[FATAL] Output directory is not empty: {out_dir} (pass --overwrite or choose a new --out path).",
            file=sys.stderr,
        )
        return 1

    client = PortainerClient(
        base_url=request_url,
        api_key=api_key,
        ca_bundle=args.ca_bundle,
        insecure=args.insecure,
        timeout=args.timeout,
    )

    if not api_key:
        password = getpass.getpass(f"Password for {jwt_username}: ")
        try:
            client.login_jwt(jwt_username, password)
        except Exception as exc:
            print(f"[FATAL] Login failed: {exc}", file=sys.stderr)
            return 1

    ensure_dir(out_dir)
    print(f"Exporting Portainer from {display_url} -> {out_dir}")

    # 1. System / Settings / Metadata
    print("\n[1/9] System status & global settings...")
    ok_sys, status_data, _ = export_optional_json(
        client, "/api/system/status", out_dir / "system/status.json", "System status"
    )
    if not ok_sys:
        _, status_data, _ = export_optional_json(
            client, "/api/status", out_dir / "system/status.json", "Status (fallback)"
        )
    export_optional_json(client, "/api/system/info", out_dir / "system/info.json", "System info")
    export_optional_json(client, "/api/system/nodes", out_dir / "system/nodes.json", "System node count")
    export_optional_json(client, "/api/settings", out_dir / "system/settings.json", "Settings (admin)")
    export_optional_json(client, "/api/settings/public", out_dir / "system/settings_public.json", "Settings (public)")
    export_optional_json(client, "/api/ssl", out_dir / "system/ssl.json", "SSL settings")
    export_optional_json(client, "/api/ldap", out_dir / "system/ldap.json", "LDAP settings")
    export_optional_json(client, "/api/licenses", out_dir / "system/licenses.json", "License metadata")

    # 2. Environments (stripping Docker-native Snapshots), Groups, Tags
    print("\n[2/9] Environments, groups & tags (excluding Docker-native snapshots)...")
    ep_status, endpoints_raw, ep_err = client.get_json("/api/endpoints")
    if ep_status in (0, 401, 403):
        print(f"[FATAL] Cannot access /api/endpoints (HTTP {ep_status}): {ep_err}", file=sys.stderr)
        return 1
    endpoints = endpoints_raw if isinstance(endpoints_raw, list) else []
    endpoint_map: dict[int, str] = {}
    write_json(out_dir / "environments/endpoints.json", strip_docker_snapshots(endpoints))
    print(f"  [OK]   Environments list ({len(endpoints)} found)")

    for ep in endpoints:
        if not isinstance(ep, dict) or "Id" not in ep:
            continue
        eid = int(ep["Id"])
        ename = str(ep.get("Name") or f"endpoint-{eid}")
        ep_slug = f"{eid}_{slugify(ename, 'env')}"
        endpoint_map[eid] = ep_slug
        st, ep_detail, _ = client.get_json(f"/api/endpoints/{eid}")
        if st == 200 and ep_detail is not None:
            write_json(out_dir / f"environments/details/{ep_slug}.json", strip_docker_snapshots(ep_detail))

    export_optional_json(client, "/api/endpoint_groups", out_dir / "environments/endpoint_groups.json", "Endpoint groups")
    export_optional_json(client, "/api/tags", out_dir / "environments/tags.json", "Tags")

    # 3. Stacks (Swarm / Compose / Kubernetes)
    print("\n[3/9] Stacks (Swarm, Compose & Kubernetes files + .env + metadata)...")
    st_code, stacks_raw, st_err = client.get_json(
        "/api/stacks", params={"filters": json.dumps({"IncludeOrphanedStacks": True})}
    )
    if st_code != 200:
        print(f"  [WARN] /api/stacks with IncludeOrphanedStacks -> HTTP {st_code}; retrying unfiltered...")
        st_code, stacks_raw, st_err = client.get_json("/api/stacks")
    if st_code in (0, 401, 403):
        print(f"[FATAL] Cannot access /api/stacks (HTTP {st_code}): {st_err}", file=sys.stderr)
        return 1

    stacks = stacks_raw if isinstance(stacks_raw, list) else []
    write_json(out_dir / "stacks/_index.json", stacks)
    print(f"  [OK]   Stacks list ({len(stacks)} found)")

    extracted_rcs: list[dict[str, Any]] = []
    stack_rows: list[dict[str, Any]] = []
    stack_collisions: set[Path] = set()

    for s in stacks:
        if not isinstance(s, dict) or "Id" not in s:
            continue
        sid = int(s["Id"])
        sname = str(s.get("Name") or f"stack-{sid}")
        stype = STACK_TYPES.get(int(s.get("Type") or 0), f"type-{s.get('Type')}")
        sstatus = STACK_STATUS.get(int(s.get("Status") or 0), f"status-{s.get('Status')}")
        epid = s.get("EndpointId")
        ep_slug = endpoint_map.get(int(epid), f"endpoint-{epid}") if epid is not None else "orphaned"

        st_det, detail, _ = client.get_json(f"/api/stacks/{sid}")
        meta = detail if (st_det == 200 and isinstance(detail, dict)) else s

        collect_resource_control(meta.get("ResourceControl"), f"stack:{sid}:{sname}", extracted_rcs)

        base_dir = out_dir / "stacks" / stype / ep_slug / stack_dirname(sname, sid)
        if base_dir in stack_collisions:
            base_dir = out_dir / "stacks" / stype / ep_slug / f"{stack_dirname(sname, sid)}_{sid}"
        suffix = 1
        while base_dir in stack_collisions:
            base_dir = out_dir / "stacks" / stype / ep_slug / f"{stack_dirname(sname, sid)}_{sid}_{suffix}"
            suffix += 1
        stack_collisions.add(base_dir)
        ensure_dir(base_dir)

        write_json(base_dir / "metadata.json", meta)

        env_list = meta.get("Env") or []
        if isinstance(env_list, list) and env_list:
            write_private_text(base_dir / ".env", format_env_file(env_list))

        fst, file_json, ferr = client.get_json(f"/api/stacks/{sid}/file")
        file_content = file_json.get("StackFileContent") if (fst == 200 and isinstance(file_json, dict)) else None
        if isinstance(file_content, str) and file_content.strip():
            write_private_text(base_dir / "compose.yaml", file_content)
            file_status = "OK"
        else:
            file_status = f"MISSING (HTTP {fst}: {ferr or 'empty'})"

        sidecar_res = copy_portainer_sidecars(meta.get("ProjectPath"), data_dir, base_dir / "sidecar_files")
        git_cfg = meta.get("GitConfig")
        has_git = isinstance(git_cfg, dict) and bool(git_cfg.get("URL"))
        add_files = meta.get("AdditionalFiles") or []
        if not isinstance(add_files, list):
            add_files = []

        source_kind = "Git" if has_git else ("Template/File/Inline" if meta.get("ProjectPath") else "Unknown")
        tag = "OK" if file_status == "OK" else "WARN"
        env_count = len(env_list) if isinstance(env_list, list) else 0
        print(f"  [{tag:4s}] {stype}/{ep_slug}/{sname} (ID {sid}, env={env_count})")
        stack_rows.append(
            {
                "id": sid,
                "name": sname,
                "endpoint": ep_slug,
                "type": stype,
                "status": sstatus,
                "source": source_kind,
                "env_count": env_count,
                "additional_files": [str(x) for x in add_files],
                "has_git": has_git,
                "file_status": file_status,
                "sidecar": sidecar_res or "-",
            }
        )

    # 4. GitOps workflows (Portainer BE 2.43+/2.45+)
    print("\n[4/9] GitOps workflows...")
    _, gitops_data, _ = export_optional_json(
        client, "/api/gitops/workflows", out_dir / "gitops/workflows.json", "GitOps workflows"
    )

    # 5. Edge Compute
    print("\n[5/9] Edge groups, jobs, stacks & configurations...")
    export_optional_json(client, "/api/edge_groups", out_dir / "edge/groups.json", "Edge groups")
    export_optional_json(client, "/api/edge_jobs", out_dir / "edge/jobs.json", "Edge jobs")
    ok_es, edge_stacks_raw, _ = export_optional_json(
        client, "/api/edge_stacks", out_dir / "edge/stacks/_index.json", "Edge stacks"
    )
    edge_stacks = edge_stacks_raw if (ok_es and isinstance(edge_stacks_raw, list)) else []
    for es in edge_stacks:
        if not isinstance(es, dict) or "Id" not in es:
            continue
        esid = int(es["Id"])
        es_dir = out_dir / "edge/stacks" / f"{esid}_{slugify(str(es.get('Name') or ''), 'edge-stack')}"
        st_d, es_det, _ = client.get_json(f"/api/edge_stacks/{esid}")
        meta = es_det if (st_d == 200 and isinstance(es_det, dict)) else es
        write_json(es_dir / "metadata.json", meta)
        collect_resource_control(meta.get("ResourceControl"), f"edge_stack:{esid}", extracted_rcs)
        st_f, fjson, _ = client.get_json(f"/api/edge_stacks/{esid}/file")
        if st_f == 200 and isinstance(fjson, dict) and fjson.get("StackFileContent"):
            write_private_text(es_dir / "compose.yaml", str(fjson["StackFileContent"]))

    ok_ec, edge_cfgs_raw, _ = export_optional_json(
        client, "/api/edge_configurations", out_dir / "edge/configurations/_index.json", "Edge configurations"
    )
    edge_cfgs = edge_cfgs_raw if (ok_ec and isinstance(edge_cfgs_raw, list)) else []
    for ec in edge_cfgs:
        if not isinstance(ec, dict) or "Id" not in ec:
            continue
        ecid = int(ec["Id"])
        ec_dir = out_dir / "edge/configurations" / f"{ecid}_{slugify(str(ec.get('Name') or ''), 'edge-cfg')}"
        write_json(ec_dir / "metadata.json", ec)
        st_cf, raw_cf, ctype, _ = client.get_raw(f"/api/edge_configurations/{ecid}/files")
        if st_cf == 200 and raw_cf:
            ext = "json" if "json" in ctype.lower() else ("zip" if "zip" in ctype.lower() else "bin")
            write_private_bytes(ec_dir / f"files.{ext}", raw_cf)

    # 6. Custom templates
    print("\n[6/9] Custom templates...")
    ok_ct, ct_raw, _ = export_optional_json(
        client, "/api/custom_templates", out_dir / "custom_templates/_index.json", "Custom templates"
    )
    custom_templates = ct_raw if (ok_ct and isinstance(ct_raw, list)) else []
    for ct in custom_templates:
        if not isinstance(ct, dict) or "Id" not in ct:
            continue
        ctid = int(ct["Id"])
        ct_slug = f"{ctid}_{slugify(str(ct.get('Title') or ct.get('Name') or ''), 'template')}"
        ct_dir = out_dir / "custom_templates" / ct_slug
        st_d, ct_det, _ = client.get_json(f"/api/custom_templates/{ctid}")
        meta = ct_det if (st_d == 200 and isinstance(ct_det, dict)) else ct
        write_json(ct_dir / "metadata.json", meta)
        collect_resource_control(meta.get("ResourceControl"), f"custom_template:{ctid}", extracted_rcs)
        st_f, fjson, _ = client.get_json(f"/api/custom_templates/{ctid}/file")
        content = fjson.get("FileContent") if (st_f == 200 and isinstance(fjson, dict)) else None
        if isinstance(content, str) and content.strip():
            write_private_text(ct_dir / "compose.yaml", content)
        copy_portainer_sidecars(meta.get("ProjectPath"), data_dir, ct_dir / "sidecar_files")

    # 7. Registries, Credentials & Webhooks
    print("\n[7/9] Registries, cloud/shared Git credentials & webhooks...")
    ok_reg, regs_raw, _ = export_optional_json(client, "/api/registries", out_dir / "registries/_index.json", "Registries")
    registries = regs_raw if (ok_reg and isinstance(regs_raw, list)) else []
    for reg in registries:
        if not isinstance(reg, dict) or "Id" not in reg:
            continue
        rid = int(reg["Id"])
        st_r, rdet, _ = client.get_json(f"/api/registries/{rid}")
        rmeta = rdet if (st_r == 200 and isinstance(rdet, dict)) else reg
        write_json(out_dir / "registries" / f"{rid}_{slugify(str(reg.get('Name') or ''), 'registry')}.json", rmeta)
        collect_resource_control(rmeta.get("ResourceControl"), f"registry:{rid}", extracted_rcs)

    export_optional_json(
        client, "/api/cloud/credentials", out_dir / "credentials/cloud_credentials.json", "Cloud credentials"
    )
    export_optional_json(
        client, "/api/cloud/gitcredentials", out_dir / "credentials/shared_git_credentials.json", "Shared Git credentials"
    )
    _, webhooks_data, _ = export_optional_json(client, "/api/webhooks", out_dir / "webhooks/webhooks.json", "Webhooks")

    # 8. RBAC & Observability / Alerting
    print("\n[8/9] RBAC metadata & alerting config...")
    _, users_data, _ = export_optional_json(client, "/api/users", out_dir / "rbac/users.json", "Users")
    _, teams_data, _ = export_optional_json(client, "/api/teams", out_dir / "rbac/teams.json", "Teams")
    export_optional_json(client, "/api/team_memberships", out_dir / "rbac/team_memberships.json", "Team memberships")
    export_optional_json(client, "/api/roles", out_dir / "rbac/roles.json", "Roles")
    write_json(out_dir / "rbac/resource_controls_extracted.json", extracted_rcs)
    print(f"  [OK]   Extracted {len(extracted_rcs)} embedded ResourceControl object(s)")

    export_optional_json(
        client, "/api/observability/alerting/settings", out_dir / "alerting/settings.json", "Alerting settings"
    )
    export_optional_json(
        client, "/api/observability/alerting/rules", out_dir / "alerting/rules.json", "Alerting rules"
    )

    # 9. Optional native DB backup blob (recommended as rollback safety net)
    backup_note: str | None = None
    if args.include_backup:
        print("\n[9/9] Downloading native Portainer backup archive (POST /api/backup)...")
        bpw: str | None = None
        if args.backup_unencrypted:
            bpw = None
        elif args.backup_password_file:
            try:
                bpw = read_secret_file(args.backup_password_file, "--backup-password-file")
            except ValueError as exc:
                print(f"[FATAL] {exc}", file=sys.stderr)
                return 1
        else:
            bpw = getpass.getpass("Backup encryption password (leave blank for unencrypted): ").strip() or None
        bfile = out_dir / "portainer_native_backup" / f"portainer-backup-{ts}.tar.gz"
        bstatus, berr = client.download_backup(bfile, bpw)
        if bstatus == 200:
            enc_label = "encrypted" if bpw else "unencrypted"
            backup_note = f"`{bfile.relative_to(out_dir)}` ({bfile.stat().st_size} bytes, {enc_label})"
            print(f"  [OK]   Saved {backup_note}")
        else:
            backup_note = f"FAILED (HTTP {bstatus}: {berr})"
            print(f"  [WARN] Backup download failed: HTTP {bstatus}: {berr}")
    else:
        print("\n[9/9] Skipping native DB backup blob (--include-backup not set).")

    counts = {
        "Environments": len(endpoints),
        "Stacks": len(stacks),
        "Swarm stacks": sum(1 for r in stack_rows if r["type"] == "swarm"),
        "Compose stacks": sum(1 for r in stack_rows if r["type"] == "compose"),
        "Kubernetes stacks": sum(1 for r in stack_rows if r["type"] == "kubernetes"),
        "Edge stacks": len(edge_stacks),
        "Edge configurations": len(edge_cfgs),
        "Custom templates": len(custom_templates),
        "Registries": len(registries),
        "Webhooks": len(webhooks_data) if isinstance(webhooks_data, list) else 0,
        "Users": len(users_data) if isinstance(users_data, list) else 0,
        "Teams": len(teams_data) if isinstance(teams_data, list) else 0,
        "Embedded ResourceControls": len(extracted_rcs),
        "GitOps workflows": len(gitops_data) if isinstance(gitops_data, list) else 0,
    }

    manifest = {
        "exporter_version": __version__,
        "exported_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "portainer_url": display_url,
        "portainer_status": status_data,
        "counts": counts,
        "audit": client.audit,
    }
    write_json(out_dir / "manifest.json", manifest)
    build_report(out_dir, status_data, stack_rows, counts, client.audit, backup_note, bool(data_dir))

    print(f"\nDone. Review {out_dir / 'MIGRATION_REPORT.md'} before migrating stacks.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[ABORTED] Interrupted by user.", file=sys.stderr)
        raise SystemExit(130)