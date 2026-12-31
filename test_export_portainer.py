#!/usr/bin/env python3
"""
Stdlib-only unit and end-to-end mocked tests for export_portainer.py.

Run locally or in CI:
  python3 -m unittest discover -v
"""

from __future__ import annotations

import contextlib
from email.message import Message
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from typing import Any, Callable
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

import export_portainer as ep


class FakeResponse:
    """Minimal context-managing stand-in for http.client.HTTPResponse."""

    def __init__(
        self,
        body: bytes = b"",
        status: int = 200,
        content_type: str = "application/json",
        fail_after_bytes: int | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = Message()
        if content_type:
            self.headers["Content-Type"] = content_type
        self._fail_after_bytes = fail_after_bytes
        self._bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._buf.read(size)
        self._bytes_read += len(chunk)
        if self._fail_after_bytes is not None and self._bytes_read > self._fail_after_bytes:
            raise OSError("simulated stream drop")
        return chunk

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False


def make_http_error(url: str, code: int, body: bytes = b"", msg: str = "Error") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, msg, Message(), io.BytesIO(body))


def json_response(payload: Any, status: int = 200) -> FakeResponse:
    return FakeResponse(json.dumps(payload).encode("utf-8"), status=status, content_type="application/json")


class FakeOpener:
    """Records requests and dispatches them to a handler callable."""

    def __init__(
        self,
        handler: Callable[[urllib.request.Request, str, dict[str, list[str]]], FakeResponse],
    ) -> None:
        self.handler = handler
        self.requests: list[dict[str, Any]] = []

    def open(self, req: urllib.request.Request, timeout: int = 30) -> FakeResponse:
        parts = urllib.parse.urlsplit(req.full_url)
        query = urllib.parse.parse_qs(parts.query)
        headers = {k.lower(): v for k, v in req.headers.items()}
        self.requests.append(
            {
                "method": req.get_method(),
                "url": req.full_url,
                "path": parts.path,
                "query": query,
                "headers": headers,
                "data": req.data,
                "timeout": timeout,
            }
        )
        return self.handler(req, parts.path, query)


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("PORTAINER_URL", "PORTAINER_API_KEY", "PORTAINER_USER"):
        env.pop(key, None)
    if extra:
        env.update(extra)
    return env


def run_main(
    argv: list[str],
    opener: FakeOpener | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with mock.patch.dict(os.environ, clean_env(env), clear=True), mock.patch.object(
        sys, "argv", ["export_portainer.py", *argv]
    ), contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        if opener is not None:
            with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener):
                rc = ep.main()
        else:
            rc = ep.main()
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestHelpers(unittest.TestCase):
    def test_normalize_base_url_strips_credentials_and_trailing_slash(self) -> None:
        req_url, disp_url = ep.normalize_base_url("  https://admin:secret@Portainer.Example.com:9443/sub/  ")
        self.assertEqual(req_url, "https://admin:secret@Portainer.Example.com:9443/sub")
        self.assertEqual(disp_url, "https://portainer.example.com:9443/sub")

    def test_normalize_base_url_supports_ipv6(self) -> None:
        req_url, disp_url = ep.normalize_base_url("http://user:pw@[::1]:9000/")
        self.assertEqual(req_url, "http://user:pw@[::1]:9000")
        self.assertEqual(disp_url, "http://[::1]:9000")

    def test_normalize_base_url_rejects_invalid_values(self) -> None:
        for bad in ("", "ftp://example.com", "portainer.example.com:9443", "https:///only-path"):
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    ep.normalize_base_url(bad)

    def test_origin_key_defaults_and_invalid_port(self) -> None:
        self.assertEqual(ep._origin_key("https://Example.COM/a"), ("https", "example.com", 443))
        self.assertEqual(ep._origin_key("http://Example.COM/a"), ("http", "example.com", 80))
        self.assertEqual(ep._origin_key("http://[::1]:badport/a"), ("", "", -1))

    def test_same_origin_redirect_handler_strips_auth_cross_origin(self) -> None:
        handler = ep._SameOriginRedirectHandler()
        orig = urllib.request.Request(
            "https://portainer.example.com:9443/api/endpoints",
            headers={
                "X-API-Key": "ptr_secret",
                "Authorization": "Bearer jwt_secret",
                "Accept": "application/json",
            },
        )
        cross = handler.redirect_request(
            orig, io.BytesIO(b""), 302, "Found", Message(), "https://other.example.com/api/endpoints"
        )
        assert cross is not None
        cross_hdrs = {k.lower() for k in cross.headers}
        self.assertNotIn("x-api-key", cross_hdrs)
        self.assertNotIn("authorization", cross_hdrs)
        self.assertIn("accept", cross_hdrs)

        downgrade = handler.redirect_request(
            orig, io.BytesIO(b""), 302, "Found", Message(), "http://portainer.example.com:9443/api/endpoints"
        )
        assert downgrade is not None
        downgrade_hdrs = {k.lower() for k in downgrade.headers}
        self.assertNotIn("x-api-key", downgrade_hdrs)
        self.assertNotIn("authorization", downgrade_hdrs)

        same = handler.redirect_request(
            orig, io.BytesIO(b""), 302, "Found", Message(), "https://portainer.example.com:9443/api/v2/endpoints"
        )
        assert same is not None
        same_hdrs = {k.lower() for k in same.headers}
        self.assertIn("x-api-key", same_hdrs)
        self.assertIn("authorization", same_hdrs)

    def test_same_origin_redirect_default_port_equivalence(self) -> None:
        handler = ep._SameOriginRedirectHandler()
        orig = urllib.request.Request(
            "https://portainer.example.com:443/a",
            headers={"X-API-Key": "ptr_secret"},
        )
        same = handler.redirect_request(orig, io.BytesIO(b""), 302, "Found", Message(), "https://portainer.example.com/b")
        assert same is not None
        self.assertIn("x-api-key", {k.lower() for k in same.headers})

    def test_read_secret_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            valid = Path(tmp) / "token"
            valid.write_text("  ptr_abc123\n", encoding="utf-8")
            self.assertEqual(ep.read_secret_file(str(valid), "--api-key-file"), "ptr_abc123")

            empty = Path(tmp) / "empty"
            empty.write_text("   \n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "is empty"):
                ep.read_secret_file(str(empty), "--api-key-file")

            with self.assertRaisesRegex(ValueError, "not found"):
                ep.read_secret_file(str(Path(tmp) / "missing"), "--api-key-file")

    def test_slugify_stack_dirname_and_md_cell(self) -> None:
        self.assertEqual(ep.slugify("My Stack / v1.0!"), "My_Stack_v1.0")
        self.assertEqual(ep.slugify("..", "fallback"), "fallback")
        self.assertEqual(len(ep.slugify("a" * 150)), 100)

        self.assertEqual(ep.stack_dirname("traefik-prod.v2", 1), "traefik-prod.v2")
        self.assertEqual(ep.stack_dirname("My Stack/1", 7), "My_Stack_1_7")
        self.assertEqual(ep.stack_dirname("..", 9), "stack_9")
        self.assertEqual(ep.stack_dirname("-badstart", 3), "-badstart_3")

        self.assertEqual(ep.md_cell("a|b\nc\r\nd   "), "a/b c d")
        self.assertEqual(ep.md_cell("x" * 20, limit=5), "xxxxx")

    def test_format_env_file_quoting_and_checks(self) -> None:
        rendered = ep.format_env_file(
            [
                "not-a-dict",  # type: ignore[list-item]
                {"name": "   ", "value": "ignored"},
                {"name": "BAD=KEY", "value": "1"},
                {"name": "BAD\nKEY", "value": "2"},
                {"name": "SIMPLE", "value": "abc_123./:@=+,%-"},
                {"name": "EMPTY", "value": ""},
                {"name": "NULLVAL", "value": None},
                {"name": "SPACED", "value": "hello $WORLD"},
                {"name": "COMPLEX", "value": "it's\n$HOME\\path\"q"},
            ]
        )
        self.assertIn("# SKIPPED invalid env var name: BAD=KEY", rendered)
        self.assertIn("# SKIPPED invalid env var name: BAD\\nKEY", rendered)
        self.assertIn("SIMPLE=abc_123./:@=+,%-", rendered)
        self.assertIn("EMPTY=''", rendered)
        self.assertIn("NULLVAL=''", rendered)
        self.assertIn("SPACED='hello $WORLD'", rendered)
        self.assertIn("# CHECK: 'COMPLEX' contains '$' inside double quotes", rendered)
        self.assertIn('COMPLEX="it\'s\\n$HOME\\\\path\\"q"', rendered)

    def test_strip_docker_snapshots_does_not_mutate_input(self) -> None:
        raw = [{"Id": 1, "Name": "swarm", "Snapshots": [{"RunningContainerCount": 5}], "Nested": {"Snapshots": []}}]
        stripped = ep.strip_docker_snapshots(raw)
        self.assertEqual(stripped[0]["Snapshots"], "<omitted: Docker-native snapshot data>")
        self.assertEqual(stripped[0]["Nested"]["Snapshots"], "<omitted: Docker-native snapshot data>")
        self.assertEqual(raw[0]["Snapshots"], [{"RunningContainerCount": 5}])


class TestSidecarCopy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.data_dir = self.root / "data"
        self.data_dir.mkdir()
        self.dest = self.root / "out" / "sidecar_files"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_skips_none_broad_and_non_data_paths(self) -> None:
        self.assertIsNone(ep.copy_portainer_sidecars(None, self.data_dir, self.dest))
        self.assertIsNone(ep.copy_portainer_sidecars("/data/compose/1", None, self.dest))
        for broad in ("/data", "/data/", "/data/compose", "/data/stacks"):
            with self.subTest(path=broad):
                res = ep.copy_portainer_sidecars(broad, self.data_dir, self.dest)
                assert res is not None
                self.assertTrue(res.startswith("skipped (broad Portainer data path:"))
        non_data = ep.copy_portainer_sidecars("/opt/stacks/app", self.data_dir, self.dest)
        assert non_data is not None
        self.assertTrue(non_data.startswith("skipped (non-/data ProjectPath:"))

    def test_blocks_path_traversal_and_escaping_symlink(self) -> None:
        res = ep.copy_portainer_sidecars("/data/../../etc/passwd", self.data_dir, self.dest)
        assert res is not None
        self.assertTrue(res.startswith("skipped (path escapes data dir:"))

        if os.name != "nt":
            outside = self.root / "outside.txt"
            outside.write_text("secret", encoding="utf-8")
            esc = self.data_dir / "compose" / "9" / "escape"
            esc.parent.mkdir(parents=True)
            esc.symlink_to(outside)
            res_sym = ep.copy_portainer_sidecars("/data/compose/9/escape", self.data_dir, self.dest)
            assert res_sym is not None
            self.assertTrue(res_sym.startswith("skipped (path escapes data dir:"))

    def test_missing_file_and_single_file_copy(self) -> None:
        missing = ep.copy_portainer_sidecars("/data/compose/404", self.data_dir, self.dest)
        assert missing is not None
        self.assertTrue(missing.startswith("missing on disk:"))

        single = self.data_dir / "compose" / "1" / "dynamic.yml"
        single.parent.mkdir(parents=True)
        single.write_text("http: {}\n", encoding="utf-8")
        copied = ep.copy_portainer_sidecars(r"\data\compose\1\dynamic.yml", self.data_dir, self.dest)
        assert copied is not None
        self.assertTrue(copied.startswith("copied file from"))
        self.assertEqual((self.dest / "dynamic.yml").read_text(encoding="utf-8"), "http: {}\n")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE((self.dest / "dynamic.yml").stat().st_mode), 0o600)

    def test_directory_copy_replaces_existing_and_preserves_internal_symlink(self) -> None:
        src = self.data_dir / "compose" / "10"
        src.mkdir(parents=True)
        (src / "compose.yml").write_text("services: {}\n", encoding="utf-8")
        if os.name != "nt":
            (src / "link.yml").symlink_to("compose.yml")

        self.dest.mkdir(parents=True)
        (self.dest / "stale.txt").write_text("old", encoding="utf-8")

        res = ep.copy_portainer_sidecars("/data/compose/10", self.data_dir, self.dest)
        assert res is not None
        self.assertTrue(res.startswith("copied directory from"))
        self.assertFalse((self.dest / "stale.txt").exists())
        self.assertTrue((self.dest / "compose.yml").is_file())
        if os.name != "nt":
            self.assertTrue((self.dest / "link.yml").is_symlink())
            self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o700)

    def test_copy_errors_are_reported_without_raising(self) -> None:
        src_file = self.data_dir / "compose" / "2" / "a.yml"
        src_file.parent.mkdir(parents=True)
        src_file.write_text("x: 1\n", encoding="utf-8")
        with mock.patch.object(ep.shutil, "copy2", side_effect=OSError("disk full")):
            res_file = ep.copy_portainer_sidecars("/data/compose/2/a.yml", self.data_dir, self.dest)
        assert res_file is not None
        self.assertIn("copy failed (disk full)", res_file)

        with mock.patch.object(ep.shutil, "copytree", side_effect=shutil.Error("boom")):
            res_dir = ep.copy_portainer_sidecars("/data/compose/2", self.data_dir, self.dest)
        assert res_dir is not None
        self.assertIn("copy failed (boom)", res_dir)


class TestPortainerClient(unittest.TestCase):
    def test_ssl_context_modes(self) -> None:
        with mock.patch.object(ep.ssl, "create_default_context") as mock_ctx, mock.patch.object(
            ep.urllib.request, "build_opener"
        ):
            ep.PortainerClient("https://portainer.example.com", api_key="k")
            mock_ctx.assert_called_once_with()

        with mock.patch.object(ep.ssl, "create_default_context") as mock_ctx, mock.patch.object(
            ep.urllib.request, "build_opener"
        ):
            ep.PortainerClient("https://portainer.example.com", api_key="k", ca_bundle="/tmp/ca.pem")
            mock_ctx.assert_called_once_with(cafile="/tmp/ca.pem")

        with mock.patch.object(ep.ssl, "_create_unverified_context") as mock_unver, mock.patch.object(
            ep.urllib.request, "build_opener"
        ):
            ep.PortainerClient("https://portainer.example.com", api_key="k", insecure=True)
            mock_unver.assert_called_once_with()

    def test_login_jwt_and_missing_jwt(self) -> None:
        opener = FakeOpener(lambda req, path, query: json_response({"jwt": "tok_123"}))
        with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener):
            client = ep.PortainerClient("https://portainer.example.com")
        client.login_jwt("admin", "pw")
        self.assertEqual(client.jwt, "tok_123")
        self.assertEqual(opener.requests[0]["method"], "POST")
        self.assertEqual(json.loads(opener.requests[0]["data"]), {"Username": "admin", "Password": "pw"})

        bad_opener = FakeOpener(lambda req, path, query: json_response({"ok": True}))
        with mock.patch.object(ep.urllib.request, "build_opener", return_value=bad_opener):
            client2 = ep.PortainerClient("https://portainer.example.com")
        with self.assertRaisesRegex(RuntimeError, "no 'jwt' field"):
            client2.login_jwt("admin", "pw")

    def test_get_json_variants_and_auth_headers(self) -> None:
        def handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
            if path == "/api/ok":
                return json_response({"k": "v"})
            if path == "/api/empty":
                return FakeResponse(b"", status=200)
            if path == "/api/badjson":
                return FakeResponse(b"{oops", status=200)
            if path == "/api/http404":
                raise make_http_error(req.full_url, 404, b"x" * 400, "Not Found")
            raise urllib.error.URLError("connection refused")

        opener = FakeOpener(handler)
        with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener):
            client = ep.PortainerClient("https://portainer.example.com", api_key="ptr_test")

        self.assertEqual(client.get_json("/api/ok", params={"a": "1"}), (200, {"k": "v"}, None))
        self.assertEqual(opener.requests[0]["headers"]["x-api-key"], "ptr_test")
        self.assertEqual(opener.requests[0]["query"], {"a": ["1"]})
        self.assertEqual(client.get_json("/api/empty"), (200, None, None))
        st_bad, data_bad, err_bad = client.get_json("/api/badjson")
        self.assertEqual((st_bad, data_bad), (200, None))
        assert err_bad is not None
        self.assertIn("JSON parse error", err_bad)

        st_404, data_404, err_404 = client.get_json("/api/http404")
        self.assertEqual((st_404, data_404), (404, None))
        assert err_404 is not None
        self.assertEqual(len(err_404), 300)

        st_net, data_net, err_net = client.get_json("/api/neterr")
        self.assertEqual((st_net, data_net), (0, None))
        assert err_net is not None
        self.assertIn("connection refused", err_net)

        with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener):
            jwt_client = ep.PortainerClient("https://portainer.example.com", jwt="jwt_abc")
        jwt_client.get_json("/api/ok")
        self.assertEqual(opener.requests[-1]["headers"]["authorization"], "Bearer jwt_abc")

    def test_download_backup_success_and_cleanup_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_ok = Path(tmp) / "ok.tar.gz"
            opener_ok = FakeOpener(
                lambda req, path, query: FakeResponse(b"backup-bytes", status=200, content_type="application/gzip")
            )
            with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener_ok):
                client = ep.PortainerClient("https://portainer.example.com", api_key="ptr_test")
            status, err = client.download_backup(out_ok, "pw123")
            self.assertEqual((status, err), (200, None))
            self.assertEqual(out_ok.read_bytes(), b"backup-bytes")
            self.assertEqual(json.loads(opener_ok.requests[0]["data"]), {"password": "pw123"})
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)

            out_http_fail = Path(tmp) / "http_fail.tar.gz"

            def fail_http(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
                raise make_http_error(req.full_url, 500, b"boom", "Server Error")

            with mock.patch.object(ep.urllib.request, "build_opener", return_value=FakeOpener(fail_http)):
                client_http = ep.PortainerClient("https://portainer.example.com", api_key="ptr_test")
            status_h, err_h = client_http.download_backup(out_http_fail, None)
            self.assertEqual((status_h, err_h), (500, "boom"))
            self.assertFalse(out_http_fail.exists())

            out_mid = Path(tmp) / "mid_fail.tar.gz"
            chunk_limit = 1024 * 1024
            opener_mid = FakeOpener(
                lambda req, path, query: FakeResponse(
                    b"a" * (chunk_limit + 16),
                    status=200,
                    content_type="application/gzip",
                    fail_after_bytes=chunk_limit,
                )
            )
            with mock.patch.object(ep.urllib.request, "build_opener", return_value=opener_mid):
                client_mid = ep.PortainerClient("https://portainer.example.com", api_key="ptr_test")
            status_m, err_m = client_mid.download_backup(out_mid, None)
            self.assertEqual(status_m, 0)
            assert err_m is not None
            self.assertIn("simulated stream drop", err_m)
            self.assertFalse(out_mid.exists())

    def test_export_optional_json(self) -> None:
        def handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
            if path == "/api/ok":
                return json_response({"present": True})
            if path == "/api/skip":
                raise make_http_error(req.full_url, 404, b"missing")
            raise make_http_error(req.full_url, 500, b"error")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            ep.urllib.request, "build_opener", return_value=FakeOpener(handler)
        ), contextlib.redirect_stdout(io.StringIO()):
            client = ep.PortainerClient("https://portainer.example.com", api_key="ptr_test")
            p_ok = Path(tmp) / "ok.json"
            p_skip = Path(tmp) / "skip.json"
            p_warn = Path(tmp) / "warn.json"
            self.assertEqual(ep.export_optional_json(client, "/api/ok", p_ok, "OK"), (True, {"present": True}, 200))
            self.assertEqual(json.loads(p_ok.read_text(encoding="utf-8")), {"present": True})
            self.assertEqual(ep.export_optional_json(client, "/api/skip", p_skip, "Skip"), (False, None, 404))
            self.assertFalse(p_skip.exists())
            self.assertEqual(ep.export_optional_json(client, "/api/warn", p_warn, "Warn"), (False, None, 500))
            self.assertFalse(p_warn.exists())


class TestMainEndToEnd(unittest.TestCase):
    def _build_full_handler(self) -> Callable[[urllib.request.Request, str, dict[str, list[str]]], FakeResponse]:
        stacks = [
            {
                "Id": 1,
                "Name": "traefik",
                "Type": 1,
                "Status": 1,
                "EndpointId": 1,
                "ProjectPath": "/data/compose/1",
                "AdditionalFiles": ["dynamic.yml"],
                "Env": [
                    {"name": "API_TOKEN", "value": "tok123"},
                    {"name": "TRICKY", "value": "it's\n$VAR"},
                ],
                "ResourceControl": {"Id": 101, "Public": False},
            },
            {"Id": 2, "Name": "external|app", "Type": 1, "Status": 1, "EndpointId": 1},
            {
                "Id": 3,
                "Name": "my-compose",
                "Type": 2,
                "Status": 2,
                "EndpointId": 1,
                "GitConfig": {"URL": "https://git.example.com/org/repo.git"},
            },
            {"Id": 4, "Name": "traefik", "Type": 1, "Status": 1, "EndpointId": 1},
            {"Id": 5, "Name": "k8s-app", "Type": 3, "Status": 1, "EndpointId": 1},
        ]
        routes: dict[str, Any] = {
            "/api/status": {"Version": "2.45.1", "Edition": "BE"},
            "/api/system/info": {"agents": 2},
            "/api/system/nodes": {"nodes": 3},
            "/api/settings": {"AuthenticationMethod": 1},
            "/api/settings/public": {"LogoURL": ""},
            "/api/ssl": {"httpEnabled": True},
            "/api/licenses": [{"key": "redacted"}],
            "/api/endpoints": [{"Id": 1, "Name": "contabo-swarm", "Snapshots": [{"RunningContainerCount": 42}]}],
            "/api/endpoints/1": {"Id": 1, "Name": "contabo-swarm", "Snapshots": [{"RunningContainerCount": 42}]},
            "/api/endpoint_groups": [{"Id": 1, "Name": "Prod"}],
            "/api/tags": [{"Id": 1, "Name": "swarm"}],
            "/api/stacks": stacks,
            "/api/stacks/1/file": {"StackFileContent": "services:\n  traefik:\n    image: traefik:v3\n"},
            "/api/stacks/3/file": {"StackFileContent": "services:\n  web:\n    image: nginx\n"},
            "/api/stacks/4/file": {"StackFileContent": "services:\n  traefik2:\n    image: traefik:v3\n"},
            "/api/stacks/5/file": {"StackFileContent": "apiVersion: v1\nkind: ConfigMap\n"},
            "/api/gitops/workflows": [{"Id": 1, "Name": "sync-prod"}],
            "/api/edge_groups": [],
            "/api/edge_jobs": [],
            "/api/edge_stacks": [{"Id": 10, "Name": "edge-mon"}],
            "/api/edge_stacks/10": {"Id": 10, "Name": "edge-mon", "ResourceControl": {"Id": 102}},
            "/api/edge_stacks/10/file": {"StackFileContent": "services:\n  agent:\n    image: busybox\n"},
            "/api/edge_configurations": [{"Id": 20, "Name": "edge-cfg"}],
            "/api/custom_templates": [{"Id": 30, "Title": "Base App"}],
            "/api/custom_templates/30": {
                "Id": 30,
                "Title": "Base App",
                "ProjectPath": "/data/custom_templates/30",
                "ResourceControl": {"Id": 103},
            },
            "/api/custom_templates/30/file": {"FileContent": "services:\n  app:\n    image: alpine\n"},
            "/api/registries": [{"Id": 40, "Name": "GHCR"}],
            "/api/registries/40": {"Id": 40, "Name": "GHCR", "ResourceControl": {"Id": 104}},
            "/api/cloud/credentials": [],
            "/api/cloud/gitcredentials": [],
            "/api/webhooks": [{"Id": 1}],
            "/api/users": [{"Id": 1, "Username": "admin"}],
            "/api/teams": [{"Id": 1, "Name": "Ops"}],
            "/api/team_memberships": [],
            "/api/roles": [],
            "/api/observability/alerting/rules": [{"Id": 1}],
        }
        for s in stacks:
            routes[f"/api/stacks/{s['Id']}"] = s

        def handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
            if req.get_method() == "POST" and path == "/api/backup":
                return FakeResponse(b"fake-tar-gz-bytes", status=200, content_type="application/gzip")
            if path == "/api/edge_configurations/20/files":
                return FakeResponse(b"PK\x03\x04fakezip", status=200, content_type="application/zip")
            if path == "/api/observability/alerting/settings":
                raise make_http_error(req.full_url, 403, b"forbidden")
            if path in ("/api/system/status", "/api/ldap", "/api/stacks/2/file"):
                raise make_http_error(req.full_url, 404, b"not found")
            if path in routes:
                return json_response(routes[path])
            raise make_http_error(req.full_url, 404, b"unexpected route")

        return handler

    def test_full_export_with_sidecars_and_encrypted_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_dir = root / "export"
            data_dir = root / "portainer_data"
            (data_dir / "compose" / "1").mkdir(parents=True)
            (data_dir / "compose" / "1" / "dynamic.yml").write_text("http: {}\n", encoding="utf-8")
            (data_dir / "custom_templates" / "30").mkdir(parents=True)
            (data_dir / "custom_templates" / "30" / "override.yml").write_text("services: {}\n", encoding="utf-8")

            api_key_file = root / "api.key"
            api_key_file.write_text("ptr_from_file\n", encoding="utf-8")
            backup_pw_file = root / "backup.pw"
            backup_pw_file.write_text("backup-secret\n", encoding="utf-8")

            opener = FakeOpener(self._build_full_handler())
            rc, _out, err = run_main(
                [
                    "--url",
                    "https://user:pass@portainer.example.com:9443/",
                    "--api-key-file",
                    str(api_key_file),
                    "--out",
                    str(out_dir),
                    "--portainer-data-dir",
                    str(data_dir),
                    "--include-backup",
                    "--backup-password-file",
                    str(backup_pw_file),
                ],
                opener=opener,
            )
            self.assertEqual(rc, 0, msg=err)

            # Credential stripping in manifest.json and version fallback from /api/status
            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["portainer_url"], "https://portainer.example.com:9443")
            self.assertEqual(manifest["portainer_status"], {"Version": "2.45.1", "Edition": "BE"})
            self.assertEqual(manifest["counts"]["Environments"], 1)
            self.assertEqual(manifest["counts"]["Stacks"], 5)
            self.assertEqual(manifest["counts"]["Swarm stacks"], 3)
            self.assertEqual(manifest["counts"]["Compose stacks"], 1)
            self.assertEqual(manifest["counts"]["Kubernetes stacks"], 1)
            self.assertEqual(manifest["counts"]["Embedded ResourceControls"], 4)

            # Snapshots stripped from endpoints export
            endpoints = json.loads((out_dir / "environments" / "endpoints.json").read_text(encoding="utf-8"))
            self.assertEqual(endpoints[0]["Snapshots"], "<omitted: Docker-native snapshot data>")

            # Duplicate stack names deduplicated; limited-control stack omits compose.yaml
            swarm_dir = out_dir / "stacks" / "swarm" / "1_contabo-swarm"
            self.assertTrue((swarm_dir / "traefik" / "compose.yaml").is_file())
            self.assertTrue((swarm_dir / "traefik" / "sidecar_files" / "dynamic.yml").is_file())
            self.assertTrue((swarm_dir / "traefik_4" / "compose.yaml").is_file())
            self.assertTrue((swarm_dir / "external_app_2" / "metadata.json").is_file())
            self.assertFalse((swarm_dir / "external_app_2" / "compose.yaml").exists())
            self.assertTrue((out_dir / "stacks" / "compose" / "1_contabo-swarm" / "my-compose" / "compose.yaml").is_file())
            self.assertTrue((out_dir / "stacks" / "kubernetes" / "1_contabo-swarm" / "k8s-app" / "compose.yaml").is_file())

            # .env checks and escaping
            env_text = (swarm_dir / "traefik" / ".env").read_text(encoding="utf-8")
            self.assertIn("API_TOKEN=tok123", env_text)
            self.assertIn("# CHECK: 'TRICKY' contains '$' inside double quotes", env_text)

            # Edge configs, custom templates, embedded ResourceControls
            self.assertEqual(
                (out_dir / "edge" / "configurations" / "20_edge-cfg" / "files.zip").read_bytes(),
                b"PK\x03\x04fakezip",
            )
            self.assertTrue((out_dir / "custom_templates" / "30_Base_App" / "sidecar_files" / "override.yml").is_file())
            rcs = json.loads((out_dir / "rbac" / "resource_controls_extracted.json").read_text(encoding="utf-8"))
            self.assertEqual(
                {entry["_source"] for entry in rcs},
                {"stack:1:traefik", "edge_stack:10", "custom_template:30", "registry:40"},
            )

            # Backup request included expected password and wrote archive
            backup_reqs = [r for r in opener.requests if r["method"] == "POST" and r["path"] == "/api/backup"]
            self.assertEqual(len(backup_reqs), 1)
            self.assertEqual(json.loads(backup_reqs[0]["data"]), {"password": "backup-secret"})
            archives = list((out_dir / "portainer_native_backup").glob("portainer-backup-*.tar.gz"))
            self.assertEqual(len(archives), 1)
            self.assertEqual(archives[0].read_bytes(), b"fake-tar-gz-bytes")

            # Report escaping and warnings
            report = (out_dir / "MIGRATION_REPORT.md").read_text(encoding="utf-8")
            self.assertIn("`external/app`", report)
            self.assertIn("limited-control Swarm stack", report)
            self.assertIn("Git-backed", report)
            self.assertIn("/api/observability/alerting/settings", report)
            self.assertIn("403", report)

            # Verified auth header sent via --api-key-file
            self.assertEqual(opener.requests[0]["headers"]["x-api-key"], "ptr_from_file")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(out_dir.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((out_dir / "manifest.json").stat().st_mode), 0o600)

    def test_stacks_filter_fallback_and_cli_api_key_warning(self) -> None:
        def handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
            if path == "/api/endpoints":
                return json_response([])
            if path == "/api/stacks" and "filters" in query:
                raise make_http_error(req.full_url, 400, b"bad filter")
            if path == "/api/stacks":
                return json_response([])
            raise make_http_error(req.full_url, 404, b"skip")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            opener = FakeOpener(handler)
            rc, _out, err = run_main(
                ["--url", "https://portainer.example.com", "--api-key", "ptr_cli", "--out", str(out_dir)],
                opener=opener,
            )
            self.assertEqual(rc, 0)
            self.assertIn("[WARN] --api-key passed via command line", err)
            stack_calls = [r for r in opener.requests if r["path"] == "/api/stacks"]
            self.assertEqual(len(stack_calls), 2)
            self.assertIn("filters", stack_calls[0]["query"])
            self.assertNotIn("filters", stack_calls[1]["query"])

    def test_interactive_jwt_login_and_unencrypted_backup(self) -> None:
        def handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
            if req.get_method() == "POST" and path == "/api/auth":
                return json_response({"jwt": "jwt_interactive"})
            if req.get_method() == "POST" and path == "/api/backup":
                return FakeResponse(b"unenc", status=200, content_type="application/gzip")
            if path in ("/api/endpoints", "/api/stacks"):
                return json_response([])
            raise make_http_error(req.full_url, 404, b"skip")

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            ep.getpass, "getpass", side_effect=["", "s3cr3t"]
        ), mock.patch("builtins.input", return_value="admin"):
            opener = FakeOpener(handler)
            rc, _out, err = run_main(
                [
                    "--url",
                    "https://portainer.example.com",
                    "--out",
                    str(Path(tmp) / "out"),
                    "--include-backup",
                    "--backup-unencrypted",
                ],
                opener=opener,
            )
        self.assertEqual(rc, 0, msg=err)
        backup_req = [r for r in opener.requests if r["path"] == "/api/backup"][0]
        self.assertEqual(json.loads(backup_req["data"]), {})
        self.assertEqual(backup_req["headers"]["authorization"], "Bearer jwt_interactive")

    def test_validation_and_fatal_http_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            non_empty = root / "existing"
            non_empty.mkdir()
            (non_empty / "keep.txt").write_text("x", encoding="utf-8")

            regular_file = root / "not_a_dir"
            regular_file.write_text("x", encoding="utf-8")

            cases: list[tuple[list[str], str]] = [
                (["--url", "ftp://bad", "--out", str(root / "o1")], "Invalid --url"),
                (["--url", "https://p.example", "--backup-unencrypted"], "requires --include-backup"),
                (
                    ["--url", "https://p.example", "--backup-password-file", str(regular_file)],
                    "requires --include-backup",
                ),
                (["--url", "https://p.example", "--ca-bundle", str(root / "missing.pem")], "--ca-bundle not found"),
                (
                    ["--url", "https://p.example", "--portainer-data-dir", str(root / "missing_dir")],
                    "not a directory",
                ),
                (["--url", "https://p.example", "--out", str(regular_file)], "not a directory"),
                (["--url", "https://p.example", "--out", str(non_empty)], "not empty"),
            ]
            for argv, expected in cases:
                with self.subTest(expected=expected):
                    rc, _out, err = run_main(argv, env={"PORTAINER_API_KEY": "ptr_test"})
                    self.assertEqual(rc, 1)
                    self.assertIn(expected, err)

            # --overwrite allows exporting into non-empty directory
            ok_opener = FakeOpener(
                lambda req, path, query: json_response([])
                if path in ("/api/endpoints", "/api/stacks")
                else (_ for _ in ()).throw(make_http_error(req.full_url, 404))
            )
            rc_ow, _out, _err = run_main(
                ["--url", "https://p.example", "--out", str(non_empty), "--overwrite"],
                opener=ok_opener,
                env={"PORTAINER_API_KEY": "ptr_test"},
            )
            self.assertEqual(rc_ow, 0)

            # Fatal 401 on /api/endpoints
            ep_401 = FakeOpener(
                lambda req, path, query: (_ for _ in ()).throw(make_http_error(req.full_url, 401, b"unauthorized"))
                if path == "/api/endpoints"
                else (_ for _ in ()).throw(make_http_error(req.full_url, 404))
            )
            rc_401, _out, err_401 = run_main(
                ["--url", "https://p.example", "--out", str(root / "o401")],
                opener=ep_401,
                env={"PORTAINER_API_KEY": "ptr_bad"},
            )
            self.assertEqual(rc_401, 1)
            self.assertIn("/api/endpoints", err_401)

            # Fatal 403 on /api/stacks
            def stacks_403_handler(req: urllib.request.Request, path: str, query: dict[str, list[str]]) -> FakeResponse:
                if path == "/api/endpoints":
                    return json_response([])
                if path == "/api/stacks":
                    raise make_http_error(req.full_url, 403, b"forbidden")
                raise make_http_error(req.full_url, 404)

            rc_403, _out, err_403 = run_main(
                ["--url", "https://p.example", "--out", str(root / "o403")],
                opener=FakeOpener(stacks_403_handler),
                env={"PORTAINER_API_KEY": "ptr_limited"},
            )
            self.assertEqual(rc_403, 1)
            self.assertIn("/api/stacks", err_403)


if __name__ == "__main__":
    unittest.main()