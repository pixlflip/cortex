"""Shared test configuration.

With ``CORTEX_BIN`` set (for example to the Rust build at
``rust/target/release/cortex``), the suite referees that binary instead of
the Python implementation:

* ``cortex.cli.main`` is replaced by a shim that runs the binary, so the CLI
  tests drive the other command line. Output is re-emitted on this process's
  stdout and stderr, which keeps ``capsys`` assertions working.
* ``starlette.testclient.TestClient`` is replaced by a client that, given an
  app built from ``ApiV1.routes()`` or ``FastMCP.streamable_http_app()``,
  writes that app's configuration to YAML, starts ``CORTEX_BIN serve`` on a
  free loopback port and sends the test's requests there over real HTTP.

Tests that inject Python-only fakes into the app (a mock LDAP directory, a
custom login rate limiter) or read Python log records cannot referee another
process; those skip under ``CORTEX_BIN``.
"""

from __future__ import annotations

import dataclasses
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

_BIN = os.environ.get("CORTEX_BIN")
# Captured before any test can monkeypatch it (the broker-retirement tests
# forbid child processes for the code under test, not for this harness).
_POPEN = subprocess.Popen
_CONNECT = socket.socket.connect

if _BIN:
    import httpx
    import starlette.testclient
    import yaml

    import cortex.cli
    from cortex.api import ApiV1
    from cortex.config import CortexConfig, load_config
    from mcp.server.fastmcp import FastMCP

    def _binary_main(argv: list[str] | None = None) -> int:
        proc = subprocess.run([_BIN, *(argv or [])], capture_output=True, text=True, timeout=120)
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return proc.returncode

    cortex.cli.main = _binary_main  # type: ignore[assignment]

    # -- tag apps with the object that built them ---------------------------

    _orig_routes = ApiV1.routes

    def _tagged_routes(self: ApiV1):
        routes = _orig_routes(self)
        for route in routes:
            route._cortex_api = self  # type: ignore[attr-defined]
        return routes

    ApiV1.routes = _tagged_routes  # type: ignore[assignment]

    import cortex.server as _server_mod

    _orig_server_init = _server_mod.CortexServer.__init__

    def _tagging_server_init(self, *args, **kwargs):
        _orig_server_init(self, *args, **kwargs)
        self.mcp._cortex_server = self

    _server_mod.CortexServer.__init__ = _tagging_server_init  # type: ignore[assignment]

    _orig_streamable = FastMCP.streamable_http_app

    def _tagged_streamable(self, *args, **kwargs):
        app = _orig_streamable(self, *args, **kwargs)
        app._cortex_server = getattr(self, "_cortex_server", None)
        return app

    FastMCP.streamable_http_app = _tagged_streamable  # type: ignore[assignment]

    # -- config → YAML -------------------------------------------------------

    _SECRET_ENV: dict[str, str] = {}

    def _secret(value: str | None) -> str | None:
        if not value:
            return None
        name = f"CORTEX_REFEREE_SECRET_{len(_SECRET_ENV)}"
        _SECRET_ENV[name] = value
        return name

    def _plain(value: Any) -> Any:
        if dataclasses.is_dataclass(value):
            return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
        if isinstance(value, Path):
            return str(value if value.is_absolute() else (Path.cwd() / value).resolve())
        if isinstance(value, (list, tuple)):
            return [_plain(v) for v in value]
        if isinstance(value, dict):
            return {str(k): _plain(v) for k, v in value.items()}
        return value

    def _config_yaml(cfg: CortexConfig, database_path: Path | None) -> dict[str, Any]:
        raw = _plain(cfg)
        raw["principals"] = []
        for p in cfg.principals:
            entry: dict[str, Any] = {"name": p.name, "scopes": _plain(p.scopes)}
            env = _secret(p.token)
            if env:
                entry["token_env"] = env
            if p.write_scopes is not None:
                entry["write_scopes"] = _plain(p.write_scopes)
            raw["principals"].append(entry)
        raw["llm"].pop("api_key", None)
        raw["llm"]["api_key_env"] = _secret(cfg.llm.api_key)
        sem = raw["search"]["semantic"]
        sem.pop("api_key", None)
        sem["api_key_env"] = _secret(cfg.search.semantic.api_key)
        if cfg.ldap is not None:
            raw["ldap"].pop("bind_password", None)
            raw["ldap"]["bind_password_env"] = _secret(cfg.ldap.bind_password)
        if raw.get("ldap") is None:
            raw.pop("ldap", None)
        if database_path is not None:
            raw["database"]["path"] = str(database_path)
        raw.pop("memory_policy", None)
        raw["memory_policy"] = _plain(cfg.memory_policy)
        return raw

    def _free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    # -- one Rust server per app ---------------------------------------------

    class _RustServer:
        def __init__(self, cfg: CortexConfig, database_path: Path | None, secure_cookies: bool | None):
            self.dir = Path(tempfile.mkdtemp(prefix="cortex-referee-"))
            raw = _config_yaml(cfg, database_path)
            server = raw["server"]
            port = _free_port()
            if not server.get("public_url"):
                base = f"http://{server['host']}:{server['port']}"
                if secure_cookies:
                    base = "https://" + base.split("://", 1)[1]
                server["public_url"] = base
            server.update(transport="http", host="127.0.0.1", port=port)
            path = self.dir / "cortex.yaml"
            path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
            env = {**os.environ, **_SECRET_ENV}
            # The written file must mean the same thing to the Python loader.
            saved = {k: os.environ.get(k) for k in _SECRET_ENV}
            os.environ.update(_SECRET_ENV)
            try:
                load_config(path)
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            self.log = (self.dir / "server.log").open("wb")
            self.proc = _POPEN(
                [_BIN, "-c", str(path), "serve"], cwd=os.getcwd(), env=env,
                stdout=self.log, stderr=subprocess.STDOUT,
            )
            self.base_url = f"http://127.0.0.1:{port}"
            deadline = time.monotonic() + 30
            while True:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        "cortex serve exited: " + (self.dir / "server.log").read_text(errors="replace")
                    )
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("cortex serve did not start listening") from None
                    time.sleep(0.05)

        def stop(self) -> None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            self.log.close()

    _SERVERS: dict[int, tuple[Any, _RustServer]] = {}

    def _server_for(app: Any) -> _RustServer:
        if socket.socket.connect is not _CONNECT:
            pytest.skip("forbids sockets in the test process; not refereeable against CORTEX_BIN")
        found = _SERVERS.get(id(app))
        if found is not None and found[0] is app:
            return found[1]
        srv = getattr(app, "_cortex_server", None)
        if srv is not None:
            cfg, db = srv.config, (srv.identity.db.path if srv.identity is not None else None)
            secure = None
        else:
            api = next((getattr(r, "_cortex_api", None) for r in getattr(app, "routes", [])
                        if getattr(r, "_cortex_api", None) is not None), None)
            if api is None:
                raise RuntimeError("CORTEX_BIN: this app was not built by ApiV1 or CortexServer")
            if api._directory is not None:
                pytest.skip("injects a Python LDAP directory; not refereeable against CORTEX_BIN")
            t = api._throttle
            if (t.max_failures, t.window_seconds) != (5, 300):
                pytest.skip("injects a custom login rate limiter; not refereeable against CORTEX_BIN")
            if any(callable(v) for v in vars(api.identity).values()):
                pytest.skip("monkeypatches the in-process identity service; not refereeable against CORTEX_BIN")
            if api.config.server.request_log:
                pytest.skip("reads Python log records; not refereeable against CORTEX_BIN")
            cfg, db, secure = api.config, api.identity.db.path, api.session_auth.secure_cookies
        server = _RustServer(cfg, db, secure)
        _SERVERS[id(app)] = (app, server)
        return server

    class _RustTestClient(httpx.Client):
        """Starlette-TestClient look-alike that talks to a spawned binary."""

        def __init__(self, app: Any, base_url: str = "http://testserver", *,
                     follow_redirects: bool = True, headers: dict | None = None,
                     cookies: Any = None, **_ignored: Any):
            self.app = app
            self._rust = _server_for(app)
            super().__init__(
                base_url=self._rust.base_url, follow_redirects=follow_redirects,
                headers={"host": "testserver", "user-agent": "testclient", **(headers or {})},
                cookies=cookies, timeout=60,
            )

        def __enter__(self) -> "_RustTestClient":
            return self

        def __exit__(self, *exc: Any) -> None:
            self.close()

    starlette.testclient.TestClient = _RustTestClient  # type: ignore[misc,assignment]

    @pytest.fixture(autouse=True)
    def _stop_referee_servers():
        yield
        for _app, server in list(_SERVERS.values()):
            server.stop()
        _SERVERS.clear()
