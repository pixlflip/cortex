"""End-to-end agent messaging against a real ``cortex serve`` process.

Two tokens of one user find and message each other; a third user's agent
sees and reaches nothing; a token-subject rule narrows one agent; message
bodies never reach the server log or the tool audit.
"""

from __future__ import annotations

import subprocess
import sys
import time

import anyio
import httpx
import pytest

from test_e2e_mcp import _api, _cli, _env, _free_port, _http_session, _mint, _payload, _text, _tool_names

pytestmark = [pytest.mark.e2e, pytest.mark.anyio]

BODY_CANARY = "agent-message-body-canary-7d2e"
MESSAGING_TOOLS = {
    "whoami", "set_description", "list_agents", "send_message", "read_inbox",
    "ack", "wait_for_messages", "read_thread",
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("e2e-messaging")
    data = root / "data"
    port = _free_port()
    config = root / "cortex.yaml"
    config.write_text(
        f"""
vault:
  git: {{ enabled: true, actor_name: cortex, actor_email: cortex@localhost }}
vaults:
  root: {data / 'vaults'}
  index_dir: {data / 'indexes'}
  archive_dir: {data / 'archive'}
database: {{ path: {data / 'cortex.sqlite'} }}
index: {{ enabled: true }}
principals: []
auth: {{ enabled: true, oauth_enabled: false }}
admin: {{ enabled: true, path: {data / 'cortex.admin.json'} }}
server: {{ transport: http, host: 127.0.0.1, port: {port}, path: /mcp }}
messaging: {{ enabled: true, max_wait_seconds: 10 }}
llm: {{ provider: none }}
"""
    )
    _cli(config, "init")
    _cli(config, "user", "add", "alice", "--password", "alice-password-e2e")
    _cli(config, "user", "add", "bob", "--password", "bob-password-e2e")
    tokens = {
        "admin": _mint(config, "admin", "e2e-admin"),
        "claude": _mint(config, "alice", "claude-code"),
        "hermes": _mint(config, "alice", "hermes"),
        "bob": _mint(config, "bob", "bob-agent"),
    }
    log_path = root / "server.log"
    log = log_path.open("w")
    proc = subprocess.Popen(
        [sys.executable, "-m", "cortex.cli", "serve"],
        env=_env(config), stdout=log, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                if httpx.get(f"{base}/healthz", timeout=1, trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if proc.poll() is not None or time.monotonic() > deadline:
                log.flush()
                pytest.fail("cortex serve did not become ready:\n" + log_path.read_text())
            time.sleep(0.2)
        yield {"base": base, "tokens": tokens, "log": log_path, "db": data / "cortex.sqlite"}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def _names(agents) -> list[str]:
    return [a["agent"] for a in agents]


async def test_same_owner_agents_find_and_message_each_other(server):
    tokens = server["tokens"]
    async with _http_session(server, tokens["claude"]) as claude:
        assert MESSAGING_TOOLS <= await _tool_names(claude)
        me = _payload(await claude.call_tool("whoami", {}))
        assert me["agent"] == "claude-code" and me["owner"] == "alice"
        await claude.call_tool("set_description", {"description": "coding agent"})
        agents = _payload(await claude.call_tool("list_agents", {}))
        assert _names(agents) == ["claude-code", "hermes"]
        sent = _payload(await claude.call_tool(
            "send_message", {"to": "hermes", "body": f"hello {BODY_CANARY}"}
        ))

    async with _http_session(server, tokens["hermes"]) as hermes:
        got = _payload(await hermes.call_tool("wait_for_messages", {"timeout_s": 5}))
        assert got["timed_out"] is False
        assert "no authority" in got["notice"]
        [message] = got["messages"]
        assert message["from_agent"] == "claude-code"
        assert BODY_CANARY in message["body"]
        listed = _payload(await hermes.call_tool("list_agents", {}))
        assert {a["agent"]: a["description"] for a in listed}["claude-code"] == "coding agent"
        reply = _payload(await hermes.call_tool(
            "send_message", {"to": "claude-code", "body": "ack", "thread_id": sent["thread_id"]}
        ))
        assert reply["thread_id"] == sent["thread_id"]
        assert _payload(await hermes.call_tool("ack", {"ids": [message["id"]]}))["acked"] == [message["id"]]
        thread = _payload(await hermes.call_tool("read_thread", {"thread_id": sent["thread_id"]}))
        assert [m["body"] for m in thread["messages"]][1] == "ack"

        idle = _payload(await hermes.call_tool("wait_for_messages", {"timeout_s": 1}))
        assert idle == {"notice": idle["notice"], "messages": [], "timed_out": True}


async def test_long_poll_returns_when_mail_arrives(server):
    tokens = server["tokens"]
    async with _http_session(server, tokens["hermes"]) as hermes:
        await hermes.call_tool("read_inbox", {})  # drain
        result = {}

        async def waiter():
            started = time.monotonic()
            result["payload"] = _payload(await hermes.call_tool("wait_for_messages", {"timeout_s": 10}))
            result["elapsed"] = time.monotonic() - started

        async with anyio.create_task_group() as tg:
            tg.start_soon(waiter)
            await anyio.sleep(1)
            async with _http_session(server, tokens["claude"]) as claude:
                await claude.call_tool("send_message", {"to": "hermes", "body": "ping"})
        assert result["payload"]["timed_out"] is False
        assert [m["body"] for m in result["payload"]["messages"]] == ["ping"]
        assert result["elapsed"] < 8


async def test_other_owner_sees_and_reaches_nothing(server):
    tokens = server["tokens"]
    async with _http_session(server, tokens["bob"]) as bob:
        assert _names(_payload(await bob.call_tool("list_agents", {}))) == ["bob-agent"]
        refused = await bob.call_tool("send_message", {"to": "hermes", "body": BODY_CANARY})
        missing = await bob.call_tool("send_message", {"to": "no-such-agent", "body": "x"})
        assert refused.isError and missing.isError
        assert _text(refused) == _text(missing)  # existence is not revealed
        assert _payload(await bob.call_tool("read_inbox", {"include_read": True}))["messages"] == []
        assert (await bob.call_tool("read_thread", {"thread_id": 1})).isError
    async with _http_session(server, tokens["admin"]) as admin:
        # Administrators get no implicit view into other owners' agents.
        assert _names(_payload(await admin.call_tool("list_agents", {}))) == ["e2e-admin"]


async def test_token_rule_narrows_one_agent(server):
    tokens = server["tokens"]
    response = _api(
        server, tokens["admin"], "POST", "/admin/permissions",
        json={"subject_type": "token", "subject": "alice/hermes",
              "tool_pattern": "cortex.send_message", "effect": "deny"},
    )
    assert response.status_code == 201, response.text
    rule_id = response.json()["permission"]["id"]
    try:
        assert _api(
            server, tokens["admin"], "POST", "/admin/permissions",
            json={"subject_type": "token", "subject": "alice/ghost",
                  "tool_pattern": "cortex.*", "effect": "deny"},
        ).status_code == 404
        async with _http_session(server, tokens["hermes"]) as hermes:
            names = await _tool_names(hermes)
            assert "send_message" not in names and "read_inbox" in names
            assert (await hermes.call_tool("send_message", {"to": "claude-code", "body": "x"})).isError
        async with _http_session(server, tokens["claude"]) as claude:
            assert "send_message" in await _tool_names(claude)
    finally:
        _api(server, tokens["admin"], "DELETE", f"/admin/permissions/{rule_id}")


def test_bodies_never_reach_logs_or_audit(server):
    import sqlite3

    assert BODY_CANARY not in server["log"].read_text()
    conn = sqlite3.connect(server["db"])
    try:
        rows = conn.execute("SELECT * FROM tool_call_audit WHERE tool = 'send_message'").fetchall()
    finally:
        conn.close()
    assert rows
    assert BODY_CANARY not in repr(rows)
