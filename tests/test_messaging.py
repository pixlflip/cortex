"""Same-owner agent messaging: service, schema, identity and policy units."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cortex.config import ConfigError, CortexConfig, MessagingConfig, load_config
from cortex.db import Database
from cortex.memory_policy import MESSAGING_TOOLS, PermissionResolver, memory_tool_ids
from cortex.messaging import NOT_FOUND, NOTICE, Agent, AgentMessaging, MessagingError
from cortex.users import IdentityError, IdentityService


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def identity(tmp_path: Path) -> IdentityService:
    service = IdentityService(Database(tmp_path / "cortex.sqlite"))
    service.create_user("admin", password="pw", is_admin=True)
    service.create_user("alice", password="pw")
    service.create_user("bob", password="pw")
    return service


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def messaging(identity: IdentityService, clock: Clock) -> AgentMessaging:
    return AgentMessaging(identity.db, MessagingConfig(enabled=True), clock=clock)


def _agent(identity: IdentityService, svc: AgentMessaging, user: str, name: str) -> Agent:
    created = identity.mint_token(user, name)
    principal, _ = identity.resolve_api_token(created.token)
    assert principal.token_id == created.id and principal.agent_name == name
    return svc.agent_for(principal.token_id, principal.agent_name)


@pytest.fixture
def agents(identity, messaging):
    return SimpleNamespace(
        claude=_agent(identity, messaging, "alice", "claude-code"),
        hermes=_agent(identity, messaging, "alice", "hermes"),
        bob=_agent(identity, messaging, "bob", "bob-agent"),
        admin=_agent(identity, messaging, "admin", "admin-agent"),
    )


# -- identity ------------------------------------------------------------------


def test_only_live_api_tokens_are_agents(identity, messaging, clock):
    with pytest.raises(MessagingError, match="API token"):
        messaging.agent_for(None, None)
    created = identity.mint_token("alice", "laptop")
    # A token id without the direct-bearer agent name (OAuth delegation).
    with pytest.raises(MessagingError):
        messaging.agent_for(created.id, None)
    assert messaging.agent_for(created.id, "laptop").name == "laptop"
    identity.revoke_token("alice", "laptop")
    with pytest.raises(MessagingError):
        messaging.agent_for(created.id, "laptop")


def test_disabled_owner_and_expired_token_are_not_agents(identity, messaging, clock):
    expiring = identity.mint_token("alice", "short", expires_in=60)
    agent = messaging.agent_for(expiring.id, "short")
    clock.now += 3600
    with pytest.raises(MessagingError):
        messaging.agent_for(agent.token_id, agent.name)
    clock.now -= 3600
    kept = identity.mint_token("alice", "kept")
    identity.users.update(identity.get_user("alice")["id"], disabled=1)
    with pytest.raises(MessagingError):
        messaging.agent_for(kept.id, "kept")


def test_token_names_are_slugs_and_unique_among_live_tokens(identity):
    with pytest.raises(IdentityError, match="token name"):
        identity.mint_token("alice", "has space")
    with pytest.raises(IdentityError, match="token name"):
        identity.mint_token("alice", "-leading")
    identity.mint_token("alice", "hermes")
    with pytest.raises(IdentityError, match="already exists"):
        identity.mint_token("alice", "Hermes")
    # Another owner may reuse the name, and revoking frees it.
    identity.mint_token("bob", "hermes")
    identity.revoke_token("alice", "hermes")
    identity.mint_token("alice", "hermes")


def test_whoami_and_description(agents, messaging):
    assert messaging.whoami(agents.claude) == {
        "agent": "claude-code", "owner": "alice", "description": None,
    }
    assert messaging.set_description(agents.claude, "  codes   things ")["description"] == "codes things"
    assert messaging.whoami(agents.claude)["description"] == "codes things"
    assert messaging.set_description(agents.claude, "")["description"] is None
    with pytest.raises(MessagingError, match="280"):
        messaging.set_description(agents.claude, "x" * 281)


def test_list_agents_is_scoped_to_the_owner(identity, agents, messaging):
    identity.mint_token("alice", "retired")
    identity.revoke_token("alice", "retired")
    listed = messaging.list_agents(agents.claude)
    assert [a["agent"] for a in listed] == ["claude-code", "hermes"]
    assert [a["is_you"] for a in listed] == [True, False]
    assert [a["agent"] for a in messaging.list_agents(agents.bob)] == ["bob-agent"]
    # Administrators get no wider view.
    assert [a["agent"] for a in messaging.list_agents(agents.admin)] == ["admin-agent"]


# -- delivery --------------------------------------------------------------------


def test_send_read_ack_round_trip(agents, messaging, clock):
    sent = messaging.send(agents.claude, "Hermes", "build finished")
    assert sent["thread_id"] == sent["id"]
    assert messaging.pending_count(agents.hermes) == 1

    inbox = messaging.inbox(agents.hermes)
    assert inbox["notice"] == NOTICE
    [message] = inbox["messages"]
    assert message["from_agent"] == "claude-code"
    assert message["to_agent"] == "hermes"
    assert message["body"] == "build finished"
    assert message["read"] is False  # as delivered; now marked read
    assert messaging.pending_count(agents.hermes) == 0
    assert messaging.inbox(agents.hermes)["messages"] == []
    assert len(messaging.inbox(agents.hermes, include_read=True)["messages"]) == 1

    # Only the recipient can ack; unknown and foreign ids are ignored.
    assert messaging.ack(agents.claude, [sent["id"]]) == {"acked": []}
    assert messaging.ack(agents.hermes, [sent["id"], 99999]) == {"acked": [sent["id"]]}
    assert messaging.ack(agents.hermes, []) == {"acked": []}
    assert messaging.inbox(agents.hermes, include_read=True)["messages"] == []

    # The sender still sees its thread until retention purges it.
    thread = messaging.thread(agents.claude, sent["thread_id"])
    assert thread["notice"] == NOTICE and thread["messages"][0]["acked"] is True
    clock.now += 31 * 86400
    assert messaging.purge_expired() == 1
    with pytest.raises(MessagingError, match=NOT_FOUND):
        messaging.thread(agents.claude, sent["thread_id"])


def test_other_owner_and_unknown_recipients_look_identical(identity, agents, messaging):
    errors = []
    for target in ("bob-agent", "nobody", "admin-agent"):
        with pytest.raises(MessagingError) as exc:
            messaging.send(agents.claude, target, "hello")
        errors.append(str(exc.value))
    assert errors == [NOT_FOUND] * 3
    identity.revoke_token("alice", "hermes")
    with pytest.raises(MessagingError, match=NOT_FOUND):
        messaging.send(agents.claude, "hermes", "hello")
    assert messaging.inbox(agents.bob)["messages"] == []


def test_replies_stay_in_thread_and_threads_are_private(identity, agents, messaging):
    third = _agent(identity, messaging, "alice", "third")
    first = messaging.send(agents.claude, "hermes", "question")
    reply = messaging.send(agents.hermes, "claude-code", "answer", first["thread_id"])
    assert reply["thread_id"] == first["thread_id"]
    # hermes brings a third agent into the same thread.
    messaging.send(agents.hermes, "third", "fyi", first["thread_id"])

    bodies = [m["body"] for m in messaging.thread(agents.claude, first["thread_id"])["messages"]]
    assert bodies == ["question", "answer"]  # the hermes->third message stays hidden
    assert [m["body"] for m in messaging.thread(third, first["thread_id"])["messages"]] == ["fyi"]

    # Non-parties cannot read or post into a thread, and get NOT_FOUND.
    for intruder in (agents.bob, agents.admin):
        with pytest.raises(MessagingError, match=NOT_FOUND):
            messaging.thread(intruder, first["thread_id"])
    with pytest.raises(MessagingError, match=NOT_FOUND):
        messaging.send(third, "claude-code", "x", 424242)


def test_body_and_rate_limits(identity, messaging, clock):
    svc = AgentMessaging(
        identity.db, MessagingConfig(enabled=True, max_body_bytes=8, rate_per_minute=2), clock=clock
    )
    a = _agent(identity, svc, "alice", "a")
    _agent(identity, svc, "alice", "b")
    with pytest.raises(MessagingError, match="empty"):
        svc.send(a, "b", "   ")
    with pytest.raises(MessagingError, match="limit is 8"):
        svc.send(a, "b", "é" * 5)  # 10 bytes
    svc.send(a, "b", "one")
    svc.send(a, "b", "two")
    with pytest.raises(MessagingError, match="rate limit"):
        svc.send(a, "b", "three")
    clock.now += 61
    svc.send(a, "b", "three")


def test_inbox_limits_and_ack_batch(agents, messaging):
    for i in range(3):
        messaging.send(agents.claude, "hermes", f"m{i}")
    assert [m["body"] for m in messaging.inbox(agents.hermes, limit=2)["messages"]] == ["m0", "m1"]
    assert [m["body"] for m in messaging.inbox(agents.hermes, limit=0)["messages"]] == ["m2"]
    with pytest.raises(MessagingError, match="at most 100"):
        messaging.ack(agents.hermes, list(range(101)))


def test_messages_to_long_dead_agents_are_purged(identity, agents, messaging, clock):
    messaging.send(agents.claude, "hermes", "never read")
    identity.revoke_token("alice", "hermes")
    assert messaging.purge_expired() == 0  # within retention: kept
    clock.now += 31 * 86400
    assert messaging.purge_expired() == 1


# -- schema --------------------------------------------------------------------


def test_sql_rejects_cross_owner_rows(identity, agents):
    with pytest.raises(sqlite3.IntegrityError, match="share one owner"):
        with identity.db.transaction() as conn:
            conn.execute(
                "INSERT INTO agent_messages (user_id, from_token, to_token, body, created_at) "
                "VALUES (?, ?, ?, 'x', 0)",
                (agents.claude.user_id, agents.claude.token_id, agents.bob.token_id),
            )


def test_token_rules_survive_migration_and_die_with_their_token(identity, agents):
    rule = identity.tool_permissions.set(
        subject_type="token", subject_id=agents.hermes.token_id,
        tool_pattern="cortex.send_message", effect="deny",
    )
    assert rule["subject_type"] == "token"
    with pytest.raises(ValueError):
        identity.tool_permissions.set(
            subject_type="robot", subject_id=1, tool_pattern="cortex.*", effect="deny"
        )
    identity.tokens.delete(agents.hermes.token_id)
    assert identity.tool_permissions.list() == []


# -- policy ----------------------------------------------------------------------


def test_messaging_tools_follow_the_switch_and_token_rules(identity, agents):
    off = CortexConfig()
    on = CortexConfig(messaging=MessagingConfig(enabled=True))
    assert not set(memory_tool_ids(off)) & MESSAGING_TOOLS
    assert MESSAGING_TOOLS <= set(memory_tool_ids(on))

    hermes, _ = identity.resolve_api_token(identity.mint_token("alice", "hermes-2").token)
    claude = identity.principal_for_username("alice")
    assert PermissionResolver(off, identity).allowed(hermes, "cortex.send_message") is False
    resolver = PermissionResolver(on, identity)
    assert resolver.allowed(hermes, "cortex.send_message") is True

    identity.tool_permissions.set(
        subject_type="token", subject_id=hermes.token_id,
        tool_pattern="cortex.send_*", effect="deny",
    )
    assert resolver.allowed(hermes, "cortex.send_message") is False
    assert resolver.allowed(hermes, "cortex.read_inbox") is True
    assert resolver.allowed(claude, "cortex.send_message") is True  # other agents unaffected

    # Deny wins: a token allow cannot override a user deny.
    identity.tool_permissions.set(
        subject_type="user", subject_id=identity.get_user("alice")["id"],
        tool_pattern="cortex.read_inbox", effect="deny",
    )
    identity.tool_permissions.set(
        subject_type="token", subject_id=hermes.token_id,
        tool_pattern="cortex.read_inbox", effect="allow",
    )
    assert resolver.allowed(hermes, "cortex.read_inbox") is False


# -- config ----------------------------------------------------------------------


def _load(tmp_path: Path, block: str):
    (tmp_path / "vault").mkdir(exist_ok=True)
    cfg = tmp_path / "cortex.yaml"
    cfg.write_text("vault:\n  path: ./vault\nadmin:\n  enabled: false\n" + block)
    return load_config(cfg)


def test_messaging_config(tmp_path: Path):
    assert _load(tmp_path, "").messaging == MessagingConfig()
    cfg = _load(tmp_path, "messaging:\n  enabled: true\n  rate_per_minute: 5\n")
    assert cfg.messaging.enabled and cfg.messaging.rate_per_minute == 5
    for bad in (
        "messaging: [1]\n",
        "messaging:\n  enabled: 'yes'\n",
        "messaging:\n  max_body_bytes: 0\n",
        "messaging:\n  max_wait_seconds: 301\n",
    ):
        with pytest.raises(ConfigError):
            _load(tmp_path, bad)


def test_audit_never_holds_message_values(identity, agents):
    from cortex.memory_policy import _audit_argument_shape

    secret = "message-body-canary-3c9a"
    digest, summary, _ = _audit_argument_shape({"to": "hermes", "body": secret, "thread_id": 7})
    assert secret not in summary and "hermes" not in summary
    assert json.loads(summary)["keys"] == ["body", "thread_id", "to"]
