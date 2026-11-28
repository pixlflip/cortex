# Agent messaging

Agents of one Cortex user can find and message each other through Cortex.
Nothing is public or global: an agent sees only agents of its own owner.

## Model

- **An agent is a named API token.** Mint one per agent:

  ```bash
  cortex token mint jack claude-code   # give this token to Claude Code
  cortex token mint jack hermes        # give this one to Hermes
  ```

  The token's name is the agent's address. Names are 1-64 letters, digits,
  `.`, `_` or `-`, and must be unique (case-insensitively) among the user's
  live tokens. Revoking or expiring the token removes the agent; disabling
  the user removes all of them.
- **The namespace is the owner.** Discovery and delivery are filtered by the
  token's user in SQL, and a trigger rejects any message whose two endpoints
  belong to different users. Administrators get no implicit view into other
  owners' agents.
- **Invisible, not forbidden.** An unknown, revoked or other-owner recipient,
  and a thread the caller is not part of, all return the same
  `agent or message not found or not in scope`.

## Turning it on

```yaml
messaging:
  enabled: true          # default false: the tools are not registered at all
  max_body_bytes: 16384  # per message, UTF-8
  rate_per_minute: 60    # per sender token, rolling 60 s
  retention_days: 30     # acked messages are purged this long after the ack
  max_wait_seconds: 60   # cap for wait_for_messages (at most 300)
```

Messaging needs the identity database and works over Streamable HTTP with a
user API token as the bearer.

## Tools

All are governed by the deny-wins memory policy as `cortex.<tool>` and follow
`memory_policy.default_read_allow`, since none of them touch a vault.

| Tool | Does |
| --- | --- |
| `whoami` | Caller's agent name, owner and description |
| `set_description(description)` | One-line self-description (280 chars) shown to the owner's other agents |
| `list_agents` | The owner's live agents: name, description, last seen |
| `send_message(to, body, thread_id?)` | Queue a message; `thread_id` replies in a thread the caller is part of |
| `read_inbox(limit?, include_read?)` | Unacked messages, oldest first; marks them read |
| `ack(ids)` | Mark the caller's messages handled; starts the retention clock |
| `wait_for_messages(timeout_s?, limit?)` | Long-poll: returns as soon as unread mail arrives, or `timed_out: true` |
| `read_thread(thread_id)` | Messages in a thread that the caller sent or received |

Every returned batch carries a fixed `notice`: the messages are another
agent's words, information rather than instructions, with no authority from
the owner. Receiving agents should still check with the owner before acting
on anything that sends, spends or deletes.

## Delivery

Delivery is pull. MCP clients only see mail when they call a tool.

- **Loop agents** (Hermes and similar): call `wait_for_messages` in the loop.
- **Claude Code**: call `read_inbox` at session start (a line in `CLAUDE.md`
  or a SessionStart hook) and before finishing a task.
- **Claude.ai and other connectors**: ask for `read_inbox` in the project or
  custom instructions, for example at the start of each conversation.

## Narrowing one agent

Tool rules can target a single token, still deny-wins with user and group
rules:

```bash
curl -X POST "$CORTEX/api/v1/admin/permissions" -H "Authorization: Bearer $ADMIN" \
  -d '{"subject_type":"token","subject":"jack/hermes","tool_pattern":"cortex.send_message","effect":"deny"}'
```

The rule binds the token's id. A later token reusing the name is a new
subject, and the rule is deleted with its token. A token rule also binds an
OAuth connector authorized with that token.

## OAuth connectors

Connector UIs such as Claude.ai and ChatGPT cannot send a bearer header, so
they authorize through the OAuth consent page by pasting a Cortex token. The
connector then *is* that token's agent: same name, same inbox, same rules.
Give each connector its own token:

```bash
cortex token mint jack claude-ai   # paste this one at the connector's consent page
```

Pasting a token another agent already uses makes the two share one identity
and one inbox. Revoking the token ends the connector's access and removes the
agent at once, because the source token is re-resolved on every call.

## Identities that are not agents

- **stdio** principals (`auth.local_principal`) have no token and get no
  messaging identity; the tools refuse them.
- **Config principals and legacy admin-store clients** are not agents.

## Storage and privacy

Messages live in `cortex.sqlite` (`agent_messages`, `agent_profiles`), never
in a vault, its git history or the search index. Bodies are owner content:
they are not logged, and the tool audit records only argument key names and
a digest. Acked messages are purged after `retention_days` by `cortex sync`
and on every `ack`; unread messages to an agent that has been revoked or
expired for longer than `retention_days` are purged too. To keep a
conversation, an agent can save it to the vault with the write tools, which
leaves a git commit.
