"""Configuration loading for Cortex.

Config is split in two on purpose:

* The **config file** (``cortex.yaml``) is public-safe. It contains structure —
  vault path, principals, scopes, which adapters/providers are active — but no
  secrets.
* **Secrets** (bearer tokens, API keys) are supplied via environment variables.
  A principal's token is referenced by ``token_env: CORTEX_TOKEN_<NAME>``; the
  server reads the actual value from the environment at startup.

This keeps a committed config (and a built image) free of credentials, which is
a hard requirement from the architecture's safety model.

Any string value in the YAML may use ``${ENV_VAR}`` interpolation, resolved
against the process environment at load time.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .scopes import Scope

_ENV_PATTERN = re.compile(r"\$\{([A-Z0-9_]+)\}")


class ConfigError(Exception):
    """Raised when the configuration is missing or invalid."""


def _interpolate(value: Any) -> Any:
    """Recursively replace ``${ENV_VAR}`` references with environment values."""
    if isinstance(value, str):

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ConfigError(f"config references undefined env var ${{{name}}}")
            return os.environ[name]

        return _ENV_PATTERN.sub(repl, value)
    if isinstance(value, dict):
        return {k: _interpolate(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate(v) for v in value]
    return value


@dataclass
class GitConfig:
    enabled: bool = True
    actor_name: str = "cortex"
    actor_email: str = "cortex@localhost"


@dataclass
class VaultConfig:
    # Deprecated migration input. Never registered or served as a live vault.
    path: Path = Path("./vault")
    git: GitConfig = field(default_factory=GitConfig)


@dataclass
class SyncConfig:
    # Default is local-only: the vault is just a folder + git audit, and the
    # user brings their own sync if they want one. Opt-in adapters layer on top.
    adapter: str = "none"  # none | git | nextcloud | s3
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class VaultsConfig:
    """Per-user (multi-)vault registry settings (v2 design §5, B1).

    Public-safe: paths only, no secrets. Only named account directories are
    registered. Legacy vault.path is migration input, never a live default.

    * ``root`` — where per-user vault directories live (``root/<username>/``),
      each its own Obsidian vault + git repo.
    * ``index_dir`` — where the per-user search-index SQLite caches live
      (``index_dir/<username>.index.sqlite``). Kept OUTSIDE the vaults so an
      index is never committed or synced. Legacy index.path is not used for
      live account indexes.
    * ``template_dir`` — optional skeleton copied into a freshly provisioned
      vault (welcome note, folder structure). Unset ⇒ a single welcome note.
    * ``archive_dir`` — where ``cortex vault archive`` MOVES a vault to
      (``archive_dir/<username>-<timestamp>/``). Deletes are off by default;
      archiving preserves the git history rather than destroying it.
    * ``auto_provision`` — provision a user's vault automatically on user
      creation. When false, run ``cortex vault provision <user>`` explicitly.
    * ``sync`` — the default sync adapter inherited by account vaults.
    * ``sync_overrides`` — optional username-to-sync mappings for vaults that
      do not use the per-user default.
    """

    root: Path = Path("./data/vaults")
    index_dir: Path = Path("./data/indexes")
    template_dir: Path | None = None
    archive_dir: Path = Path("./data/archive")
    auto_provision: bool = True
    sync: SyncConfig = field(default_factory=SyncConfig)
    sync_overrides: dict[str, SyncConfig] = field(default_factory=dict)


@dataclass
class Principal:
    """A named identity that may be granted scoped access to the vault."""

    name: str
    scopes: list[Scope] = field(default_factory=list)
    # Name of the env var holding this principal's bearer token (HTTP transport).
    token_env: str | None = None
    # Resolved token value (populated at load; never written back to disk).
    token: str | None = None
    # Unset (None) preserves the standalone read-scope fallback. An explicit
    # empty list denies writes; a resolved vault grant NEVER uses the fallback.
    write_scopes: list[Scope] | None = None
    # Present only when this principal came from a user API token. These
    # globs narrow every vault grant the user already holds; ``None`` means a
    # session/static credential with no token-level narrowing.
    token_scopes: list[str] | None = None
    # ``api_tokens.id`` of the user API token this principal was resolved
    # from (directly, or as the source credential behind an OAuth grant).
    # Token-subject tool policy applies to it. None for every other source.
    token_id: int | None = None
    # Agent address for messaging: the token's name, set when the principal
    # came from a user API token, directly or as the source credential of an
    # OAuth grant. Config, legacy and stdio principals carry None and get no
    # agent identity.
    agent_name: str | None = None


@dataclass
class AuthConfig:
    enabled: bool = True
    # Principal used for local stdio connections, which carry no bearer token.
    # Must be the name of a defined principal, or None to deny stdio.
    local_principal: str | None = None
    # Run a full OAuth 2.1 authorization server (http transport) so one-click
    # connector UIs (Claude.ai / ChatGPT / Grok) can authorize. When false,
    # http is a bearer-only resource server.
    oauth_enabled: bool = False


@dataclass
class AdminConfig:
    enabled: bool = True
    # Local JSON state containing the generated admin password hash, roles, and
    # hashed AI-client tokens. Relative paths resolve next to cortex.yaml.
    path: Path = Path("./cortex.admin.json")


@dataclass
class DatabaseConfig:
    # SQLite identity/memory-policy database: users, groups,
    # sessions, API tokens, tool permissions, tool-call
    # audit. Holds salted hashes only — never plaintext secrets, never note
    # content. Historical upstream records remain inert for rollback.
    # Relative paths resolve next to cortex.yaml. Never commit this.
    path: Path = Path("./data/cortex.sqlite")


@dataclass
class IndexConfig:
    enabled: bool = True
    # SQLite FTS5 ranked-search cache, derived from the vault. Relative paths
    # resolve next to cortex.yaml. Never commit this — it's a rebuildable cache.
    path: Path = Path("./cortex.index.sqlite")
    chunk_chars: int = 1500
    overlap: int = 150


SEARCH_MODES = ("auto", "lexical", "hybrid")


@dataclass
class SemanticSearchConfig:
    """Optional local embedding index (docs/local-semantic-search.md).

    Off by default. ``base_url`` must be loopback unless ``allow_remote`` is
    set, because indexing sends note chunks to the embedding endpoint.
    """

    enabled: bool = False
    provider: str = "openai-compatible"
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = ""
    api_key_env: str | None = None
    api_key: str | None = None
    allow_remote: bool = False
    dimensions: int | None = None
    timeout_seconds: float = 30.0
    batch_size: int = 32
    rrf_k: int = 60
    lexical_weight: float = 1.0
    semantic_weight: float = 1.0
    max_candidates: int = 200


@dataclass
class SearchConfig:
    # Retrieval mode used when a tool/API call does not name one: "auto" uses
    # hybrid when a healthy semantic index exists and lexical otherwise.
    default_mode: str = "auto"
    semantic: SemanticSearchConfig = field(default_factory=SemanticSearchConfig)


@dataclass
class ServerConfig:
    transport: str = "stdio"  # stdio | http
    host: str = "127.0.0.1"
    port: int = 8765
    path: str = "/mcp"  # Streamable HTTP endpoint path
    # Externally-visible base URL (https://...), used as the OAuth issuer /
    # resource identifier. Defaults to http://host:port when unset.
    public_url: str | None = None
    # Host/Origin allowlists for DNS-rebinding protection. Empty => allow all
    # (fine behind a trusted reverse proxy; set these for direct exposure).
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_origins: list[str] = field(default_factory=list)
    # Structured per-request access logging for the /api/v1 surface (#30
    # direction): one log record per request — method, path, principal,
    # status, latency. Never bodies, never tokens, never note content.
    # Off by default; a single boolean check when disabled.
    request_log: bool = False


@dataclass
class LLMConfig:
    provider: str = "none"  # openrouter | openai | anthropic | ollama | none
    model: str = ""
    api_key_env: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class JanitorConfig:
    enabled: bool = False  # dark by default
    dry_run: bool = True  # report-only before write mode
    interval_seconds: int = 3600
    allowed_paths: list[str] = field(default_factory=list)
    forbidden_paths: list[str] = field(default_factory=list)


@dataclass
class LdapAttributeMap:
    """Directory attribute → Cortex user-field mapping. Defaults suit a
    generic OpenLDAP tree; Active Directory typically wants
    ``username: sAMAccountName`` and ``display_name: displayName``."""

    username: str = "uid"
    display_name: str = "cn"
    email: str = "mail"


@dataclass
class LdapConfig:
    """LDAP / Active Directory integration (A5, design §3.2/§7.4/§9.2).

    Public-safe by construction: the service-account bind password is
    referenced by env-var *name* (``bind_password_env``) and resolved from
    the environment at load time — the secret never appears in the file.
    The whole feature is off unless an ``ldap:`` block exists in cortex.yaml
    (``CortexConfig.ldap`` stays ``None``).
    """

    # ldap://host[:port] or ldaps://host[:port]
    server_uri: str = ""
    # Upgrade a plain ldap:// connection to TLS before any bind (STARTTLS).
    starttls: bool = False
    # Explicit opt-out of the TLS requirement (labs/dev only): binds carry
    # user passwords, so ldaps:// or starttls is mandatory unless this is set.
    allow_insecure: bool = False
    # Service account used for search-then-bind and for `cortex ldap sync`.
    bind_dn: str = ""
    # Name of the env var holding the service-account password (never the
    # secret itself — §7 safety model).
    bind_password_env: str = ""
    # Resolved at load; never written back to disk.
    bind_password: str | None = None
    # Where users live and how a login name finds exactly one entry.
    # ``{username}`` is substituted with the RFC 4515-escaped login name.
    user_base_dn: str = ""
    user_filter: str = "(uid={username})"
    attributes: LdapAttributeMap = field(default_factory=LdapAttributeMap)
    # Where groups live; group_filter selects group entries, and membership
    # is one level deep: (&(<group_filter>)(<group_member_attr>=<user DN>)).
    group_base_dn: str = ""
    group_filter: str = "(objectClass=groupOfNames)"
    group_member_attr: str = "member"
    # LDAP group (DN, or its name attribute) → Cortex group name. Only
    # mapped groups are reconciled; unmapped directory groups are ignored
    # and local-only Cortex groups are never touched.
    group_mappings: dict[str, str] = field(default_factory=dict)
    # Create a Cortex user row (auth_source=ldap, no password material) on
    # first successful directory login. When false, only users pre-created
    # by `cortex ldap sync` can log in.
    jit_provisioning: bool = True


@dataclass
class WritesConfig:
    # Single global switch for the mutating MCP tools (write_note, patch_note,
    # append_note, update_frontmatter, delete_note). Default false: Cortex is a
    # public "anyone can spin one up" project, so destructive-by-default would
    # be a footgun. Flip on in your own cortex.yaml once you're ready — every
    # mutation is still a single git commit (via GitAudit), so it's always
    # revertible with ordinary `git revert`.
    enabled: bool = False


@dataclass
class MessagingConfig:
    # Same-owner agent messaging (docs/agent-messaging.md). Default false, like
    # writes.enabled: with it off the messaging tools are never registered.
    enabled: bool = False
    # Largest accepted message body, in UTF-8 bytes.
    max_body_bytes: int = 16384
    # Messages one sender token may send in any rolling 60 seconds.
    rate_per_minute: int = 60
    # Acked messages are purged this many days after the ack.
    retention_days: int = 30
    # Upper bound for one wait_for_messages long-poll.
    max_wait_seconds: int = 60


@dataclass
class MemoryPolicyConfig:
    """Always-on memory tool policy. There is no authorization-off switch."""

    audit_retention_days: int = 90
    # Existing DB-user defaults; static principals retain scoped memory access.
    default_read_allow: bool = True
    default_write_allow: bool = False


@dataclass
class CortexConfig:
    vault: VaultConfig = field(default_factory=VaultConfig)
    sync: SyncConfig = field(default_factory=SyncConfig)
    vaults: VaultsConfig = field(default_factory=VaultsConfig)
    principals: list[Principal] = field(default_factory=list)
    auth: AuthConfig = field(default_factory=AuthConfig)
    admin: AdminConfig = field(default_factory=AdminConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    index: IndexConfig = field(default_factory=IndexConfig)
    search: SearchConfig = field(default_factory=SearchConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    janitor: JanitorConfig = field(default_factory=JanitorConfig)
    writes: WritesConfig = field(default_factory=WritesConfig)
    messaging: MessagingConfig = field(default_factory=MessagingConfig)
    memory_policy: MemoryPolicyConfig = field(default_factory=MemoryPolicyConfig)
    # None ⇒ LDAP integration fully off (the default).
    ldap: LdapConfig | None = None

    def principal(self, name: str) -> Principal | None:
        for p in self.principals:
            if p.name == name:
                return p
        return None


def _build_search(raw: Any) -> SearchConfig:
    from .embeddings import PROVIDERS, is_loopback_url

    raw = raw or {}
    if not isinstance(raw, dict):
        raise ConfigError("search must be a mapping")
    mode = raw.get("default_mode", "auto")
    if mode not in SEARCH_MODES:
        raise ConfigError(f"search.default_mode must be one of {', '.join(SEARCH_MODES)}")
    sem = raw.get("semantic", {}) or {}
    if not isinstance(sem, dict):
        raise ConfigError("search.semantic must be a mapping")
    defaults = SemanticSearchConfig()

    def number(key: str, cast: type, minimum: float) -> Any:
        value = sem.get(key, getattr(defaults, key))
        if isinstance(value, bool):
            raise ConfigError(f"search.semantic.{key} must be a number")
        try:
            value = cast(value)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"search.semantic.{key} must be a number") from exc
        if value < minimum:
            raise ConfigError(f"search.semantic.{key} must be at least {minimum}")
        return value

    dimensions = sem.get("dimensions")
    if dimensions is not None:
        if isinstance(dimensions, bool) or not isinstance(dimensions, int) or dimensions < 1:
            raise ConfigError("search.semantic.dimensions must be a positive integer")
    api_key_env = sem.get("api_key_env")
    cfg = SemanticSearchConfig(
        enabled=bool(sem.get("enabled", False)),
        provider=str(sem.get("provider", defaults.provider)),
        base_url=str(sem.get("base_url", defaults.base_url)),
        model=str(sem.get("model", "") or ""),
        api_key_env=api_key_env,
        api_key=os.environ.get(api_key_env) if api_key_env else None,
        allow_remote=bool(sem.get("allow_remote", False)),
        dimensions=dimensions,
        timeout_seconds=number("timeout_seconds", float, 1),
        batch_size=number("batch_size", int, 1),
        rrf_k=number("rrf_k", int, 1),
        lexical_weight=number("lexical_weight", float, 0),
        semantic_weight=number("semantic_weight", float, 0),
        max_candidates=number("max_candidates", int, 1),
    )
    if cfg.enabled:
        if cfg.provider not in PROVIDERS:
            raise ConfigError(f"search.semantic.provider must be one of {', '.join(PROVIDERS)}")
        if not cfg.model:
            raise ConfigError("search.semantic.model is required when semantic search is enabled")
        scheme = cfg.base_url.split(":", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ConfigError("search.semantic.base_url must be an http(s) URL")
        if not is_loopback_url(cfg.base_url) and not cfg.allow_remote:
            raise ConfigError(
                "search.semantic.base_url is not a loopback address; indexing would send "
                "note text to it. Set search.semantic.allow_remote: true to acknowledge."
            )
    if mode == "hybrid" and not cfg.enabled:
        raise ConfigError("search.default_mode: hybrid requires search.semantic.enabled")
    return SearchConfig(default_mode=mode, semantic=cfg)


def _build(raw: dict[str, Any], base_dir: Path) -> CortexConfig:
    vault_raw = raw.get("vault", {}) or {}
    vault_path = Path(vault_raw.get("path", "./vault"))
    if not vault_path.is_absolute():
        vault_path = (base_dir / vault_path).resolve()
    git_raw = vault_raw.get("git", {}) or {}
    vault = VaultConfig(
        path=vault_path,
        git=GitConfig(
            enabled=git_raw.get("enabled", True),
            actor_name=git_raw.get("actor_name", "cortex"),
            actor_email=git_raw.get("actor_email", "cortex@localhost"),
        ),
    )

    sync_raw = raw.get("sync", {}) or {}
    sync = SyncConfig(
        adapter=sync_raw.get("adapter", "none"),
        options=sync_raw.get("options", {}) or {},
    )

    def _resolve_dir(value: Any, default: str) -> Path:
        p = Path(value if value is not None else default)
        return p if p.is_absolute() else (base_dir / p).resolve()

    vaults_raw = raw.get("vaults", {}) or {}
    if not isinstance(vaults_raw, dict):
        raise ConfigError("'vaults' must be a mapping")
    template_raw = vaults_raw.get("template_dir")
    vaults_sync_raw = vaults_raw.get("sync", {}) or {}
    if not isinstance(vaults_sync_raw, dict):
        raise ConfigError("vaults.sync must be a mapping")
    overrides_raw = vaults_raw.get("sync_overrides", {}) or {}
    if not isinstance(overrides_raw, dict):
        raise ConfigError("vaults.sync_overrides must be a mapping")
    sync_overrides: dict[str, SyncConfig] = {}
    for vault_id, override in overrides_raw.items():
        if not isinstance(vault_id, str) or not isinstance(override, dict):
            raise ConfigError("vaults.sync_overrides must map vault names to mappings")
        options = override.get("options", {}) or {}
        if not isinstance(options, dict):
            raise ConfigError(
                f"vaults.sync_overrides.{vault_id}.options must be a mapping"
            )
        sync_overrides[vault_id] = SyncConfig(
            adapter=override.get("adapter", "none"), options=options
        )
    vaults = VaultsConfig(
        root=_resolve_dir(vaults_raw.get("root"), "./data/vaults"),
        index_dir=_resolve_dir(vaults_raw.get("index_dir"), "./data/indexes"),
        template_dir=(_resolve_dir(template_raw, "") if template_raw else None),
        archive_dir=_resolve_dir(vaults_raw.get("archive_dir"), "./data/archive"),
        auto_provision=bool(vaults_raw.get("auto_provision", True)),
        sync=SyncConfig(
            adapter=vaults_sync_raw.get("adapter", "none"),
            options=vaults_sync_raw.get("options", {}) or {},
        ),
        sync_overrides=sync_overrides,
    )

    principals: list[Principal] = []
    for p_raw in raw.get("principals", []) or []:
        name = p_raw.get("name")
        if not name:
            raise ConfigError("each principal requires a 'name'")
        token_env = p_raw.get("token_env")
        token = None
        if token_env:
            token = os.environ.get(token_env)
            if not token:
                raise ConfigError(
                    f"principal '{name}' references token_env '{token_env}' "
                    "but that env var is unset"
                )
        principals.append(
            Principal(
                name=name,
                scopes=list(p_raw.get("scopes", []) or []),
                token_env=token_env,
                token=token,
                write_scopes=(list(p_raw["write_scopes"])
                              if p_raw.get("write_scopes") is not None else None),
            )
        )

    auth_raw = raw.get("auth", {}) or {}
    auth = AuthConfig(
        enabled=auth_raw.get("enabled", True),
        local_principal=auth_raw.get("local_principal"),
        oauth_enabled=auth_raw.get("oauth_enabled", False),
    )

    admin_raw = raw.get("admin", {}) or {}
    admin_path = Path(admin_raw.get("path", "./cortex.admin.json"))
    if not admin_path.is_absolute():
        admin_path = (base_dir / admin_path).resolve()
    admin = AdminConfig(
        enabled=admin_raw.get("enabled", True),
        path=admin_path,
    )

    database_raw = raw.get("database", {}) or {}
    database_path = Path(database_raw.get("path", "./data/cortex.sqlite"))
    if not database_path.is_absolute():
        database_path = (base_dir / database_path).resolve()
    database = DatabaseConfig(path=database_path)

    index_raw = raw.get("index", {}) or {}
    index_path = Path(index_raw.get("path", "./cortex.index.sqlite"))
    if not index_path.is_absolute():
        index_path = (base_dir / index_path).resolve()
    index = IndexConfig(
        enabled=index_raw.get("enabled", True),
        path=index_path,
        chunk_chars=int(index_raw.get("chunk_chars", 1500)),
        overlap=int(index_raw.get("overlap", 150)),
    )

    search = _build_search(raw.get("search"))

    server_raw = raw.get("server", {}) or {}
    server = ServerConfig(
        transport=server_raw.get("transport", "stdio"),
        host=server_raw.get("host", "127.0.0.1"),
        port=int(server_raw.get("port", 8765)),
        path=server_raw.get("path", "/mcp"),
        public_url=server_raw.get("public_url"),
        allowed_hosts=list(server_raw.get("allowed_hosts", []) or []),
        allowed_origins=list(server_raw.get("allowed_origins", []) or []),
        request_log=bool(server_raw.get("request_log", False)),
    )

    llm_raw = raw.get("llm", {}) or {}
    api_key_env = llm_raw.get("api_key_env")
    api_key = os.environ.get(api_key_env) if api_key_env else None
    llm = LLMConfig(
        provider=llm_raw.get("provider", "none"),
        model=llm_raw.get("model", ""),
        api_key_env=api_key_env,
        api_key=api_key,
        base_url=llm_raw.get("base_url"),
        options=llm_raw.get("options", {}) or {},
    )

    jan_raw = raw.get("janitor", {}) or {}
    janitor = JanitorConfig(
        enabled=jan_raw.get("enabled", False),
        dry_run=jan_raw.get("dry_run", True),
        interval_seconds=int(jan_raw.get("interval_seconds", 3600)),
        allowed_paths=list(jan_raw.get("allowed_paths", []) or []),
        forbidden_paths=list(jan_raw.get("forbidden_paths", []) or []),
    )

    writes_raw = raw.get("writes", {}) or {}
    writes = WritesConfig(
        enabled=writes_raw.get("enabled", False),
    )

    messaging = _build_messaging(raw.get("messaging"))

    # Migration compatibility ONLY for these existing policy values. Retired
    # transport/enabled settings cannot construct or reactivate any broker.
    legacy_policy = raw.get("gateway", {}) or {}
    policy_raw = raw.get("memory_policy", {}) or {}
    if not isinstance(legacy_policy, dict) or not isinstance(policy_raw, dict):
        raise ConfigError("memory_policy and legacy gateway must be mappings")
    policy_values: dict[str, Any] = {}
    for key, default in (
        ("default_read_allow", True),
        ("default_write_allow", False),
        ("audit_retention_days", 90),
    ):
        value = policy_raw.get(key, legacy_policy.get(key, default))
        if key != "audit_retention_days" and not isinstance(value, bool):
            raise ConfigError(f"memory_policy.{key} must be a boolean")
        if key == "audit_retention_days" and (
            type(value) is not int or value < 1
        ):
            raise ConfigError("memory_policy.audit_retention_days must be a positive integer")
        policy_values[key] = value
    memory_policy = MemoryPolicyConfig(**policy_values)

    ldap = _build_ldap(raw.get("ldap"))

    cfg = CortexConfig(
        vault=vault,
        sync=sync,
        vaults=vaults,
        principals=principals,
        auth=auth,
        admin=admin,
        database=database,
        index=index,
        search=search,
        server=server,
        llm=llm,
        janitor=janitor,
        writes=writes,
        messaging=messaging,
        memory_policy=memory_policy,
        ldap=ldap,
    )
    _validate(cfg)
    return cfg


def _build_messaging(raw: Any) -> MessagingConfig:
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ConfigError("messaging must be a mapping")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("messaging.enabled must be a boolean")
    values: dict[str, int] = {}
    defaults = MessagingConfig()
    for key in ("max_body_bytes", "rate_per_minute", "retention_days", "max_wait_seconds"):
        value = raw.get(key, getattr(defaults, key))
        if type(value) is not int or value < 1:
            raise ConfigError(f"messaging.{key} must be a positive integer")
        values[key] = value
    if values["max_wait_seconds"] > 300:
        raise ConfigError("messaging.max_wait_seconds must be at most 300")
    return MessagingConfig(enabled=enabled, **values)


def _build_ldap(ldap_raw: Any) -> LdapConfig | None:
    """Build + validate the optional ``ldap:`` block. Absent ⇒ None (the
    integration is inert). Present ⇒ every structural requirement is checked
    here so a misconfiguration fails at startup, not at first login."""
    if ldap_raw is None:
        return None
    if not isinstance(ldap_raw, dict):
        raise ConfigError("'ldap' must be a mapping")

    attrs_raw = ldap_raw.get("attributes", {}) or {}
    if not isinstance(attrs_raw, dict):
        raise ConfigError("ldap.attributes must be a mapping")
    attributes = LdapAttributeMap(
        username=str(attrs_raw.get("username", "uid")),
        display_name=str(attrs_raw.get("display_name", "cn")),
        email=str(attrs_raw.get("email", "mail")),
    )

    mappings_raw = ldap_raw.get("group_mappings", {}) or {}
    if not isinstance(mappings_raw, dict):
        raise ConfigError(
            "ldap.group_mappings must be a mapping of "
            "LDAP group (DN or name) -> Cortex group name"
        )
    group_mappings: dict[str, str] = {}
    for ldap_group, cortex_group in mappings_raw.items():
        if not str(ldap_group).strip() or not str(cortex_group or "").strip():
            raise ConfigError(
                "ldap.group_mappings entries need a non-empty LDAP group "
                "and a non-empty Cortex group name"
            )
        group_mappings[str(ldap_group).strip()] = str(cortex_group).strip()

    bind_password_env = ldap_raw.get("bind_password_env") or ""
    if not bind_password_env:
        raise ConfigError(
            "ldap.bind_password_env is required: the service-account password "
            "is supplied via an environment variable, never in the config file"
        )
    bind_password = os.environ.get(bind_password_env)
    if not bind_password:
        raise ConfigError(
            f"ldap.bind_password_env references '{bind_password_env}' "
            "but that env var is unset"
        )

    ldap_cfg = LdapConfig(
        server_uri=str(ldap_raw.get("server_uri", "") or ""),
        starttls=bool(ldap_raw.get("starttls", False)),
        allow_insecure=bool(ldap_raw.get("allow_insecure", False)),
        bind_dn=str(ldap_raw.get("bind_dn", "") or ""),
        bind_password_env=bind_password_env,
        bind_password=bind_password,
        user_base_dn=str(ldap_raw.get("user_base_dn", "") or ""),
        user_filter=str(ldap_raw.get("user_filter", "(uid={username})")),
        attributes=attributes,
        group_base_dn=str(ldap_raw.get("group_base_dn", "") or ""),
        group_filter=str(ldap_raw.get("group_filter", "(objectClass=groupOfNames)")),
        group_member_attr=str(ldap_raw.get("group_member_attr", "member")),
        group_mappings=group_mappings,
        jit_provisioning=bool(ldap_raw.get("jit_provisioning", True)),
    )

    if not ldap_cfg.server_uri:
        raise ConfigError("ldap.server_uri is required")
    if not ldap_cfg.server_uri.startswith(("ldap://", "ldaps://")):
        raise ConfigError(
            f"ldap.server_uri must start with ldap:// or ldaps://: "
            f"{ldap_cfg.server_uri!r}"
        )
    is_ldaps = ldap_cfg.server_uri.startswith("ldaps://")
    if is_ldaps and ldap_cfg.starttls:
        raise ConfigError("ldap.starttls does not apply to an ldaps:// URI")
    if not is_ldaps and not ldap_cfg.starttls and not ldap_cfg.allow_insecure:
        raise ConfigError(
            "ldap binds carry user passwords: use ldaps:// or starttls: true "
            "(or set allow_insecure: true for a lab setup, at your own risk)"
        )
    if not ldap_cfg.bind_dn:
        raise ConfigError("ldap.bind_dn (service account) is required")
    if not ldap_cfg.user_base_dn:
        raise ConfigError("ldap.user_base_dn is required")
    if "{username}" not in ldap_cfg.user_filter:
        raise ConfigError(
            "ldap.user_filter must contain the {username} placeholder, "
            "e.g. (sAMAccountName={username})"
        )
    if not ldap_cfg.user_filter.startswith("("):
        raise ConfigError("ldap.user_filter must be a parenthesized LDAP filter")
    if group_mappings and not ldap_cfg.group_base_dn:
        raise ConfigError("ldap.group_mappings requires ldap.group_base_dn")
    if ldap_cfg.group_base_dn and not ldap_cfg.group_filter.startswith("("):
        raise ConfigError("ldap.group_filter must be a parenthesized LDAP filter")
    return ldap_cfg


def _validate(cfg: CortexConfig) -> None:
    for p in cfg.principals:
        # Reserved subject namespaces (kept in sync with cortex.auth): a
        # config principal may not squat on another identity source's prefix.
        if p.name.startswith("client:"):
            raise ConfigError(
                f"principal name {p.name!r} is invalid: the 'client:' prefix is "
                "reserved for admin-store AI clients"
            )
        if p.name.startswith("user:"):
            raise ConfigError(
                f"principal name {p.name!r} is invalid: the 'user:' prefix is "
                "reserved for database user accounts"
            )
    if cfg.auth.local_principal and cfg.principal(cfg.auth.local_principal) is None:
        raise ConfigError(
            f"auth.local_principal '{cfg.auth.local_principal}' is not a defined principal"
        )
    if cfg.server.transport == "http" and not cfg.auth.enabled:
        raise ConfigError(
            "auth must be enabled for http transport (no public exposure unmapped)"
        )
    if (
        cfg.server.transport == "http"
        and not any(p.token for p in cfg.principals)
        and not cfg.admin.enabled
    ):
        raise ConfigError(
            "http transport requires at least one principal with a token_env or admin.enabled; "
            "otherwise no client can authenticate."
        )
    if cfg.auth.oauth_enabled and cfg.server.transport != "http":
        raise ConfigError("auth.oauth_enabled requires server.transport: http")
    if cfg.server.transport not in ("stdio", "http"):
        raise ConfigError(f"unknown server.transport '{cfg.server.transport}'")
    if cfg.writes.enabled and not cfg.vault.git.enabled:
        raise ConfigError(
            "writes.enabled requires vault.git.enabled: every mutation must be a "
            "git commit (the audit trail and the only rollback mechanism), so "
            "enabling writes without git audit — which would allow unaudited, "
            "unrecoverable changes — is not permitted."
        )
    if cfg.memory_policy.audit_retention_days < 1:
        raise ConfigError("memory_policy.audit_retention_days must be at least 1")


def load_config(path: str | os.PathLike[str]) -> CortexConfig:
    """Load and validate a Cortex config file, resolving ``${ENV}`` and secrets."""
    cfg_path = Path(path).expanduser()
    if not cfg_path.exists():
        raise ConfigError(f"config file not found: {cfg_path}")
    raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ConfigError("config root must be a mapping")
    # Ignore retired connection settings even when their old secret env refs
    # are no longer available. Only the three policy migration inputs survive.
    if isinstance(raw.get("gateway"), dict):
        raw["gateway"] = {
            key: value for key, value in raw["gateway"].items()
            if key in {"default_read_allow", "default_write_allow", "audit_retention_days"}
        }
    raw = _interpolate(raw)
    return _build(raw, base_dir=cfg_path.resolve().parent)
