//! Cortex command-line interface (port of cortex.cli). The same binary is
//! the entry point on bare metal and inside the Docker image. Config path
//! resolves from `--config`, then `$CORTEX_CONFIG`, then `./cortex.yaml`.

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};

use cortex::auth::Authenticator;
use cortex::config::{is_loopback_url, load_config, CortexConfig};
use cortex::db::admin_import::import_admin_state;
use cortex::db::{latest_version, schema_version_of, Database, DbError, RowExt};
use cortex::embeddings::build_embedding_provider;
use cortex::gitlog::GitAudit;
use cortex::search_index::SearchIndex;
use cortex::server::CortexServer;
use cortex::users::{bootstrap_admin, IdentityService, DEFAULT_SESSION_TTL};
use cortex::vaults::VaultManager;

#[derive(Parser)]
#[command(name = "cortex", about = "Cortex dynamic memory layer", version = concat!("cortex ", env!("CARGO_PKG_VERSION")))]
#[command(disable_version_flag = true)]
struct Cli {
    /// show program's version number and exit
    #[arg(long, action = clap::ArgAction::Version)]
    version: Option<bool>,
    /// path to cortex.yaml (or $CORTEX_CONFIG)
    #[arg(short = 'c', long = "config", global = false)]
    config: Option<String>,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// validate config and report setup
    Check,
    /// init git repo + bootstrap snapshot
    Init,
    /// run the MCP server
    Serve,
    /// idempotently upgrade/adopt a v1 install into the v2 data layout
    Migrate,
    /// show recent audit commits
    Log {
        #[arg(short = 'n', long = "limit", default_value_t = 20, allow_negative_numbers = true)]
        limit: i64,
    },
    /// build/refresh the FTS5 search index
    Index {
        /// drop and rebuild the index from scratch
        #[arg(long)]
        rebuild: bool,
        /// also embed new/changed chunks with search.semantic (local embedding index)
        #[arg(long)]
        embeddings: bool,
    },
    /// snapshot pending vault changes, reindex, and (adapter: git) pull/push
    Sync,
    /// probe a running server's /healthz (container healthcheck; exit 0 when ready)
    Healthcheck {
        /// readiness URL to probe
        #[arg(long, default_value = "http://127.0.0.1:8765/healthz")]
        url: String,
    },
    /// run bounded maintenance analysis across all vaults
    Janitor {
        /// run a report-only pass even when janitor.enabled is false
        #[arg(long)]
        force: bool,
    },
    /// manage the SQLite identity/memory-policy database
    Db {
        #[command(subcommand)]
        action: DbCmd,
    },
    /// manage local user accounts
    User {
        #[command(subcommand)]
        action: UserCmd,
    },
    /// LDAP / Active Directory integration
    Ldap {
        #[command(subcommand)]
        action: LdapCmd,
    },
    /// manage per-user vaults (registry & provisioning)
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
    /// manage per-user API bearer tokens
    Token {
        #[command(subcommand)]
        action: TokenCmd,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// create the database, apply migrations, and import legacy admin state
    Init,
    /// apply pending schema migrations
    Migrate,
    /// show schema version and table row counts
    Status,
    /// import cortex.admin.json (admin login, roles, AI clients) into the database
    ImportAdmin,
}

#[derive(Args)]
struct UserArg {
    username: String,
}

#[derive(Subcommand)]
enum UserCmd {
    /// create a local user
    Add {
        username: String,
        /// grant the admin flag
        #[arg(long)]
        admin: bool,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        email: Option<String>,
        /// password (omit to be prompted)
        #[arg(long)]
        password: Option<String>,
    },
    /// list users
    List,
    /// disable a user (revokes live sessions)
    Disable(UserArg),
    /// re-enable a disabled user
    Enable(UserArg),
    /// delete a user (sessions and tokens removed)
    Delete(UserArg),
    /// set/reset a user's password
    Passwd {
        username: String,
        /// new password (omit to be prompted)
        #[arg(long)]
        password: Option<String>,
    },
}

#[derive(Subcommand)]
enum LdapCmd {
    /// verify directory connectivity (service-account bind)
    Check,
    /// pull directory users into the DB and reconcile mapped groups (vanished users are disabled, never deleted; local users untouched)
    Sync {
        /// report adds/updates/disables/group changes without writing
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum GrantCmd {
    /// list explicit grants
    List,
    /// replace both scope sets; omitted scopes deny access
    Set {
        /// grantee account (exact name)
        username: String,
        /// owner account (exact name)
        vault: String,
        /// read glob (repeatable)
        #[arg(long = "read-scope")]
        read_scope: Vec<String>,
        /// write glob (repeatable)
        #[arg(long = "write-scope")]
        write_scope: Vec<String>,
    },
    /// remove an explicit grant
    Revoke { username: String, vault: String },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// administer explicit cross-account grants (local operator)
    Grant {
        #[command(subcommand)]
        action: GrantCmd,
    },
    /// list registered vaults (main + per-user) and their paths
    List,
    /// create/repair a user's vault (idempotent)
    Provision { username: String },
    /// repair git/index state for main or a per-user vault
    Repair {
        /// vault id (main or username)
        vault: String,
    },
    /// move a user's vault aside (archive_dir/<user>-<ts>), keeping git history
    Archive { username: String },
    /// permanently delete a user's vault (guarded — needs --force)
    Delete {
        username: String,
        /// required: without it, delete refuses and points you at archive
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// mint a named token (shown once)
    Mint {
        username: String,
        /// token label, e.g. 'claude-desktop'
        name: String,
        /// lifetime in seconds (default: no expiry)
        #[arg(long, allow_negative_numbers = true)]
        expires_in: Option<i64>,
        /// optional narrowing path glob (repeatable); must be within the user's granted scopes to have any effect
        #[arg(long)]
        scope: Vec<String>,
    },
    /// list a user's tokens
    List { username: String },
    /// revoke a user's token by name
    Revoke { username: String, name: String },
}

/// Early exit with a status code (Python's `SystemExit`).
struct Exit(u8);

type CmdResult = Result<u8, Exit>;

fn load(path: &Option<String>) -> Result<Arc<CortexConfig>, Exit> {
    let p = path.clone().or_else(|| std::env::var("CORTEX_CONFIG").ok().filter(|v| !v.is_empty())).unwrap_or_else(|| "cortex.yaml".into());
    match load_config(&p) {
        Ok(c) => Ok(Arc::new(c)),
        Err(e) => {
            eprintln!("config error: {e}");
            Err(Exit(2))
        }
    }
}

fn die<E: std::fmt::Display>(e: E) -> Exit {
    eprintln!("error: {e}");
    Exit(1)
}

fn or_never(v: &Value) -> String {
    match v {
        Value::Null => "never".into(),
        Value::String(s) if s.is_empty() => "never".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn short(sha: &str) -> &str {
    &sha[..sha.len().min(10)]
}

fn cmd_check(config: &Option<String>) -> CmdResult {
    let cfg = load(config)?;
    let manager = VaultManager::new(cfg.clone());
    println!("cortex {}: account-owned storage at {}", env!("CARGO_PKG_VERSION"), manager.root.display());
    for id in manager.vault_ids() {
        println!("  account: {id}");
    }
    println!("  legacy vault.path is migration input only; never served");
    let sem = &cfg.search.semantic;
    if !sem.enabled {
        println!("  semantic search: disabled (lexical FTS5 only)");
        return Ok(0);
    }
    let provider = build_embedding_provider(sem).map_err(die)?.expect("semantic search enabled");
    let place = if is_loopback_url(&sem.base_url) { "loopback" } else { "REMOTE (allow_remote: true)" };
    match provider.embed(&["cortex check".to_string()]) {
        Err(e) => {
            eprintln!("  semantic search: endpoint check FAILED ({place} {}): {e}", sem.base_url);
            Ok(1)
        }
        Ok(vectors) => {
            let dims = vectors.first().map(|v| v.len()).unwrap_or(0);
            println!("  semantic search: {} at {place} {}, {dims} dimensions", provider.identity(), sem.base_url);
            Ok(0)
        }
    }
}

fn cmd_index(config: &Option<String>, rebuild: bool, embeddings: bool) -> CmdResult {
    let cfg = load(config)?;
    if !cfg.index.enabled {
        println!("search index is disabled in config (index.enabled: false); nothing to build.");
        return Ok(0);
    }
    let mut provider = None;
    if embeddings {
        if !cfg.search.semantic.enabled {
            eprintln!("semantic search is disabled in config (search.semantic.enabled: false); nothing to embed.");
            return Ok(2);
        }
        provider = build_embedding_provider(&cfg.search.semantic).map_err(die)?;
    }
    let manager = VaultManager::new(cfg.clone());
    let mut warned = false;
    let mut failed = false;
    for id in manager.vault_ids() {
        let bundle = match manager.get(&id) {
            Ok(b) => b,
            Err(e) => {
                failed = true;
                eprintln!("vault '{id}': ERROR: {e}");
                continue;
            }
        };
        let idx: &SearchIndex = &bundle.index;
        if !idx.fts_available() && !warned {
            eprintln!(
                "warning: SQLite FTS5 is not available in this environment; ranked search will fall back to substring search."
            );
            warned = true;
        }
        let verb = if rebuild {
            idx.rebuild().map_err(die)?;
            "rebuilt"
        } else {
            idx.sync().map_err(die)?;
            "refreshed"
        };
        let stats = idx.stats();
        let path = manager.index_path_for(&id).map_err(die)?;
        println!("vault '{id}': {verb} index at {}", path.display());
        println!("  notes:        {}", stats["note_count"]);
        println!("  chunks:       {}", stats["chunk_count"]);
        println!("  last indexed: {}", or_never(&stats["last_indexed"]));
        if let Some(p) = &provider {
            let outcome = idx.sync_embeddings(p.as_ref(), cfg.search.semantic.batch_size.max(1) as usize);
            if !outcome["error"].is_null() && outcome["error"] != json!("") {
                failed = true;
                eprintln!("  embeddings:   FAILED ({}); previous vectors kept", outcome["error"].as_str().unwrap_or(""));
            } else {
                let emb = idx.embedding_stats(Some(&p.identity()));
                println!(
                    "  embeddings:   {} vectors ({} new/changed, {} removed), model {}",
                    emb["vector_count"],
                    outcome["embedded"],
                    outcome["removed"],
                    p.identity()
                );
            }
        }
    }
    manager.close();
    Ok(if failed { 1 } else { 0 })
}

/// Snapshot + reindex + (adapter: git) pull/push for one vault.
fn sync_core(git: &GitAudit, index: &SearchIndex, cfg: &CortexConfig, adapter: &str, options: &cortex::config::SyncConfig) -> Result<Value, String> {
    let mut commit = Value::Null;
    if cfg.vault.git.enabled {
        git.ensure_repo().map_err(|e| e.to_string())?;
        if let Some(sha) = git.commit("cortex-sync", "periodic snapshot", None).map_err(|e| e.to_string())? {
            commit = json!(sha);
        }
    }
    let mut index_stats = Value::Null;
    if cfg.index.enabled {
        index.sync().map_err(|e| e.to_string())?;
        index_stats = index.stats();
    }
    let (remote, detail) = match adapter {
        "none" => ("skipped", Value::Null),
        "git" => {
            let remote = options.option_str("remote").unwrap_or_else(|| "origin".into());
            let branch = options.option_str("branch");
            match git.pull_rebase(&remote, branch.as_deref()).and_then(|_| git.push(&remote, branch.as_deref())) {
                Ok(()) => ("ok", Value::Null),
                Err(e) => ("error", json!(e.to_string())),
            }
        }
        "nextcloud" | "s3" => ("unsupported", json!(format!("adapter '{adapter}' not implemented; local snapshot only"))),
        other => ("unsupported", json!(format!("unknown sync adapter '{other}'; local snapshot only"))),
    };
    Ok(json!({"commit": commit, "index": index_stats, "remote": remote, "remote_detail": detail}))
}

fn print_sync_summary(id: &str, s: &Value) -> bool {
    println!("vault '{id}':");
    match s["commit"].as_str() {
        Some(c) if !c.is_empty() => println!("  snapshot committed: {}", short(c)),
        _ => println!("  nothing to commit (vault unchanged since last sync)"),
    }
    if s["index"].is_null() {
        println!("  index: disabled");
    } else {
        let i = &s["index"];
        println!("  index: {} notes, {} chunks, last indexed {}", i["note_count"], i["chunk_count"], or_never(&i["last_indexed"]));
    }
    if let Some(emb) = s.get("embeddings") {
        match emb["error"].as_str() {
            Some(e) if !e.is_empty() => eprintln!("  embeddings: FAILED ({e}); previous vectors kept"),
            _ => println!("  embeddings: {} new/changed, {} removed", emb["embedded"], emb["removed"]),
        }
    }
    match s["remote"].as_str().unwrap_or("") {
        "ok" => println!("  remote: pulled/pushed"),
        "skipped" => println!("  remote: skipped (adapter: none)"),
        "error" => {
            eprintln!("  remote: FAILED — {}", s["remote_detail"].as_str().unwrap_or(""));
            return true;
        }
        "unsupported" => println!("  remote: {}", s["remote_detail"].as_str().unwrap_or("")),
        _ => {}
    }
    false
}

fn cmd_sync(config: &Option<String>) -> CmdResult {
    let cfg = load(config)?;
    let manager = VaultManager::new(cfg.clone());
    let provider = if cfg.index.enabled { build_embedding_provider(&cfg.search.semantic).map_err(die)? } else { None };
    let mut results: Vec<(String, Result<Value, String>)> = vec![];
    for id in manager.vault_ids() {
        let outcome = (|| {
            let bundle = manager.get(&id).map_err(|e| e.to_string())?;
            let sc = manager.sync_config_for(&id).map_err(|e| e.to_string())?;
            let mut summary = sync_core(&bundle.git, &bundle.index, &cfg, &sc.adapter, &sc)?;
            if let Some(p) = &provider {
                summary["embeddings"] = bundle.index.sync_embeddings(p.as_ref(), cfg.search.semantic.batch_size.max(1) as usize);
            }
            Ok(summary)
        })();
        results.push((id, outcome));
    }
    manager.close();
    let mut failed = false;
    if cfg.messaging.enabled && cfg.database.path.exists() {
        let db = Database::open(&cfg.database.path).map_err(die)?;
        let purged = cortex::messaging::AgentMessaging::new(db, cfg.messaging.clone()).purge_expired().map_err(die)?;
        println!("messaging: purged {purged} expired message(s)");
    }
    for (id, outcome) in results {
        match outcome {
            Err(e) => {
                failed = true;
                println!("vault '{id}':");
                eprintln!("  ERROR: {e}");
            }
            Ok(s) => {
                if print_sync_summary(&id, &s) {
                    failed = true;
                }
            }
        }
    }
    Ok(if failed { 1 } else { 0 })
}

fn cmd_janitor(config: &Option<String>, force: bool) -> CmdResult {
    let cfg = load(config)?;
    if !cfg.janitor.enabled && !force {
        eprintln!("janitor is disabled; pass --force for an explicit dry-run");
        return Ok(2);
    }
    let db = Database::open(&cfg.database.path).map_err(die)?;
    let mut failed = false;
    for (id, outcome) in cortex::janitor::run_janitor_all(cfg.clone(), &db) {
        match outcome {
            cortex::janitor::VaultOutcome::Failed(e) => {
                failed = true;
                eprintln!("vault '{id}': ERROR: {e}");
            }
            cortex::janitor::VaultOutcome::Report(r) => println!("vault '{id}': {}", r.summary()),
        }
    }
    println!("dry run: no vault content was changed.");
    Ok(if failed { 1 } else { 0 })
}

fn identity_over(cfg: &Arc<CortexConfig>, db: &Database) -> (Arc<IdentityService>, Arc<VaultManager>) {
    let identity = Arc::new(IdentityService::new(db, Some(cfg.clone()), DEFAULT_SESSION_TTL));
    let manager = Arc::new(VaultManager::new(cfg.clone()));
    *identity.vault_manager.write().unwrap() = Some(manager.clone());
    (identity, manager)
}

fn bootstrap_and_provision(cfg: &Arc<CortexConfig>, db: &Database) -> Result<Option<String>, Exit> {
    let (identity, manager) = identity_over(cfg, db);
    let result = (|| {
        let password = bootstrap_admin(&identity, "admin").map_err(die)?;
        for user in identity.list_users().map_err(die)? {
            manager.provision(user.str("username").unwrap_or(""), true).map_err(die)?;
        }
        Ok(password)
    })();
    manager.close();
    result
}

fn cmd_init(config: &Option<String>) -> CmdResult {
    let cfg = load(config)?;
    let db = Database::open(&cfg.database.path).map_err(die)?;
    if cfg.admin.enabled && cfg.admin.path.exists() {
        let report = import_admin_state(&db, &cfg.admin.path).map_err(die)?;
        if report.changed() {
            println!("imported legacy admin state from {}", cfg.admin.path.display());
        }
    }
    match bootstrap_and_provision(&cfg, &db)? {
        Some(password) => {
            println!("admin user created in {}", cfg.database.path.display());
            println!("admin username: admin");
            println!("admin password: {password}");
            println!("save this password now; Cortex stores only its hash.");
            println!("(change it anytime with: cortex user passwd admin)");
        }
        None => println!("admin user already present in database."),
    }
    Ok(0)
}

fn cmd_migrate(config: &Option<String>) -> CmdResult {
    let cfg = load(config)?;
    let db = Database::open(&cfg.database.path).map_err(die)?;
    let report = import_admin_state(&db, &cfg.admin.path).map_err(die)?;
    let (identity, manager) = identity_over(&cfg, &db);
    let password = bootstrap_admin(&identity, "admin").map_err(die)?;
    let mut provisioned = 0;
    let mut checked = 0;
    for user in identity.list_users().map_err(die)? {
        let outcome = manager.provision(user.str("username").unwrap_or(""), true).map_err(die)?;
        if outcome.created_dir {
            provisioned += 1;
        } else {
            checked += 1;
        }
    }
    manager.close();
    println!("database: {} (schema {})", cfg.database.path.display(), db.schema_version().map_err(die)?);
    println!("Legacy vault content is not adopted automatically; migrate it to its owning account explicitly.");
    println!(
        "legacy admin import: {}",
        if report.changed() { "applied" } else { "already complete / nothing to import" }
    );
    println!("user vaults provisioned: {provisioned}; checked: {checked}");
    if let Some(p) = password {
        println!("initial admin created: admin");
        println!("admin password: {p}");
        println!("save this password now; Cortex stores only its hash.");
    }
    Ok(0)
}

fn cmd_db(config: &Option<String>, action: &DbCmd) -> CmdResult {
    let cfg = load(config)?;
    let path = &cfg.database.path;
    match action {
        DbCmd::Status => {
            if !path.exists() {
                println!("database: {} (absent — run 'cortex db init')", path.display());
                return Ok(0);
            }
            let db = match Database::open_with(path, false) {
                Ok(db) => db,
                Err(DbError::MigrationsPending(m)) => {
                    println!("database: {}", path.display());
                    println!("  schema:  BEHIND — {m}");
                    return Ok(1);
                }
                Err(e) => return Err(die(e)),
            };
            println!("database: {}", path.display());
            println!("  schema:  version {} (latest {})", db.schema_version().map_err(die)?, latest_version());
            for (table, count) in db.table_counts().map_err(die)? {
                println!("  {table}: {count} row(s)");
            }
            Ok(0)
        }
        DbCmd::Init | DbCmd::Migrate => {
            let existed = path.exists();
            let before = schema_version_of(path).map_err(die)?;
            let db = Database::open(path).map_err(die)?;
            let after = db.schema_version().map_err(die)?;
            if !existed {
                println!("created database at {}", path.display());
            }
            if after > before {
                println!("applied migrations: {before} -> {after}");
            } else {
                println!("schema up to date (version {after})");
            }
            if matches!(action, DbCmd::Init) {
                let report = import_admin_state(&db, &cfg.admin.path).map_err(die)?;
                if report.changed() {
                    let created = report.users_created.len() + report.groups_created.len() + report.tokens_created.len();
                    println!("imported legacy admin state from {}: {created} row(s) created", cfg.admin.path.display());
                } else if report.warnings.is_empty() {
                    println!("legacy admin state already imported (or empty).");
                }
                if let Some(password) = bootstrap_and_provision(&cfg, &db)? {
                    println!("admin username: admin");
                    println!("admin password: {password}");
                    println!("save this password now; Cortex stores only its hash.");
                }
            }
            Ok(0)
        }
        DbCmd::ImportAdmin => {
            let db = Database::open(path).map_err(die)?;
            let r = import_admin_state(&db, &cfg.admin.path).map_err(die)?;
            for n in &r.users_created {
                println!("  user created:  {n}");
            }
            for n in &r.groups_created {
                println!("  group created: {n} (from role)");
            }
            for n in &r.tokens_created {
                println!("  token imported: {n}");
            }
            for n in &r.memberships_added {
                println!("  membership:    {n}");
            }
            let skipped = r.users_skipped.len() + r.groups_skipped.len() + r.tokens_skipped.len();
            if skipped > 0 {
                println!("  skipped (already present): {skipped}");
            }
            for w in &r.warnings {
                eprintln!("  warning: {w}");
            }
            if !r.changed() && r.warnings.is_empty() {
                println!("nothing to import (already up to date).");
            }
            Ok(0)
        }
    }
}

fn open_identity(cfg: &Arc<CortexConfig>) -> Result<(Arc<IdentityService>, Arc<VaultManager>), Exit> {
    if !cfg.database.path.exists() {
        eprintln!("database not found: {} (run 'cortex db init' first)", cfg.database.path.display());
        return Err(Exit(2));
    }
    let db = Database::open(&cfg.database.path).map_err(die)?;
    Ok(identity_over(cfg, &db))
}

/// `getpass.getpass(prompt)`: read from the terminal with echo off, falling
/// back to stdin when there is no terminal.
fn getpass(prompt: &str) -> String {
    use std::os::fd::AsRawFd;
    if let Ok(tty) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty") {
        let fd = tty.as_raw_fd();
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut term) } == 0 {
            let saved = term;
            term.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &term) };
            let mut w = &tty;
            let _ = write!(w, "{prompt}");
            let _ = w.flush();
            let mut line = String::new();
            let _ = std::io::BufReader::new(&tty).read_line(&mut line);
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &saved) };
            let _ = writeln!(w);
            return line.trim_end_matches(['\r', '\n']).to_string();
        }
    }
    eprint!("{prompt}");
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim_end_matches(['\r', '\n']).to_string()
}

fn read_password(given: &Option<String>) -> Result<String, Exit> {
    if let Some(p) = given.as_ref().filter(|p| !p.is_empty()) {
        return Ok(p.clone());
    }
    let first = getpass("Password: ");
    if getpass("Repeat password: ") != first {
        eprintln!("passwords do not match");
        return Err(Exit(2));
    }
    Ok(first)
}

fn cmd_user(config: &Option<String>, action: &UserCmd) -> CmdResult {
    let cfg = load(config)?;
    let (identity, _manager) = open_identity(&cfg)?;
    match action {
        UserCmd::Add { username, admin, display_name, email, password } => {
            let pw = read_password(password)?;
            let user = identity
                .create_user(username, Some(&pw), display_name.as_deref(), email.as_deref(), *admin, None)
                .map_err(die)?;
            let kind = if user.flag("is_admin") { "admin user" } else { "user" };
            println!("created {kind} '{}' (id {})", user.str("username").unwrap_or(""), user.i64("id").unwrap_or(0));
        }
        UserCmd::List => {
            let users = identity.list_users().map_err(die)?;
            if users.is_empty() {
                println!("no users.");
                return Ok(0);
            }
            for u in users {
                let mut flags = vec![];
                if u.flag("is_admin") {
                    flags.push("admin");
                }
                if u.flag("disabled") {
                    flags.push("disabled");
                }
                let suffix = if flags.is_empty() { String::new() } else { format!(" [{}]", flags.join(", ")) };
                println!("{}  ({}){suffix}", u.str("username").unwrap_or(""), u.str("auth_source").unwrap_or(""));
            }
        }
        UserCmd::Disable(a) => {
            identity.disable_user(&a.username, None).map_err(die)?;
            println!("disabled user '{}' (sessions revoked)", a.username);
        }
        UserCmd::Enable(a) => {
            identity.enable_user(&a.username, None).map_err(die)?;
            println!("enabled user '{}'", a.username);
        }
        UserCmd::Passwd { username, password } => {
            let pw = read_password(password)?;
            identity.set_password(username, &pw, None).map_err(die)?;
            println!("password updated for '{username}'");
        }
        UserCmd::Delete(a) => {
            identity.delete_user(&a.username, None).map_err(die)?;
            println!("deleted user '{}' (sessions and tokens removed)", a.username);
        }
    }
    Ok(0)
}

fn cmd_token(config: &Option<String>, action: &TokenCmd) -> CmdResult {
    let cfg = load(config)?;
    let (identity, _manager) = open_identity(&cfg)?;
    match action {
        TokenCmd::Mint { username, name, expires_in, scope } => {
            let scopes = if scope.is_empty() { None } else { Some(scope.clone()) };
            let created = identity.mint_token(username, name, scopes, *expires_in, None).map_err(die)?;
            println!("token '{}' minted for '{username}'.", created.name);
            println!("copy it now; Cortex stores only its hash and will not show it again:");
            println!("{}", created.token);
            Ok(0)
        }
        TokenCmd::List { username } => {
            let rows = identity.list_tokens(username).map_err(die)?;
            if rows.is_empty() {
                println!("no tokens for '{username}'.");
                return Ok(0);
            }
            for t in rows {
                let revoked = !matches!(t.get("revoked_at"), None | Some(Value::Null)) && t.get("revoked_at") != Some(&json!(0));
                let mut state = if revoked { "revoked".to_string() } else { "active".to_string() };
                if !revoked {
                    if let Some(exp) = t.get("expires_at").filter(|v| !v.is_null() && **v != json!(0)) {
                        state = format!("expires at {exp}");
                    }
                }
                println!("{}  {}…  [{state}]", t.str("name").unwrap_or(""), t.str("token_prefix").unwrap_or(""));
            }
            Ok(0)
        }
        TokenCmd::Revoke { username, name } => {
            let n = identity.revoke_token(username, name, None).map_err(die)?;
            if n > 0 {
                println!("revoked {n} token(s) named '{name}' for '{username}'");
                Ok(0)
            } else {
                eprintln!("no active token named '{name}' for '{username}'");
                Ok(1)
            }
        }
    }
}

fn cmd_vault_grant(config: &Option<String>, action: &GrantCmd) -> CmdResult {
    let cfg = load(config)?;
    let (identity, manager) = open_identity(&cfg)?;
    let result = (|| -> CmdResult {
        match action {
            GrantCmd::List => {
                let grants: Vec<Value> = identity.list_vault_grants(None).map_err(die)?.into_iter().map(Value::Object).collect();
                println!("{}", cortex::pyfmt::dumps_indent(&json!({"grants": grants}), 2, false));
            }
            GrantCmd::Set { username, vault, read_scope, write_scope } => {
                let grant = identity.set_vault_grant(username, vault, &json!(read_scope), &json!(write_scope), None).map_err(die)?;
                println!("{}", cortex::pyfmt::dumps_indent(&json!({"grant": grant}), 2, false));
            }
            GrantCmd::Revoke { username, vault } => {
                let removed = identity.revoke_vault_grant(username, vault, None).map_err(die)?;
                println!("{}", if removed { "grant revoked" } else { "grant already absent" });
            }
        }
        Ok(0)
    })();
    manager.close();
    result
}

fn cmd_vault(config: &Option<String>, action: &VaultCmd) -> CmdResult {
    if let VaultCmd::Grant { action } = action {
        return cmd_vault_grant(config, action);
    }
    let cfg = load(config)?;
    let manager = VaultManager::new(cfg);
    let result = (|| -> CmdResult {
        match action {
            VaultCmd::Grant { .. } => unreachable!(),
            VaultCmd::List => {
                for id in manager.vault_ids() {
                    let root = manager.root_for(&id).map_err(die)?;
                    let present = if manager.exists(&id) { "provisioned" } else { "MISSING" };
                    println!("{id} (account)  {}  [{present}]", root.display());
                }
            }
            VaultCmd::Provision { username } => {
                let r = manager.provision(username, true).map_err(die)?;
                if r.created_dir || r.seeded || r.commit.is_some() {
                    println!("provisioned vault '{}' at {}", r.vault_id, r.root.display());
                    if r.initialized_git {
                        println!("  git repo initialized");
                    }
                    if r.seeded {
                        println!("  seeded initial skeleton");
                    }
                    if let Some(c) = &r.commit {
                        println!("  baseline commit: {}", short(c));
                    }
                } else {
                    println!("vault '{}' already provisioned at {} (no changes)", r.vault_id, r.root.display());
                }
            }
            VaultCmd::Repair { vault } => {
                let r = manager.repair(vault).map_err(die)?;
                println!("repaired vault '{}' at {}", r.vault_id, r.root.display());
                if r.initialized_git {
                    println!("  restored git audit repository");
                }
                if let Some(c) = &r.baseline_commit {
                    println!("  baseline commit: {}", short(c));
                }
                println!("  rebuilt index: {} note(s)", r.indexed_notes);
            }
            VaultCmd::Archive { username } => {
                let dest = manager.archive(username, None).map_err(die)?;
                println!("archived vault '{username}' to {}", dest.display());
                println!("(git history preserved; the vault is out of the live registry)");
            }
            VaultCmd::Delete { username, force } => {
                if !force {
                    eprintln!(
                        "refusing to delete vault '{username}' without --force. Prefer 'cortex vault archive' (moves it aside, keeps git history); pass --force to destroy it irreversibly."
                    );
                    return Ok(2);
                }
                manager.delete(username, true).map_err(die)?;
                println!("permanently deleted vault '{username}' and its index");
            }
        }
        Ok(0)
    })();
    manager.close();
    result
}

fn cmd_ldap(config: &Option<String>, action: &LdapCmd) -> CmdResult {
    use cortex::ldap::{DirectoryService, LdapClient, LdapError};
    let cfg = load(config)?;
    let Some(ldap) = cfg.ldap.clone() else {
        eprintln!("ldap is not configured — add an 'ldap:' block to cortex.yaml (see cortex.example.yaml)");
        return Ok(2);
    };
    let fail = |e: LdapError| match e {
        LdapError::Unavailable(m) => {
            eprintln!("error: {m}\n(directory unreachable — nothing was changed; local logins are unaffected)");
            Exit(1)
        }
        other => die(other),
    };
    match action {
        LdapCmd::Check => {
            LdapClient::new(ldap.clone()).and_then(|c| c.check()).map_err(fail)?;
            println!("ok: service-account bind to {} succeeded", ldap.server_uri);
        }
        LdapCmd::Sync { dry_run } => {
            let (identity, _manager) = open_identity(&cfg)?;
            let report = DirectoryService::new(&identity, ldap, None).and_then(|d| d.sync(*dry_run)).map_err(fail)?;
            let prefix = if report.dry_run { "would " } else { "" };
            let sections: [(String, &str, &Vec<String>); 4] = [
                (format!("{prefix}add"), "+", &report.added),
                (format!("{prefix}update"), "~", &report.updated),
                (format!("{prefix}disable"), "-", &report.disabled),
                ("group changes".into(), "", &report.group_changes),
            ];
            for (label, marker, items) in sections {
                println!("{label}: {}", items.len());
                for item in items {
                    println!("  {marker}{}{item}", if marker.is_empty() { "" } else { " " });
                }
            }
            for reason in &report.skipped {
                eprintln!("  skipped: {reason}");
            }
            if report.dry_run {
                println!("dry run: nothing was written.");
            } else if !report.changed() {
                println!("already in sync.");
            }
        }
    }
    Ok(0)
}

fn cmd_log(config: &Option<String>, limit: i64) -> CmdResult {
    let cfg = load(config)?;
    let manager = VaultManager::new(cfg.clone());
    let id = cfg.auth.local_principal.clone().unwrap_or_default();
    let commits = manager.get(&id).map_err(die).and_then(|b| b.git.log(limit, None).map_err(die));
    manager.close();
    let commits = commits?;
    if commits.is_empty() {
        println!("no audit history yet (run 'cortex init').");
        return Ok(0);
    }
    for c in commits {
        let date: String = c.iso_date.chars().take(10).collect();
        println!("{}  {date}  {}", short(&c.sha), c.subject);
    }
    Ok(0)
}

fn init_logging(default: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("CORTEX_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).with_target(false).try_init();
}

fn cmd_serve(config: &Option<String>) -> CmdResult {
    let cfg = load(config)?;
    if cfg.server.transport == "stdio" {
        init_logging("warn");
        let server = CortexServer::for_stdio(cfg.clone()).map_err(die)?;
        let name = server.principal.as_ref().map(|p| p.name.clone()).unwrap_or_default();
        eprintln!("cortex serving account-owned memory over stdio as principal '{name}'");
        cortex::mcp::stdio::serve(&server).map_err(die)?;
        return Ok(0);
    }
    init_logging(if cfg.server.request_log { "info" } else { "warn,cortex::http=info" });
    let sc = &cfg.server;
    let base = sc.public_url.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| format!("http://{}:{}", sc.host, sc.port));
    // Fail fast on auth setup errors before binding, like build_http_server.
    Authenticator::new(cfg.clone(), None, None).map_err(die)?;
    let bearers = cfg.principals.iter().filter(|p| p.token.as_ref().map(|t| !t.is_empty()).unwrap_or(false)).count();
    eprintln!(
        "cortex serving account-owned memory over streamable-http at {}:{}{} (public: {base}{}); {bearers} bearer principal(s). Terminate TLS at a reverse proxy in front of this.",
        sc.host, sc.port, sc.path, sc.path
    );
    let rt = tokio::runtime::Runtime::new().map_err(die)?;
    rt.block_on(cortex::http::serve(cfg.clone())).map_err(die)?;
    Ok(0)
}

/// The container healthcheck: no config needed, so it also reports a server
/// that is up but not ready (503) as unhealthy without parsing anything.
fn cmd_healthcheck(url: &str) -> CmdResult {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .map_err(die)?;
    match client.get(url).send() {
        Ok(r) if r.status().is_success() => Ok(0),
        Ok(r) => {
            eprintln!("unhealthy: {url} returned {}", r.status().as_u16());
            Ok(1)
        }
        Err(e) => {
            eprintln!("unhealthy: {url}: {e}");
            Ok(1)
        }
    }
}

fn run(cli: Cli) -> CmdResult {
    let c = &cli.config;
    match &cli.command {
        Cmd::Check => cmd_check(c),
        Cmd::Init => cmd_init(c),
        Cmd::Serve => cmd_serve(c),
        Cmd::Migrate => cmd_migrate(c),
        Cmd::Log { limit } => cmd_log(c, *limit),
        Cmd::Index { rebuild, embeddings } => cmd_index(c, *rebuild, *embeddings),
        Cmd::Sync => cmd_sync(c),
        Cmd::Janitor { force } => cmd_janitor(c, *force),
        Cmd::Healthcheck { url } => cmd_healthcheck(url),
        Cmd::Db { action } => cmd_db(c, action),
        Cmd::User { action } => cmd_user(c, action),
        Cmd::Ldap { action } => cmd_ldap(c, action),
        Cmd::Vault { action } => cmd_vault(c, action),
        Cmd::Token { action } => cmd_token(c, action),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) | Err(Exit(code)) => ExitCode::from(code),
    }
}
