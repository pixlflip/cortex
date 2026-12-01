//! Git Audit — the single audit trail and rollback mechanism (port of
//! cortex.gitlog). Every mutation is followed by an attributable commit.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use crate::config::GitConfig;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct GitError(pub String);

#[derive(Debug, Clone)]
pub struct Commit {
    pub sha: String,
    pub actor: String,
    pub subject: String,
    pub iso_date: String,
}

fn run(args: &[&str], cwd: &Path, env_extra: &[(&str, &str)]) -> Result<String, GitError> {
    let mut cmd = Command::new("git");
    cmd.arg("--literal-pathspecs").args(args).current_dir(cwd);
    for (k, v) in env_extra {
        cmd.env(k, v);
    }
    let out = cmd.output().map_err(|e| GitError(format!("git {} failed: {}", args.join(" "), e)))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(GitError(format!("git {} failed: {}", args.join(" "), crate::pyfmt::py_strip(&stderr))));
    }
    Ok(crate::pyfmt::universal_newlines(&String::from_utf8_lossy(&out.stdout)))
}

#[derive(Clone, Debug)]
pub struct GitAudit {
    pub root: PathBuf,
    pub config: GitConfig,
}

impl GitAudit {
    pub fn new(root: &Path, config: GitConfig) -> Self {
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| crate::config::resolve_path(root));
        GitAudit { root, config }
    }

    pub fn is_repo(&self) -> bool {
        self.root.join(".git").exists()
    }

    pub fn ensure_repo(&self) -> Result<bool, GitError> {
        if self.is_repo() {
            return Ok(false);
        }
        run(&["init", "-q"], &self.root, &[])?;
        run(&["config", "user.name", &self.config.actor_name], &self.root, &[])?;
        run(&["config", "user.email", &self.config.actor_email], &self.root, &[])?;
        Ok(true)
    }

    pub fn message(actor: &str, reason: &str) -> String {
        let actor = crate::pyfmt::py_strip(actor);
        let reason = crate::pyfmt::py_strip(reason);
        let actor = if actor.is_empty() { "cortex" } else { actor };
        let reason = if reason.is_empty() { "update" } else { reason };
        format!("{}: {}", actor, reason)
    }

    /// Stage paths (or everything) and commit. Returns the sha, or None when
    /// there was nothing to commit.
    pub fn commit(&self, actor: &str, reason: &str, paths: Option<&[String]>) -> Result<Option<String>, GitError> {
        if !self.config.enabled {
            return Ok(None);
        }
        match paths {
            Some(paths) if !paths.is_empty() => {
                let mut stageable: Vec<&str> = Vec::new();
                for p in paths {
                    if self.root.join(p).exists()
                        || !crate::pyfmt::py_strip(&run(&["ls-files", "--", p], &self.root, &[])?).is_empty()
                    {
                        stageable.push(p);
                    }
                }
                if !stageable.is_empty() {
                    let mut args = vec!["add", "-A", "--"];
                    args.extend(stageable);
                    run(&args, &self.root, &[])?;
                }
            }
            _ => {
                run(&["add", "-A"], &self.root, &[])?;
            }
        }
        let status = run(&["status", "--porcelain"], &self.root, &[])?;
        if crate::pyfmt::py_strip(&status).is_empty() {
            return Ok(None);
        }
        let author = format!("{} <{}>", actor, self.config.actor_email);
        let msg = Self::message(actor, reason);
        let env = [
            ("GIT_AUTHOR_NAME", actor),
            ("GIT_AUTHOR_EMAIL", self.config.actor_email.as_str()),
            ("GIT_COMMITTER_NAME", self.config.actor_name.as_str()),
            ("GIT_COMMITTER_EMAIL", self.config.actor_email.as_str()),
        ];
        run(&["commit", "-q", "-m", &msg, "--author", &author], &self.root, &env)?;
        Ok(Some(crate::pyfmt::py_strip(&run(&["rev-parse", "HEAD"], &self.root, &[])?).to_string()))
    }

    pub fn log(&self, limit: i64, path: Option<&str>) -> Result<Vec<Commit>, GitError> {
        if !self.is_repo() {
            return Ok(vec![]);
        }
        let n = format!("-n{}", limit);
        let fmt = "--pretty=format:%H%x1f%an%x1f%s%x1f%aI";
        let mut args = vec!["log", n.as_str(), fmt];
        if let Some(p) = path.filter(|p| !p.is_empty()) {
            args.push("--");
            args.push(p);
        }
        let out = run(&args, &self.root, &[])?;
        let mut commits = Vec::new();
        for line in crate::pyfmt::py_splitlines(crate::pyfmt::py_strip(&out)) {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\x1f').collect();
            if parts.len() != 4 {
                return Err(GitError("unexpected git log line".into()));
            }
            commits.push(Commit {
                sha: parts[0].into(),
                actor: parts[1].into(),
                subject: parts[2].into(),
                iso_date: parts[3].into(),
            });
        }
        Ok(commits)
    }

    pub fn head(&self) -> Option<String> {
        if !self.is_repo() {
            return None;
        }
        run(&["rev-parse", "HEAD"], &self.root, &[]).ok().map(|s| crate::pyfmt::py_strip(&s).to_string())
    }

    pub fn head_time(&self) -> Option<String> {
        self.log(1, None).ok().and_then(|c| c.into_iter().next()).map(|c| c.iso_date)
    }

    pub fn diff_summary(&self, sha: &str) -> Result<Value, GitError> {
        let out = run(&["show", "--numstat", "--format=", sha, "--"], &self.root, &[])?;
        let lines = crate::pyfmt::py_splitlines(&out);
        let mut files = Vec::new();
        let (mut ins, mut del) = (0i64, 0i64);
        for line in lines.iter().take(200) {
            let parts: Vec<&str> = line.splitn(3, '\t').collect();
            if parts.len() != 3 {
                continue;
            }
            let num = |s: &str| {
                if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()) {
                    s.parse::<i64>().unwrap_or(0)
                } else {
                    0
                }
            };
            let (a, r) = (num(parts[0]), num(parts[1]));
            ins += a;
            del += r;
            if files.len() < 50 {
                files.push(json!({"path": parts[2], "insertions": a, "deletions": r}));
            }
        }
        Ok(json!({"files": files, "file_count": lines.len(), "insertions": ins, "deletions": del}))
    }

    pub fn pull_rebase(&self, remote: &str, branch: Option<&str>) -> Result<(), GitError> {
        let mut args = vec!["pull", "--rebase", remote];
        if let Some(b) = branch.filter(|b| !b.is_empty()) {
            args.push(b);
        }
        run(&args, &self.root, &[]).map(|_| ())
    }

    pub fn push(&self, remote: &str, branch: Option<&str>) -> Result<(), GitError> {
        let mut args = vec!["push", remote];
        if let Some(b) = branch.filter(|b| !b.is_empty()) {
            args.push(b);
        }
        run(&args, &self.root, &[]).map(|_| ())
    }
}
