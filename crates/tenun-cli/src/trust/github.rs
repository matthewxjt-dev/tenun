//! GitHub Actions glue for `tenun verify --github-event` (the free
//! Action): turn the workflow's event payload into the range to check, the
//! push time that expiry is judged at, and the revision whose
//! `.tenun-trust.json` is trusted.
//!
//! * `push`: `before..after`; a new branch is checked from where it left the
//!   default branch. Push time: `repository.pushed_at` (set by GitHub, not
//!   by the committer).
//! * `pull_request`, `pull_request_target`, `pull_request_review`: the pull
//!   request's commits, `merge-base(base, head)..head`; trust anchors from the
//!   base branch tip (`pull_request.base.sha`). Push time: the pull request's
//!   `updated_at`, which GitHub moves on every push to it (and on some other
//!   edits, which only makes the check stricter).

use serde_json::Value as J;

use super::gitx::{Git, ZERO_SHA};
use crate::{bail, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub range: String,
    pub pushed_at_ms: Option<i64>,
    pub config_from: Option<String>,
    /// Pull request number, for the approval lookup.
    pub pr: Option<u64>,
    /// The head commit an approval must be bound to.
    pub head: Option<String>,
    /// The pull request's author (who may not approve their own change).
    pub pr_author: Option<String>,
    /// Notes for the report (e.g. a force-push that dropped commits).
    pub notes: Vec<String>,
}

fn s<'a>(v: &'a J, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

fn time_of(v: &J) -> Option<i64> {
    match v {
        J::Number(n) => n
            .as_i64()
            .map(|t| if t > 100_000_000_000 { t } else { t * 1000 }),
        J::String(t) => super::parse_time(t).ok(),
        _ => None,
    }
}

pub fn plan(git: &Git, event_name: &str, ev: &J) -> Result<Plan> {
    match event_name {
        "push" => {
            let after = s(ev, &["after"]).unwrap_or("");
            let before = s(ev, &["before"]).unwrap_or(ZERO_SHA);
            if after.is_empty() || after == ZERO_SHA {
                bail!("push deletes a branch: nothing to verify");
            }
            let pushed = ev
                .get("repository")
                .and_then(|r| r.get("pushed_at"))
                .and_then(time_of);
            let mut notes = Vec::new();
            if before != ZERO_SHA
                && git.resolve(before).is_some()
                && !git.is_ancestor(before, after)
            {
                // A force-push that rewound or replaced the branch (R4-L3).
                let dropped = git
                    .rev_list(&[&format!("{after}..{before}")])
                    .unwrap_or_default();
                notes.push(format!(
                    "force-push: the branch was rewound or replaced; {} commit(s) that were on it are no longer (dropped: {})",
                    dropped.len(),
                    dropped.iter().take(5).map(|c| &c[..10]).collect::<Vec<_>>().join(", ")
                ));
            }
            let range = if before != ZERO_SHA && git.resolve(before).is_some() {
                format!("{before}..{after}")
            } else {
                let def = s(ev, &["repository", "default_branch"]).unwrap_or("main");
                match git.run(&["merge-base", &format!("refs/remotes/origin/{def}"), after]) {
                    Ok(b) if !b.is_empty() && b != after => format!("{b}..{after}"),
                    _ => after.to_string(),
                }
            };
            Ok(Plan {
                range,
                pushed_at_ms: pushed,
                config_from: None,
                pr: None,
                head: None,
                pr_author: None,
                notes,
            })
        }
        "pull_request" | "pull_request_target" | "pull_request_review" => {
            let pr = ev
                .get("pull_request")
                .ok_or_else(|| crate::Error("event has no pull_request".into()))?;
            let base = s(pr, &["base", "sha"]).ok_or_else(|| crate::Error("no base sha".into()))?;
            let head = s(pr, &["head", "sha"]).ok_or_else(|| crate::Error("no head sha".into()))?;
            if git.resolve(head).is_none() || git.resolve(base).is_none() {
                bail!("the pull request's commits are not in this clone; check out with fetch-depth: 0");
            }
            let mb = git.run(&["merge-base", base, head])?;
            Ok(Plan {
                range: format!("{mb}..{head}"),
                pushed_at_ms: pr.get("updated_at").and_then(time_of),
                config_from: Some(base.to_string()),
                pr: pr.get("number").and_then(J::as_u64),
                head: Some(head.to_string()),
                pr_author: s(pr, &["user", "login"]).map(str::to_string),
                notes: vec![],
            })
        }
        other => {
            bail!("tenun verify does not handle the `{other}` event (use push or pull_request)")
        }
    }
}

/// Who may approve, and who may not.
#[derive(Default)]
pub struct ApprovalRules<'a> {
    /// The pull request's author.
    pub pr_author: Option<&'a str>,
    /// Accounts that authored or committed commits in the pull request
    /// (from GitHub's commit list): someone who pushed may not approve.
    pub pushers: std::collections::HashSet<String>,
    /// Repository permission per reviewer (`GET /collaborators/{u}/permission`).
    /// Only `admin`, `maintain` and `write` count. Without it, nobody counts.
    pub permissions: Option<&'a J>,
}

/// Is the pull request approved **for this head**? From the reviews list
/// (`GET /repos/{r}/pulls/{n}/reviews`, oldest first). It counts a person's
/// latest review only, and only when it is `APPROVED` on exactly `head`
/// (findings H2, R2-M4). The reviewer must have write access, and must not
/// be a bot, the author, or anyone who authored or committed a commit in
/// the pull request.
pub fn approval(reviews: &J, head: &str, rules: &ApprovalRules) -> (bool, String) {
    let mut latest: std::collections::BTreeMap<String, &J> = Default::default();
    for r in reviews.as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let Some(login) = s(r, &["user", "login"]) else {
            continue;
        };
        let state = s(r, &["state"]).unwrap_or("");
        // COMMENTED reviews do not change a reviewer's decision.
        if state == "COMMENTED" || state == "PENDING" {
            continue;
        }
        latest.insert(login.to_string(), r);
    }
    let mut notes = Vec::new();
    for (login, r) in &latest {
        if s(r, &["state"]) != Some("APPROVED") {
            continue;
        }
        if rules
            .pr_author
            .is_some_and(|a| a.eq_ignore_ascii_case(login))
        {
            notes.push(format!("{login} wrote the pull request"));
            continue;
        }
        if rules.pushers.iter().any(|p| p.eq_ignore_ascii_case(login)) {
            notes.push(format!("{login} authored or committed commits in it"));
            continue;
        }
        if s(r, &["user", "type"]) == Some("Bot") || login.ends_with("[bot]") {
            continue;
        }
        let perm = rules
            .permissions
            .and_then(|p| p.get(login.as_str()))
            .and_then(J::as_str)
            .unwrap_or("none");
        if !matches!(perm, "admin" | "maintain" | "write") {
            notes.push(format!("{login} has {perm} access, not write"));
            continue;
        }
        if s(r, &["commit_id"]) != Some(head) {
            notes.push(format!("{login} approved an earlier push"));
            continue;
        }
        return (
            true,
            format!(
                "approved by {login} at head {}",
                &head[..head.len().min(10)]
            ),
        );
    }
    if notes.is_empty() {
        (false, "no approval of this head".into())
    } else {
        (
            false,
            format!(
                "no approval of this head that counts ({})",
                notes.join("; ")
            ),
        )
    }
}

/// GitHub's own facts about a commit (`GET /repos/…/pulls/N/commits`).
#[derive(Clone, Debug, Default)]
pub struct GhCommit {
    pub verified: bool,
    pub author_login: Option<String>,
    pub committer_login: Option<String>,
}

/// GitHub's facts per commit from `GET /repos/{r}/pulls/{n}/commits` (or a
/// compare's `commits`): verified signature and account logins.
pub fn commit_facts(v: &J) -> std::collections::HashMap<String, GhCommit> {
    let mut m = std::collections::HashMap::new();
    let arr = v
        .as_array()
        .or_else(|| v.get("commits").and_then(J::as_array))
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    for c in arr {
        let Some(sha) = s(c, &["sha"]) else { continue };
        m.insert(
            sha.to_string(),
            GhCommit {
                verified: c
                    .get("commit")
                    .and_then(|x| x.get("verification"))
                    .and_then(|x| x.get("verified"))
                    .and_then(J::as_bool)
                    .unwrap_or(false),
                author_login: s(c, &["author", "login"]).map(str::to_string),
                committer_login: s(c, &["committer", "login"]).map(str::to_string),
            },
        );
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rv(login: &str, state: &str, commit: &str) -> J {
        json!({"user":{"login":login,"type":"User"},"state":state,"commit_id":commit,"author_association":"MEMBER"})
    }

    #[test]
    fn approval_binds_to_the_head_and_the_latest_review() {
        let h = "h".repeat(40);
        let old = "o".repeat(40);
        let perms = json!({"lee": "write", "eve": "read", "dana": "admin", "pat": "write"});
        let mut r = ApprovalRules {
            pr_author: Some("dana"),
            permissions: Some(&perms),
            ..Default::default()
        };
        assert!(approval(&json!([rv("lee", "APPROVED", &h)]), &h, &r).0);
        let (ok, why) = approval(&json!([rv("lee", "APPROVED", &old)]), &h, &r);
        assert!(!ok && why.contains("earlier push"), "{why}");
        assert!(
            !approval(
                &json!([
                    rv("lee", "APPROVED", &h),
                    rv("lee", "CHANGES_REQUESTED", &h)
                ]),
                &h,
                &r
            )
            .0
        );
        assert!(
            approval(
                &json!([rv("lee", "APPROVED", &h), rv("lee", "COMMENTED", &h)]),
                &h,
                &r
            )
            .0
        );
        assert!(!approval(&json!([rv("dana", "APPROVED", &h)]), &h, &r).0);
        assert!(!approval(&json!([rv("copilot[bot]", "APPROVED", &h)]), &h, &r).0);
        // Read access is not enough; unknown permission is not enough.
        assert!(!approval(&json!([rv("eve", "APPROVED", &h)]), &h, &r).0);
        assert!(!approval(&json!([rv("zed", "APPROVED", &h)]), &h, &r).0);
        // Someone who pushed commits to the pull request may not approve it.
        r.pushers.insert("pat".into());
        let (ok, why) = approval(&json!([rv("pat", "APPROVED", &h)]), &h, &r);
        assert!(!ok && why.contains("committed"), "{why}");
    }
}
