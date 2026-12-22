//! Permissions from the CLI and MCP: roots, grants,
//! signed revocations, authority summaries and pre-push warnings.
//!
//! Roots come from `--roots`, else `.tenun/config` → `roots`. When neither is
//! set, summaries and warnings *assume* the issuers of proof-less grants are
//! roots (and say so); enforcement only ever uses configured roots.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;

use tenun_core::caps::{self, GrantStatus, DELEGATE};
use tenun_core::hash::{hex, unhex};
use tenun_core::{Change, ChangeBody, ChangeId, Op, OpRef, Repo};

use crate::config::Config;
use crate::remote::now_ms;
use crate::store::{short_key, Store};
use crate::{bail, Result};

pub type Key = [u8; 32];

pub fn parse_key(s: &str) -> Result<Key> {
    let s = s.trim();
    match unhex(s).and_then(|v| <[u8; 32]>::try_from(v).ok()) {
        Some(k) => Ok(k),
        None => bail!("bad key `{s}` (want 64 hex characters, as printed by `tenun whoami`)"),
    }
}

pub fn parse_keys(list: &str) -> Result<HashSet<Key>> {
    list.split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(parse_key)
        .collect()
}

/// Roots configured in `.tenun/config`.
pub fn config_roots(cfg: &Config) -> Result<HashSet<Key>> {
    cfg.roots.iter().map(|k| parse_key(k)).collect()
}

/// Roots to judge with: `explicit` (comma-separated), else the config's. If
/// neither is set, the roots implied by the grants are returned with
/// `assumed = true`.
pub fn effective_roots(
    repo: &Repo,
    cfg: &Config,
    explicit: Option<&str>,
) -> Result<(HashSet<Key>, bool)> {
    if let Some(e) = explicit {
        let r = parse_keys(e)?;
        if r.is_empty() {
            bail!("--roots needs at least one key");
        }
        return Ok((r, false));
    }
    let r = config_roots(cfg)?;
    if !r.is_empty() {
        return Ok((r, false));
    }
    Ok((caps::implied_roots(repo), true))
}

/// A display name for a key: the label of the newest grant naming it, else its short form.
pub fn label_of(repo: &Repo, k: &Key, me: Option<&Key>) -> String {
    if me == Some(k) {
        return format!("you ({})", short_key(k));
    }
    match repo.grants_to(k).last() {
        Some(g) if !g.label.trim().is_empty() => format!("{} ({})", g.label, short_key(k)),
        _ => format!("key {}", short_key(k)),
    }
}

pub fn grant_id(g: &OpRef) -> String {
    format!("{}:{}", g.change.short(), g.op)
}

fn scope_text(scope: &[String]) -> String {
    caps::scope_list_display(scope)
}

/// `in 7h 59m`, `3m ago`.
pub fn rel_time(at_ms: i64, now: i64) -> String {
    let d = (at_ms - now).abs() / 1000;
    let s = if d >= 86_400 {
        format!("{}d {}h", d / 86_400, (d % 86_400) / 3600)
    } else if d >= 3600 {
        format!("{}h {}m", d / 3600, (d % 3600) / 60)
    } else if d >= 60 {
        format!("{}m", d / 60)
    } else {
        format!("{d}s")
    };
    if at_ms >= now {
        format!("in {s}")
    } else {
        format!("{s} ago")
    }
}

fn status(repo: &Repo, g: &OpRef, roots: &HashSet<Key>, now: i64) -> GrantStatus {
    caps::grant_status(repo, g, roots, Some(now.max(0) as u64))
}

/// One grant, one line, plus its chain (root first).
pub fn grant_text(
    repo: &Repo,
    g: &caps::Grant,
    roots: &HashSet<Key>,
    me: Option<&Key>,
    now: i64,
) -> String {
    let st = status(repo, &g.id, roots, now);
    let exp = match g.not_after {
        Some(t) => format!("expires {}", rel_time(t as i64, now)),
        None => "no expiry".into(),
    };
    let why = match &st {
        GrantStatus::Invalid(e) => format!(" ({e})"),
        _ => String::new(),
    };
    let mut o = format!(
        "{}  to {}  scope {}  {}  {}  [{}{why}]",
        grant_id(&g.id),
        label_of(repo, &g.aud, me),
        scope_text(&g.scope),
        caps::actions_list(g.actions).join(","),
        exp,
        st.as_str()
    );
    // Chain, root first (structural, so invalid chains show where they break).
    let mut links = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = Some(g);
    while let Some(x) = cur {
        if !seen.insert(x.id) || links.len() > caps::MAX_CHAIN {
            break;
        }
        links.push(x);
        cur = x.proof.as_ref().and_then(|p| repo.grant(p));
    }
    links.reverse();
    let mut chain = Vec::new();
    if let Some(first) = links.first() {
        let tag = if roots.contains(&first.issuer) {
            "root "
        } else {
            ""
        };
        chain.push(format!("{tag}{}", label_of(repo, &first.issuer, me)));
    }
    for l in &links {
        chain.push(label_of(repo, &l.aud, me));
    }
    write!(o, "\n    chain: {}", chain.join(" -> ")).ok();
    for x in &links {
        for (r, by) in repo.revokes_of(&x.id) {
            if caps::revoke_valid(repo, by, &x.id, roots) {
                write!(
                    o,
                    "\n    revoked by {} in change {}",
                    label_of(repo, by, me),
                    r.short()
                )
                .ok();
            }
        }
    }
    o
}

fn roots_note(roots: &HashSet<Key>, assumed: bool) -> String {
    if assumed {
        if roots.is_empty() {
            "no roots configured (run `tenun roots add <pk>`; `tenun roots list --remote` shows the hub's)".into()
        } else {
            format!(
                "no roots configured; assuming the {} issuer(s) of proof-less grants are roots",
                roots.len()
            )
        }
    } else {
        format!("{} root(s) configured", roots.len())
    }
}

/// `tenun whoami` / `tenun_whoami`: what this key may do.
pub fn authority_text(repo: &Repo, me: &Key, roots: &HashSet<Key>, assumed: bool) -> String {
    let now = now_ms();
    let mut o = String::new();
    let st = caps::key_status(repo, me, roots, Some(now.max(0) as u64));
    writeln!(o, "authority: {st} ({})", roots_note(roots, assumed)).ok();
    if st == "root" {
        writeln!(
            o,
            "  you are a root: you may write anywhere, attest, grant and revoke"
        )
        .ok();
    }
    let gs = repo.grants_to(me);
    if gs.is_empty() && st != "root" {
        writeln!(o, "  no grants to this key in the local replica (pull first, or ask a root to run `tenun grant {}`)", hex(me)).ok();
    }
    let mut may_write = Vec::new();
    for g in &gs {
        writeln!(
            o,
            "  {}",
            grant_text(repo, g, roots, Some(me), now).replace('\n', "\n  ")
        )
        .ok();
        if status(repo, &g.id, roots, now) == GrantStatus::Valid && g.actions & caps::WRITE != 0 {
            may_write.extend(g.scope.iter().map(|p| caps::scope_display(p)));
        }
    }
    if !may_write.is_empty() {
        may_write.sort();
        may_write.dedup();
        writeln!(o, "  you may write: {}", may_write.join(", ")).ok();
    }
    o.trim_end().to_string()
}

/// `tenun grants`.
pub fn grants_text(
    repo: &Repo,
    roots: &HashSet<Key>,
    assumed: bool,
    agent: Option<&Key>,
    me: &Key,
) -> String {
    let now = now_ms();
    let gs: Vec<&caps::Grant> = repo
        .grants()
        .into_iter()
        .filter(|g| agent.is_none_or(|a| g.aud == *a))
        .collect();
    let mut o = format!("{} grant(s); {}\n", gs.len(), roots_note(roots, assumed));
    for g in gs {
        writeln!(o, "{}", grant_text(repo, g, roots, Some(me), now)).ok();
    }
    o.trim_end().to_string()
}

/// Grant id `<change id or ≥6-hex prefix>:<op>`.
pub fn find_grant(repo: &Repo, s: &str) -> Result<OpRef> {
    let Some((c, op)) = s.trim().rsplit_once(':') else {
        bail!("bad grant id `{s}` (want <change>:<op>, as shown by `tenun grants`)")
    };
    let change = crate::ops::find_change(repo, c)?;
    let op: u16 = op
        .parse()
        .map_err(|_| format!("bad op index in grant id `{s}`"))?;
    let g = OpRef { change, op };
    if repo.grant(&g).is_none() {
        bail!("{s} is not a grant");
    }
    Ok(g)
}

/// Sign a grant to `aud`. `proof`: explicit, else none if we are a root, else
/// the first of our valid DELEGATE grants that covers the request. Expiry is
/// clamped to the proof's.
#[allow(clippy::too_many_arguments)]
pub fn grant(
    s: &mut Store,
    roots: &HashSet<Key>,
    assumed: bool,
    aud: Key,
    label: &str,
    scope: Vec<String>,
    actions: u8,
    not_after: Option<i64>,
    proof: Option<OpRef>,
) -> Result<(Arc<Change>, String)> {
    if label.len() > tenun_core::change::MAX_LABEL {
        bail!(
            "label too long (max {} bytes)",
            tenun_core::change::MAX_LABEL
        );
    }
    let me = s.key.public();
    let now = now_ms();
    let mut scope: Vec<String> = scope.iter().map(|p| caps::normalize_scope(p)).collect();
    scope.sort();
    scope.dedup();
    if scope.is_empty() {
        bail!("give --scope (e.g. 'billing/**', or '**' for everything)");
    }
    if scope.len() > tenun_core::change::MAX_SCOPE {
        bail!("at most {} scope prefixes", tenun_core::change::MAX_SCOPE);
    }
    let mut notes = Vec::new();
    let fits = |g: &caps::Grant| {
        g.aud == me
            && g.actions & DELEGATE != 0
            && caps::scope_subset(&scope, &g.scope)
            && actions & !g.actions == 0
            && status(&s.repo, &g.id, roots, now) == GrantStatus::Valid
    };
    let proof = match proof {
        Some(p) => Some(p),
        None if roots.contains(&me) && !assumed => None,
        None => match s.repo.grants_to(&me).into_iter().find(|g| fits(g)) {
            Some(g) => Some(g.id),
            None if roots.contains(&me) || roots.is_empty() || assumed => {
                notes.push("signed as a root (no proof): the hub must list your key in its roots".to_string());
                None
            }
            None => bail!(
                "you are not a root and hold no valid DELEGATE grant covering scope {} with {}; see `tenun whoami`",
                scope_text(&scope),
                caps::actions_list(actions).join(",")
            ),
        },
    };
    let mut not_after = not_after.map(|t| t.max(0) as u64);
    if let Some(p) = proof.and_then(|p| s.repo.grant(&p).cloned()) {
        if let Some(pt) = p.not_after {
            if not_after.is_none_or(|t| t > pt) {
                notes.push(format!(
                    "expiry clamped to your own grant's ({})",
                    rel_time(pt as i64, now)
                ));
                not_after = Some(pt);
            }
        }
    }
    let op = Op::Grant {
        aud,
        label: label.to_string(),
        scope: scope.clone(),
        actions,
        not_after,
        proof,
    };
    let deps: Vec<ChangeId> = proof.map(|p| vec![p.change]).unwrap_or_default();
    let msg = format!(
        "grant {label}: {} ({})",
        scope_text(&scope),
        caps::actions_list(actions).join(",")
    );
    let body = ChangeBody {
        author: [0; 32],
        deps,
        ops: vec![op],
        msg,
    };
    let probe = s.key.sign(body.clone());
    let errs = caps::meta_op_errors(&s.repo, &probe, roots, Some(now.max(0) as u64));
    if !errs.is_empty() && !(assumed && proof.is_none()) {
        bail!("this grant would be invalid: {}", errs.join("; "));
    }
    let c = s.sign_and_append(body)?;
    let id = OpRef {
        change: c.id,
        op: 0,
    };
    let mut o = format!(
        "granted {} scope {} actions {} {} as grant {}:0",
        label_of(&s.repo, &aud, Some(&me)),
        scope_text(&scope),
        caps::actions_list(actions).join(","),
        not_after
            .map(|t| format!("expiring {}", rel_time(t as i64, now)))
            .unwrap_or_else(|| "with no expiry".into()),
        id.change.to_hex()
    );
    for n in notes {
        write!(o, "\nnote: {n}").ok();
    }
    o.push_str("\nrun `tenun push` to publish it");
    Ok((c, o))
}

/// Sign a Revoke for a grant id, or for every grant to an agent key that we may
/// revoke and that is not revoked yet. Deps: our heads (what we have seen stays),
/// minus heads the Delegated view excludes (so the revoke never waits on them).
pub fn revoke(
    s: &mut Store,
    roots: &HashSet<Key>,
    target: &str,
) -> Result<(Option<Arc<Change>>, String)> {
    let me = s.key.public();
    let targets: Vec<OpRef> = if target.contains(':') {
        let g = find_grant(&s.repo, target)?;
        if !caps::revoke_valid(&s.repo, &me, &g, roots) {
            bail!("you may not revoke {target}: only its issuer, an issuer above it in its chain, or a root can");
        }
        vec![g]
    } else {
        let aud = parse_key(target)?;
        let gs: Vec<OpRef> = s
            .repo
            .grants_to(&aud)
            .into_iter()
            .filter(|g| caps::revoke_valid(&s.repo, &me, &g.id, roots))
            .filter(|g| {
                !s.repo
                    .revokes_of(&g.id)
                    .iter()
                    .any(|(_, by)| caps::revoke_valid(&s.repo, by, &g.id, roots))
            })
            .map(|g| g.id)
            .collect();
        if gs.is_empty() {
            return Ok((
                None,
                format!(
                    "no unrevoked grant to {} that you may revoke",
                    label_of(&s.repo, &aud, Some(&me))
                ),
            ));
        }
        gs
    };
    let deps: Vec<ChangeId> = s
        .repo
        .heads()
        .into_iter()
        .filter(|h| {
            s.repo
                .get(h)
                .is_some_and(|c| roots.is_empty() || caps::authorize(&s.repo, c, roots).is_ok())
        })
        .collect();
    let deps = if deps.is_empty() {
        s.repo.heads()
    } else {
        deps
    };
    let ops: Vec<Op> = targets.iter().map(|g| Op::Revoke { grant: *g }).collect();
    let names: Vec<String> = targets.iter().map(grant_id).collect();
    let msg = format!("revoke {}", names.join(", "));
    let c = s.sign_and_append(ChangeBody {
        author: [0; 32],
        deps,
        ops,
        msg,
    })?;
    let o = format!(
        "revoked {} grant(s) ({}) in change {}; work already in your replica stays, anything not in its causal past is excluded\nrun `tenun push` to publish it",
        targets.len(),
        names.join(", "),
        c.id.short()
    );
    Ok((Some(c), o))
}

/// Warnings for freshly committed changes that our grants do not cover.
pub fn commit_warnings(repo: &Repo, cfg: &Config, made: &[Arc<Change>]) -> Vec<String> {
    let Ok((roots, assumed)) = effective_roots(repo, cfg, None) else {
        return vec![];
    };
    if (assumed && !repo.has_permission_ops()) || made.is_empty() {
        return vec![]; // this repository does not use permissions
    }
    let now = now_ms().max(0) as u64;
    let mut out = Vec::new();
    for c in made {
        if let Err(e) = caps::authorize_at(repo, c, &roots, now) {
            let paths = caps::touched_paths(repo, c)
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            out.push(format!(
                "warning: change {} ({paths}) is outside your grants: {e}. A hub that enforces permissions will reject it on push; \
                 run `tenun whoami` to see your scope, and ask a root to `tenun grant {}` if you need more",
                c.id.short(),
                hex(&c.body.author)
            ));
        }
    }
    if assumed && !out.is_empty() {
        out.push("(judged against the roots implied by the grants; configure real ones with `tenun roots add`)".into());
    }
    out
}

#[cfg(test)]
mod scope_text_tests {
    use super::scope_text;

    #[test]
    fn scopes_read_without_globs() {
        let t = |s: &[&str]| {
            scope_text(
                &s.iter()
                    .map(|x| tenun_core::caps::normalize_scope(x))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(t(&["hq/**", "README.md"]), "hq/, README.md");
        assert_eq!(t(&["**"]), "everything");
        assert_eq!(t(&["billing/core_*"]), "billing/core_*");
        assert!(!t(&["README.md", "docs/**"]).contains("**"));
    }
}
