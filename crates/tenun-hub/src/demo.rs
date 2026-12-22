//! Demo mode: a realistic payments codebase edited by a fleet of agents.
//!
//! History is generated in rounds. In each round a handful of agents edit
//! concurrently against the same snapshot (so their changes are genuinely
//! concurrent, exactly as separate replicas would produce), the round is
//! merged by set union, and CI attests the round. Accidental same-slot
//! collisions create real conflicts that later rounds resolve; a few
//! deliberate conflicts are left open at the end. A background task then
//! keeps the fleet working.
//!
//! Main-view hygiene: a change that fails CI is never used as a causal parent
//! by later work (agents rebuild on top of passing work), and only brand-new
//! helpers are ever "failing", so a failure never strands later changes.
//!
//! Permissions: dana@acme.dev and lee@acme.dev are the
//! repo's roots. Every agent works under a signed grant from its owner (or, for
//! one agent, a sub-grant delegated by another agent), scoped to its area; CI
//! holds ATTEST over everything, the Git bridge WRITE over everything. Work is
//! signed by an actor whose grant covers it. One agent tries to write outside
//! its scope and the hub rejects it; one agent's grant is revoked midway with
//! a signed Revoke op. The live loop renews grants before they expire.

use crate::Recover as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use tenun_core::caps;
use tenun_core::hash::hex;
use tenun_core::repo::{layout, Repo, Slot};
use tenun_core::{
    Change, ChangeBody, ChangeId, DefKind, Field, Keypair, Lineage, Op, OpRef, RefTarget, Target,
    Value,
};
use tenun_lang::{module_defs, order_key, parse_def, render_body, to_body};

use crate::pyedit::{function_edits, tune_constant};
use crate::state::{name_of, now_ms, write_value, AgentMeta, Kind, RepoState};
use crate::{events_for, Hub};

pub const REPO: &str = "acme/payments";
pub const DESCRIPTION: &str = "Payments service";

// ------------------------------------------------------------------ rng

#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }
    pub fn hot(&mut self, n: usize, skew: f64) -> usize {
        ((self.unit().powf(skew)) * n as f64) as usize % n.max(1)
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
}

// ------------------------------------------------------------------ codebase

pub const SOURCES: &[(&str, &str)] = &[
    (
        "util/money.py",
        r#"from decimal import Decimal, ROUND_HALF_EVEN

CENTS = Decimal("0.01")


def to_cents(amount):
    return int((Decimal(str(amount)) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN))


def from_cents(cents):
    return Decimal(cents) / 100


def round_money(amount):
    return Decimal(str(amount)).quantize(CENTS, rounding=ROUND_HALF_EVEN)


def format_money(cents, currency="USD"):
    symbol = {"USD": "$", "EUR": "€", "GBP": "£"}.get(currency, currency + " ")
    return f"{symbol}{from_cents(cents):,.2f}"
"#,
    ),
    (
        "billing/core.py",
        r#"import logging
import time

from billing.gateway import gateway
from util.money import round_money, to_cents

log = logging.getLogger(__name__)

MAX_RETRIES = 3
FEE_RATE = 0.029
FEE_FIXED_CENTS = 30


def compute_fee(amount_cents):
    return int(amount_cents * FEE_RATE) + FEE_FIXED_CENTS


def charge(customer_id, amount, currency="USD"):
    amount_cents = to_cents(round_money(amount))
    fee = compute_fee(amount_cents)
    result = gateway.charge(customer_id, amount_cents + fee, currency=currency)
    log.info("charged %s %s", customer_id, amount_cents)
    return result


def charge_with_retry(customer_id, amount, currency="USD"):
    for attempt in range(MAX_RETRIES):
        try:
            return charge(customer_id, amount, currency)
        except TimeoutError:
            time.sleep(2 ** attempt)
    raise RuntimeError("charge failed after retries")


def capture(charge_id):
    return gateway.capture(charge_id)


def void(charge_id, reason="requested_by_customer"):
    log.warning("voiding %s: %s", charge_id, reason)
    return gateway.void(charge_id)


def legacy_charge_v1(customer_id, amount):
    return gateway.charge(customer_id, int(amount * 100))
"#,
    ),
    (
        "billing/refunds.py",
        r#"import logging
from datetime import datetime, timedelta

from billing.gateway import gateway
from ledger.accounts import post_entry

log = logging.getLogger(__name__)

REFUND_WINDOW_DAYS = 30


def is_refundable(charge):
    age = datetime.utcnow() - charge.created_at
    return age <= timedelta(days=REFUND_WINDOW_DAYS) and not charge.disputed


def refund(charge, amount_cents=None, reason="requested_by_customer"):
    if not is_refundable(charge):
        raise ValueError("charge is outside the refund window")
    amount_cents = amount_cents or charge.amount_cents
    result = gateway.refund(charge.id, amount_cents)
    post_entry("refunds", -amount_cents, ref=charge.id)
    log.info("refunded %s (%s)", charge.id, reason)
    return result


def partial_refund(charge, amount_cents):
    if amount_cents >= charge.amount_cents:
        return refund(charge)
    return refund(charge, amount_cents=amount_cents, reason="partial")


def deprecated_refund_path(charge_id):
    return gateway.refund(charge_id, None)
"#,
    ),
    (
        "billing/invoices.py",
        r#"from datetime import date, timedelta

from util.money import format_money

NET_TERMS_DAYS = 30


class Invoice:
    def __init__(self, customer_id, lines, issued=None):
        self.customer_id = customer_id
        self.lines = lines
        self.issued = issued or date.today()

    @property
    def total_cents(self):
        return sum(line["amount_cents"] for line in self.lines)


def due_date(invoice):
    return invoice.issued + timedelta(days=NET_TERMS_DAYS)


def is_overdue(invoice, today=None):
    return (today or date.today()) > due_date(invoice)


def render_invoice_line(line):
    return f"{line['description']:<40} {format_money(line['amount_cents']):>12}"
"#,
    ),
    (
        "billing/subscriptions.py",
        r#"from billing.core import charge_with_retry
from billing.invoices import Invoice

PLANS = {"starter": 1900, "growth": 9900, "scale": 49900}
GRACE_PERIOD_DAYS = 7


def plan_price(plan):
    return PLANS[plan]


def renew(subscription):
    lines = [{"description": subscription.plan, "amount_cents": plan_price(subscription.plan)}]
    invoice = Invoice(subscription.customer_id, lines)
    return charge_with_retry(subscription.customer_id, invoice.total_cents / 100)


def prorate(plan, days_used, days_in_period=30):
    return int(plan_price(plan) * days_used / days_in_period)


def cancel(subscription, at_period_end=True):
    subscription.cancel_at_period_end = at_period_end
    return subscription
"#,
    ),
    (
        "ledger/accounts.py",
        r#"from collections import defaultdict
from dataclasses import dataclass


@dataclass
class Entry:
    account: str
    amount_cents: int
    ref: str = ""


_ledger = defaultdict(list)


def post_entry(account, amount_cents, ref=""):
    entry = Entry(account, amount_cents, ref)
    _ledger[account].append(entry)
    return entry


def balance(account):
    return sum(e.amount_cents for e in _ledger[account])


def transfer(src, dst, amount_cents, ref=""):
    if amount_cents <= 0:
        raise ValueError("transfer amount must be positive")
    post_entry(src, -amount_cents, ref)
    post_entry(dst, amount_cents, ref)


def reconcile(account, statement_total_cents):
    drift = balance(account) - statement_total_cents
    return {"account": account, "drift_cents": drift, "ok": drift == 0}
"#,
    ),
    (
        "fraud/rules.py",
        r#"from datetime import datetime

HIGH_RISK_COUNTRIES = {"KP", "IR", "SY"}
VELOCITY_LIMIT = 5
AMOUNT_THRESHOLD_CENTS = 500_000


def velocity_score(customer_id, recent_charges):
    count = sum(1 for c in recent_charges if c.customer_id == customer_id)
    return min(count / VELOCITY_LIMIT, 1.0)


def amount_score(amount_cents):
    return min(amount_cents / AMOUNT_THRESHOLD_CENTS, 1.0)


def country_score(country):
    return 1.0 if country in HIGH_RISK_COUNTRIES else 0.0


def score_transaction(txn, recent_charges=()):
    score = 0.5 * amount_score(txn.get("amount_cents", 0))
    score += 0.3 * velocity_score(txn.get("customer_id"), recent_charges)
    score += 0.2 * country_score(txn.get("country", ""))
    return round(score, 3)


def is_night_time(ts):
    return datetime.fromtimestamp(ts).hour < 6
"#,
    ),
    (
        "api/routes.py",
        r#"from flask import Blueprint, jsonify, request

from billing.core import capture, charge_with_retry
from billing.refunds import refund
from fraud.rules import score_transaction

bp = Blueprint("payments", __name__)


@bp.post("/charges")
def create_charge():
    body = request.get_json()
    risk = score_transaction(body)
    if risk > 0.8:
        return jsonify({"error": "declined", "risk": risk}), 402
    result = charge_with_retry(body["customer_id"], body["amount"], body.get("currency", "USD"))
    return jsonify(result), 201


@bp.post("/charges/<charge_id>/capture")
def capture_charge(charge_id):
    return jsonify(capture(charge_id))


@bp.post("/refunds")
def create_refund():
    body = request.get_json()
    return jsonify(refund(body["charge"], body.get("amount_cents"))), 201


@bp.get("/health")
def health():
    return jsonify({"ok": True})
"#,
    ),
    (
        "notify/email.py",
        r#"import logging

from notify.templates import render_template
from util.money import format_money

log = logging.getLogger(__name__)

SENDER = "billing@acme.dev"


def send_email(to, subject, html):
    log.info("sending %r to %s", subject, to)
    return {"to": to, "from": SENDER, "subject": subject, "html": html}


def send_receipt(customer, charge):
    html = render_template("receipt.html", customer=customer, amount=format_money(charge.amount_cents))
    return send_email(customer.email, "Your Acme receipt", html)


def send_refund_notice(customer, refund):
    html = render_template("refund.html", customer=customer, amount=format_money(refund.amount_cents))
    return send_email(customer.email, "Your refund is on its way", html)


def send_dunning(customer, attempt):
    subject = "Payment failed" if attempt == 1 else f"Payment failed (attempt {attempt})"
    return send_email(customer.email, subject, render_template("dunning.html", customer=customer))
"#,
    ),
];

/// (module, name, source, commit message)
const HELPERS: &[(&str, &str, &str, &str)] = &[
    ("billing/core.py", "idempotency_key", "def idempotency_key(customer_id, amount_cents, currency=\"USD\"):\n    return f\"{customer_id}:{amount_cents}:{currency}\"", "add idempotency_key() so retried charges are not double-billed"),
    ("billing/core.py", "is_retryable", "def is_retryable(error):\n    return isinstance(error, (TimeoutError, ConnectionError))", "add is_retryable() helper for gateway errors"),
    ("billing/core.py", "charge_summary", "def charge_summary(result):\n    return {\"id\": result[\"id\"], \"status\": result.get(\"status\", \"pending\")}", "add charge_summary() for API responses"),
    ("util/money.py", "clamp_cents", "def clamp_cents(cents, lo=0, hi=10_000_000):\n    return max(lo, min(cents, hi))", "add clamp_cents()"),
    ("util/money.py", "same_currency", "def same_currency(a, b):\n    return a.upper() == b.upper()", "add same_currency() helper"),
    ("util/money.py", "parse_amount", "def parse_amount(text):\n    return round_money(text.replace(\",\", \"\").lstrip(\"$\"))", "add parse_amount() for user-entered amounts"),
    ("ledger/accounts.py", "entries_for", "def entries_for(account, ref=None):\n    return [e for e in _ledger[account] if ref is None or e.ref == ref]", "add entries_for() ledger query"),
    ("ledger/accounts.py", "total_volume", "def total_volume(accounts):\n    return sum(abs(balance(a)) for a in accounts)", "add total_volume() for reporting"),
    ("fraud/rules.py", "is_high_risk", "def is_high_risk(txn, threshold=0.8):\n    return score_transaction(txn) > threshold", "add is_high_risk() wrapper"),
    ("fraud/rules.py", "bin_country_mismatch", "def bin_country_mismatch(card_country, ip_country):\n    return card_country != ip_country", "add bin_country_mismatch() signal"),
    ("fraud/rules.py", "explain_score", "def explain_score(txn):\n    return {\"amount\": amount_score(txn.get(\"amount_cents\", 0)), \"country\": country_score(txn.get(\"country\", \"\"))}", "add explain_score() for support tooling"),
    ("notify/email.py", "send_payment_failed", "def send_payment_failed(customer, charge):\n    return send_dunning(customer, attempt=1)", "add send_payment_failed() notification"),
    ("notify/email.py", "mask_email", "def mask_email(address):\n    user, _, domain = address.partition(\"@\")\n    return user[:1] + \"***@\" + domain", "add mask_email() so logs do not leak addresses"),
    ("api/routes.py", "get_charge", "@bp.get(\"/charges/<charge_id>\")\ndef get_charge(charge_id):\n    return jsonify({\"id\": charge_id})", "add GET /charges/<id> endpoint"),
    ("api/routes.py", "readiness", "@bp.get(\"/ready\")\ndef readiness():\n    return jsonify({\"ready\": True})", "add /ready probe for the load balancer"),
    ("billing/refunds.py", "max_refundable", "def max_refundable(charge):\n    return charge.amount_cents - charge.refunded_cents", "add max_refundable()"),
    ("billing/invoices.py", "days_overdue", "def days_overdue(invoice, today=None):\n    return max(((today or date.today()) - due_date(invoice)).days, 0)", "add days_overdue()"),
    ("billing/subscriptions.py", "is_in_grace_period", "def is_in_grace_period(subscription, today):\n    return (today - subscription.failed_at).days <= GRACE_PERIOD_DAYS", "add is_in_grace_period()"),
    ("billing/subscriptions.py", "annual_price", "def annual_price(plan, discount=0.15):\n    return int(plan_price(plan) * 12 * (1 - discount))", "add annual_price() with default discount"),
];

/// (module, from, alternatives)
const RENAMES: &[(&str, &str, &[&str])] = &[
    ("billing/core.py", "charge", &["charge_usd", "charge_card"]),
    ("billing/core.py", "compute_fee", &["processing_fee"]),
    ("billing/refunds.py", "is_refundable", &["can_refund"]),
    ("billing/refunds.py", "partial_refund", &["refund_partial"]),
    ("fraud/rules.py", "amount_score", &["amount_risk"]),
    ("fraud/rules.py", "country_score", &["geo_risk"]),
    ("notify/email.py", "send_dunning", &["send_dunning_email"]),
    ("billing/subscriptions.py", "prorate", &["prorated_amount"]),
    ("billing/invoices.py", "due_date", &["invoice_due_date"]),
    ("ledger/accounts.py", "transfer", &["transfer_funds"]),
    ("ledger/accounts.py", "reconcile", &["reconcile_account"]),
];

/// (name, from module, to module)
const MOVES: &[(&str, &str, &str)] = &[
    (
        "render_invoice_line",
        "billing/invoices.py",
        "util/formatting.py",
    ),
    ("mask_email", "notify/email.py", "util/formatting.py"),
    ("processing_fee", "billing/core.py", "billing/fees.py"),
    ("compute_fee", "billing/core.py", "billing/fees.py"),
    ("same_currency", "util/money.py", "util/currency.py"),
];

/// (module, name): legacy code and unused helpers.
const DELETES: &[(&str, &str)] = &[
    ("billing/core.py", "legacy_charge_v1"),
    ("fraud/rules.py", "bin_country_mismatch"),
    ("billing/core.py", "charge_summary"),
    ("util/money.py", "clamp_cents"),
    ("api/routes.py", "readiness"),
];

/// Kept untouched by structural edits so the final, deliberate conflicts have targets.
const RESERVED: &[&str] = &[
    "velocity_score",
    "deprecated_refund_path",
    "is_night_time",
    "FEE_RATE",
];

// ------------------------------------------------------------------ roster

pub struct Actor {
    pub key: Keypair,
    pub label: String,
    pub kind: Kind,
    pub owner: Option<&'static str>,
    pub scope: &'static str,
}

pub fn roster() -> Vec<Actor> {
    let mut v = Vec::new();
    let scopes = [
        "billing/**",
        "billing/**",
        "fraud/**",
        "**",
        "ledger/**",
        "api/**",
        "notify/**",
        "util/**",
        "**",
    ];
    let mut push = |label: String, kind: Kind, owner: Option<&'static str>, scope: &'static str| {
        let i = v.len() as u64;
        v.push(Actor {
            key: Keypair::derive("weft demo actor", i),
            label,
            kind,
            owner,
            scope,
        });
    };
    push("dana@acme.dev".into(), Kind::Human, None, "**");
    push("lee@acme.dev".into(), Kind::Human, None, "**");
    push(
        "ci (github-actions)".into(),
        Kind::Ci,
        Some("dana@acme.dev"),
        "**",
    );
    push(
        "git-bridge".into(),
        Kind::Bridge,
        Some("lee@acme.dev"),
        "**",
    );
    let mut i = 0;
    for (fam, nums) in [
        (
            "claude-code",
            &[3u32, 7, 11, 14, 17, 19, 21, 26, 31, 34, 38, 42, 45, 52][..],
        ),
        ("codex", &[2, 3, 5, 8, 9, 12, 15, 21, 27, 33][..]),
        ("cursor", &[1, 4, 6, 8, 10, 13, 16, 23][..]),
    ] {
        for n in nums {
            let owner = if i % 2 == 0 {
                "dana@acme.dev"
            } else {
                "lee@acme.dev"
            };
            // DELEGATE_TO works under a sub-grant from DELEGATOR (dana's agent).
            let owner = if format!("{fam} #{n}") == DELEGATE_TO {
                "dana@acme.dev"
            } else {
                owner
            };
            push(
                format!("{fam} #{n}"),
                Kind::Agent,
                Some(owner),
                scopes[i % scopes.len()],
            );
            i += 1;
        }
    }
    v
}

fn expiry_for(a: &Actor, i: usize, now: i64) -> Option<i64> {
    if a.kind == Kind::Agent && !i.is_multiple_of(3) {
        Some(now + (4 + (i as i64 * 7) % 44) * 3_600_000)
    } else {
        None
    }
}

fn meta_for(a: &Actor, i: usize, now: i64) -> AgentMeta {
    AgentMeta {
        key: hex(&a.key.public()),
        label: a.label.clone(),
        kind: a.kind,
        owner: a.owner.map(|s| s.to_string()),
        scope: Some(a.scope.to_string()),
        expires: expiry_for(a, i, now),
        revoked: false,
        revoked_at: None,
        grandfathered: vec![],
    }
}

/// The two roots of the demo repository.
pub fn root_keys(actors: &[Actor]) -> HashSet<[u8; 32]> {
    actors
        .iter()
        .filter(|a| a.kind == Kind::Human)
        .map(|a| a.key.public())
        .collect()
}

/// The agent whose grant is delegated by another agent (a two-link chain), and its delegator.
const DELEGATOR: &str = "claude-code #3";
const DELEGATE_TO: &str = "claude-code #7";
/// The agent whose grant is revoked midway (signed Revoke by its owner).
pub const REVOKED: &str = "codex #27";
/// The agent that tries to write outside its scope (rejected by the hub).
pub const STRAY: &str = "cursor #13";

/// What an actor may do: (scope prefixes, actions).
fn grant_terms(a: &Actor) -> (Vec<String>, u8) {
    match a.kind {
        Kind::Ci => (vec![String::new()], caps::ATTEST),
        Kind::Bridge => (vec![String::new()], caps::WRITE),
        _ => {
            let d = if a.label == DELEGATOR {
                caps::DELEGATE
            } else {
                0
            };
            (vec![caps::normalize_scope(a.scope)], caps::WRITE | d)
        }
    }
}

fn grant_op(a: &Actor, not_after: Option<i64>, proof: Option<OpRef>) -> Op {
    let (scope, actions) = grant_terms(a);
    Op::Grant {
        aud: a.key.public(),
        label: a.label.clone(),
        scope,
        actions,
        not_after: not_after.map(|t| t.max(0) as u64),
        proof,
    }
}

/// Grant changes for the whole roster: one per root (its own agents, CI or the
/// bridge), plus one sub-grant from DELEGATOR to DELEGATE_TO. Returns the changes
/// (in insertion order) and each actor's grant id.
pub fn roster_grants(actors: &[Actor], now: i64) -> (Vec<Arc<Change>>, BTreeMap<String, OpRef>) {
    let mut out = Vec::new();
    let mut ids = BTreeMap::new();
    let mut parent_expiry = None;
    for root in actors.iter().filter(|a| a.kind == Kind::Human) {
        let mut ops = Vec::new();
        let mut who = Vec::new();
        for (i, a) in actors.iter().enumerate() {
            if a.kind == Kind::Human
                || a.owner != Some(root.label.as_str())
                || a.label == DELEGATE_TO
            {
                continue;
            }
            let na = expiry_for(a, i, now);
            if a.label == DELEGATOR {
                parent_expiry = Some(na);
            }
            ops.push(grant_op(a, na, None));
            who.push(a.label.clone());
        }
        let c = sign(
            root,
            vec![],
            ops,
            format!("grant {} agents their scopes ({})", who.len(), root.label),
        );
        for (j, l) in who.into_iter().enumerate() {
            ids.insert(
                l,
                OpRef {
                    change: c.id,
                    op: j as u16,
                },
            );
        }
        out.push(c);
    }
    if let (Some(p), Some(pe)) = (ids.get(DELEGATOR).copied(), parent_expiry) {
        let (i, d) = actors
            .iter()
            .enumerate()
            .find(|(_, a)| a.label == DELEGATE_TO)
            .expect("delegate");
        let na = match (expiry_for(d, i, now), pe) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, None) => x,
            (None, y) => y,
        };
        let from = find(actors, DELEGATOR);
        let c = sign(
            from,
            vec![p.change],
            vec![grant_op(d, na, Some(p))],
            format!("delegate billing/ to {DELEGATE_TO}"),
        );
        ids.insert(
            DELEGATE_TO.to_string(),
            OpRef {
                change: c.id,
                op: 0,
            },
        );
        out.push(c);
    }
    (out, ids)
}

/// Sign as `who` if its grant covers the change, else as the first authorized
/// actor of `pool` (from a random start), else as a human root.
#[allow(clippy::too_many_arguments)]
fn sign_ok(
    repo: &Repo,
    roots: &HashSet<[u8; 32]>,
    now: Option<u64>,
    who: &Actor,
    pool: &[&Actor],
    humans: &[&Actor],
    rng: &mut Rng,
    deps: Vec<ChangeId>,
    ops: Vec<Op>,
    msg: String,
) -> Arc<Change> {
    let ok = |c: &Change| {
        roots.is_empty()
            || match now {
                Some(n) => caps::authorize_at(repo, c, roots, n).is_ok(),
                None => caps::authorize(repo, c, roots).is_ok(),
            }
    };
    let c = sign(who, deps.clone(), ops.clone(), msg.clone());
    if ok(&c) || roots.contains(&who.key.public()) {
        return c;
    }
    if !pool.is_empty() {
        let start = rng.below(pool.len());
        for k in 0..pool.len() {
            let a = pool[(start + k) % pool.len()];
            let c = sign(a, deps.clone(), ops.clone(), msg.clone());
            if ok(&c) {
                return c;
            }
        }
    }
    sign(humans[rng.below(humans.len())], deps, ops, msg)
}

fn find<'a>(actors: &'a [Actor], label: &str) -> &'a Actor {
    actors.iter().find(|a| a.label == label).expect("actor")
}

// ------------------------------------------------------------------ planning

fn scope_ok(scope: &str, module: &str) -> bool {
    scope == "**" || module.starts_with(scope.trim_end_matches("**"))
}

fn module_dot(m: &str) -> String {
    m.trim_end_matches(".py").replace('/', ".")
}

fn body_of(repo: &Repo, l: &Lineage) -> Option<Arc<tenun_core::Body>> {
    match repo.slot(l, Field::Body)? {
        Slot::Resolved(w) => match w.value {
            Value::Body(b) => Some(b),
            _ => None,
        },
        Slot::Conflict(_) => None,
    }
}

fn resolver(defs: &[(Lineage, Arc<str>, Arc<str>)]) -> impl Fn(&str) -> Option<RefTarget> + '_ {
    move |n: &str| {
        defs.iter()
            .find(|(_, dn, _)| &**dn == n)
            .map(|(l, _, _)| RefTarget::Def(*l))
    }
}

fn order_between(a: Option<&str>, b: Option<&str>) -> String {
    let pa = a.and_then(|s| s.parse::<u64>().ok().filter(|_| s.len() == 8));
    let pb = b.and_then(|s| s.parse::<u64>().ok().filter(|_| s.len() == 8));
    match (pa, pb) {
        (Some(x), Some(y)) if y > x + 1 => format!("{:08}", (x + y) / 2),
        (Some(x), None) if x + 1024 < 100_000_000 => format!("{:08}", x + 1024),
        (None, Some(y)) if y > 1 => format!("{:08}", y / 2),
        (None, None) => order_key(0).to_string(),
        _ => format!("{}5", a.unwrap_or("0")),
    }
}

pub struct Plan {
    pub ops: Vec<Op>,
    pub msg: String,
    pub slots: Vec<(Lineage, Field)>,
    pub names: Vec<String>,
    pub add: bool,
}

#[derive(Default)]
pub struct Ctx {
    /// Changes that failed (or will fail) CI: never used as parents.
    pub doomed: HashSet<ChangeId>,
    /// Lineages created by failed changes: never edited.
    pub quarantine: HashSet<Lineage>,
    pub claimed: HashSet<(Lineage, Field)>,
    pub claimed_names: HashSet<String>,
    pub allow_collide: bool,
    pub keep_reserved: bool,
    /// Live ticks so far.
    pub ticks: u64,
}

impl Ctx {
    fn free(&self, l: &Lineage, f: Field) -> bool {
        !self.quarantine.contains(l) && (self.allow_collide || !self.claimed.contains(&(*l, f)))
    }
    fn reserved(&self, name: &str) -> bool {
        self.keep_reserved && RESERVED.contains(&name)
    }
}

fn set(l: Lineage, f: Field, value: Value, repo: &Repo) -> Op {
    Op::Set {
        target: Target::Def(l),
        field: f,
        value,
        base: repo.frontier(&l, f),
    }
}

fn body_value(repo: &Repo, module: &str, text: &str, expect_name: &str) -> Option<Value> {
    let s = parse_def(&tenun_lang::PYTHON, text).ok()?;
    if s.name != expect_name {
        return None;
    }
    let defs = module_defs(repo, module);
    let body = to_body(&s, &resolver(&defs));
    Some(Value::Body(Arc::new(body)))
}

/// All instrumentation-style body edits for one function lineage.
fn body_edits(repo: &Repo, l: &Lineage, module: &str) -> Vec<(Value, String)> {
    let Some(b) = body_of(repo, l) else {
        return vec![];
    };
    let name = name_of(repo, l);
    let text = render_body(repo, &b);
    let has_log = module_defs(repo, module)
        .iter()
        .any(|(_, n, _)| &**n == "log");
    let mut out = Vec::new();
    match b.kind {
        DefKind::Function => {
            for (t, m) in function_edits(&text, &module_dot(module), has_log) {
                if let Some(v) = body_value(repo, module, &t, &name) {
                    out.push((v, m));
                }
            }
        }
        DefKind::Assign => {
            let orig = seed_constant(&name);
            for p in 0..4 {
                if let Some((t, m)) = tune_constant(&text, p) {
                    // Keep tuning within a plausible band around the original value.
                    let v = t.split_once(" = ").and_then(|(_, r)| {
                        r.split('#')
                            .next()?
                            .trim()
                            .replace('_', "")
                            .parse::<f64>()
                            .ok()
                    });
                    if let (Some(o), Some(v)) = (orig, v) {
                        if v < o * 0.6 || v > o * 1.8 {
                            continue;
                        }
                    }
                    if let Some(v) = body_value(repo, module, &t, &name) {
                        if !out.iter().any(|(_, mm)| *mm == m) {
                            out.push((v, m));
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Numeric value of a constant in the seed codebase.
fn seed_constant(name: &str) -> Option<f64> {
    let prefix = format!("{name} = ");
    SOURCES
        .iter()
        .flat_map(|(_, src)| src.lines())
        .find_map(|l| {
            l.strip_prefix(&prefix)?
                .trim()
                .replace('_', "")
                .parse()
                .ok()
        })
}

fn plan_body(repo: &Repo, mods: &[String], rng: &mut Rng, ctx: &Ctx, consts: bool) -> Option<Plan> {
    // Candidates across every module in scope, so one-definition modules are not over-edited.
    let mut cands: Vec<(Lineage, String)> = Vec::new();
    for module in mods {
        for (l, n, _) in module_defs(repo, module) {
            if ctx.free(&l, Field::Body)
                && !(ctx.keep_reserved && consts && RESERVED.contains(&&*n))
                && body_of(repo, &l).is_some_and(|b| {
                    if consts {
                        b.kind == DefKind::Assign
                    } else {
                        b.kind == DefKind::Function
                    }
                })
            {
                cands.push((l, module.clone()));
            }
        }
    }
    for _ in 0..6 {
        if cands.is_empty() {
            return None;
        }
        let (l, module) = cands[rng.below(cands.len())].clone();
        let edits = body_edits(repo, &l, &module);
        if edits.is_empty() {
            continue;
        }
        let (v, msg) = edits[rng.below(edits.len())].clone();
        return Some(Plan {
            ops: vec![set(l, Field::Body, v, repo)],
            msg,
            slots: vec![(l, Field::Body)],
            names: vec![],
            add: false,
        });
    }
    None
}

fn live_by_name(repo: &Repo, module: &str, name: &str) -> Option<Lineage> {
    module_defs(repo, module)
        .into_iter()
        .find(|(_, n, _)| &**n == name)
        .map(|(l, _, _)| l)
}

fn plan_add(repo: &Repo, mods: &[String], rng: &mut Rng, ctx: &Ctx) -> Option<Plan> {
    let live_names: HashSet<String> = repo
        .live()
        .iter()
        .filter_map(|l| repo.name(l))
        .map(|n| n.to_string())
        .collect();
    let cands: Vec<&(&str, &str, &str, &str)> = HELPERS
        .iter()
        .filter(|(m, n, _, _)| {
            mods.iter().any(|x| x == m)
                && !live_names.contains(*n)
                && !ctx.claimed_names.contains(*n)
        })
        .collect();
    if cands.is_empty() {
        return None;
    }
    let (module, name, src, msg) = **rng.pick(&cands);
    let defs = module_defs(repo, module);
    let s = parse_def(&tenun_lang::PYTHON, src).ok()?;
    let body = to_body(&s, &resolver(&defs));
    let i = rng.below(defs.len() + 1);
    let a = if i == 0 { None } else { Some(&*defs[i - 1].2) };
    let b = defs.get(i).map(|d| &*d.2);
    let order = order_between(a, b);
    Some(Plan {
        ops: vec![
            Op::Create,
            Op::Set {
                target: Target::Local(0),
                field: Field::Body,
                value: Value::Body(Arc::new(body)),
                base: vec![],
            },
            Op::Set {
                target: Target::Local(0),
                field: Field::Name,
                value: Value::Name(name.into()),
                base: vec![],
            },
            Op::Set {
                target: Target::Local(0),
                field: Field::Loc,
                value: Value::Loc {
                    module: module.into(),
                    order: order.into(),
                },
                base: vec![],
            },
        ],
        msg: msg.to_string(),
        slots: vec![],
        names: vec![name.to_string()],
        add: true,
    })
}

fn plan_rename(repo: &Repo, mods: &[String], rng: &mut Rng, ctx: &Ctx) -> Option<Plan> {
    let mut cands = Vec::new();
    for (m, from, tos) in RENAMES {
        if !mods.iter().any(|x| x == m) || ctx.reserved(from) {
            continue;
        }
        if let Some(l) = live_by_name(repo, m, from) {
            if ctx.free(&l, Field::Name) && body_of(repo, &l).is_some() {
                cands.push((l, *from, *tos));
            }
        }
    }
    if cands.is_empty() {
        return None;
    }
    let (l, from, tos) = cands[rng.below(cands.len())];
    let to = *rng.pick(tos);
    if ctx.claimed_names.contains(to) {
        return None;
    }
    Some(Plan {
        ops: vec![set(l, Field::Name, Value::Name(to.into()), repo)],
        msg: format!("rename {from} -> {to}"),
        slots: vec![(l, Field::Name)],
        names: vec![to.to_string()],
        add: false,
    })
}

fn plan_move(repo: &Repo, mods: &[String], rng: &mut Rng, ctx: &Ctx) -> Option<Plan> {
    let lay = layout(repo);
    let mut cands = Vec::new();
    for (name, from, to) in MOVES {
        if !mods.iter().any(|x| x == from) || ctx.reserved(name) {
            continue;
        }
        if let Some(l) = live_by_name(repo, from, name) {
            if ctx.free(&l, Field::Loc) && body_of(repo, &l).is_some() {
                cands.push((l, *name, *to));
            }
        }
    }
    if cands.is_empty() {
        return None;
    }
    let (l, name, to) = cands[rng.below(cands.len())];
    let last = lay
        .get(to)
        .and_then(|v| v.last())
        .map(|(o, _)| o.to_string());
    let order = order_between(last.as_deref(), None);
    Some(Plan {
        ops: vec![set(
            l,
            Field::Loc,
            Value::Loc {
                module: to.into(),
                order: order.into(),
            },
            repo,
        )],
        msg: format!("move {name}() to {to}"),
        slots: vec![(l, Field::Loc)],
        names: vec![],
        add: false,
    })
}

fn plan_delete(repo: &Repo, mods: &[String], rng: &mut Rng, ctx: &Ctx) -> Option<Plan> {
    let mut cands = Vec::new();
    for (m, name) in DELETES {
        if !mods.iter().any(|x| x == m) {
            continue;
        }
        if let Some(l) = live_by_name(repo, m, name) {
            if ctx.free(&l, Field::Body) && body_of(repo, &l).is_some() {
                cands.push((l, *name));
            }
        }
    }
    if cands.is_empty() {
        return None;
    }
    let (l, name) = cands[rng.below(cands.len())];
    let msg = if name.starts_with("legacy") {
        format!("delete {name}() (no callers since v2 gateway)")
    } else {
        format!("remove unused helper {name}()")
    };
    Some(Plan {
        ops: vec![set(l, Field::Body, Value::Tombstone, repo)],
        msg,
        slots: vec![(l, Field::Body)],
        names: vec![],
        add: false,
    })
}

/// One structural edit by an actor with the given scope.
pub fn plan_edit(repo: &Repo, scope: &str, rng: &mut Rng, ctx: &Ctx) -> Option<Plan> {
    let lay = layout(repo);
    let mut mods: Vec<String> = lay
        .keys()
        .filter(|m| scope_ok(scope, m))
        .map(|m| m.to_string())
        .collect();
    if mods.is_empty() {
        mods = lay.keys().map(|m| m.to_string()).collect();
    }
    let roll = rng.below(100);
    let first = match roll {
        0..=61 => plan_body(repo, &mods, rng, ctx, false),
        62..=71 => plan_body(repo, &mods, rng, ctx, true),
        72..=79 => plan_add(repo, &mods, rng, ctx),
        80..=86 => plan_rename(repo, &mods, rng, ctx),
        87..=91 => plan_move(repo, &mods, rng, ctx),
        _ => plan_delete(repo, &mods, rng, ctx),
    };
    first.or_else(|| plan_body(repo, &mods, rng, ctx, false))
}

/// Resolve one conflicted slot the way an agent would: 3-way merge two body
/// edits when they merge cleanly, otherwise keep one candidate.
pub fn plan_resolve(
    repo: &Repo,
    l: &Lineage,
    f: Field,
    rng: &mut Rng,
    label_of: &dyn Fn(&ChangeId) -> String,
) -> Option<Plan> {
    let ws = match repo.slot(l, f)? {
        Slot::Conflict(ws) => ws,
        _ => return None,
    };
    let name = name_of(repo, l);
    let base_of = |w: &tenun_core::Write| -> Option<OpRef> {
        match repo.get(&w.at.change)?.body.ops.get(w.at.op as usize)? {
            Op::Set { base, .. } => base.first().copied(),
            _ => None,
        }
    };
    let mut chosen: Option<(Value, String)> = None;
    if f == Field::Body && ws.len() == 2 {
        if let (Value::Body(a), Value::Body(b)) = (&ws[0].value, &ws[1].value) {
            let shared = base_of(&ws[0]).filter(|x| Some(*x) == base_of(&ws[1]));
            if let Some((_, Value::Body(o))) = shared.and_then(|x| write_value(repo, &x)) {
                let (to, ta, tb) = (
                    render_body(repo, &o) + "\n",
                    render_body(repo, a) + "\n",
                    render_body(repo, b) + "\n",
                );
                if let Ok(m) = diffy::merge(&to, &ta, &tb) {
                    let module = crate::state::module_of(repo, l);
                    if let Some(v) = body_value(repo, &module, m.trim_end(), &name) {
                        chosen = Some((v, "merge both edits (clean 3-way merge)".into()));
                    }
                }
            }
        }
    }
    let chosen = match chosen {
        Some(c) => c,
        None => {
            let i = match ws.iter().position(|w| w.value != Value::Tombstone) {
                Some(i) if rng.chance(0.7) => i,
                _ => rng.below(ws.len()),
            };
            let w = &ws[i];
            let who = label_of(&w.at.change);
            let how = match &w.value {
                Value::Tombstone => format!("accept {who}'s delete"),
                Value::Name(n) => format!("keep {who}'s name `{n}`"),
                Value::Loc { module, .. } => format!("keep it in {module} ({who})"),
                Value::Body(_) => format!("keep {who}'s version"),
            };
            (w.value.clone(), how)
        }
    };
    let what = if f == Field::Body {
        format!("{name}()")
    } else {
        format!("{} of {name}", crate::state::field_str(f))
    };
    Some(Plan {
        ops: vec![set(*l, f, chosen.0, repo)],
        msg: format!("resolve conflict in {what}: {}", chosen.1),
        slots: vec![(*l, f)],
        names: vec![],
        add: false,
    })
}

fn policy_shape_is_code(c: &Change) -> bool {
    tenun_core::policy::shape(c) == tenun_core::policy::Shape::Code
}

/// The demo repository's fixed id, so the generated history is the same on every hub.
pub fn demo_repo_id() -> tenun_core::RepoId {
    tenun_core::Hash::keyed("tenun demo repo id", REPO.as_bytes()).digest
}

fn sign(actor: &Actor, deps: Vec<ChangeId>, ops: Vec<Op>, msg: String) -> Arc<Change> {
    Arc::new(actor.key.sign_in(
        &demo_repo_id(),
        ChangeBody {
            author: [0; 32],
            deps,
            ops,
            msg,
        },
    ))
}

fn clean_heads(repo: &Repo, ctx: &Ctx, excluded: &dyn Fn(&ChangeId) -> bool) -> Vec<ChangeId> {
    let h: Vec<ChangeId> = repo
        .heads()
        .into_iter()
        .filter(|id| !ctx.doomed.contains(id) && !excluded(id))
        .collect();
    if h.is_empty() {
        repo.heads()
    } else {
        h
    }
}

/// CI attestation of `subjects`; failing ones are `doomed`.
fn ci_change(
    ci: &Actor,
    subjects: &[ChangeId],
    doomed: &HashSet<ChangeId>,
    fallback_deps: Vec<ChangeId>,
) -> Vec<Arc<Change>> {
    let mut out = Vec::new();
    for chunk in subjects.chunks(64) {
        let ops: Vec<Op> = chunk
            .iter()
            .map(|s| Op::Attest {
                subject: *s,
                kind: "tests".into(),
                pass: !doomed.contains(s),
            })
            .collect();
        let passing: Vec<ChangeId> = chunk
            .iter()
            .filter(|s| !doomed.contains(s))
            .copied()
            .collect();
        let failing: Vec<&ChangeId> = chunk.iter().filter(|s| doomed.contains(s)).collect();
        let msg = if failing.is_empty() {
            format!(
                "ci: tests passed ({} change{}, run #{})",
                chunk.len(),
                if chunk.len() == 1 { "" } else { "s" },
                4000 + chunk[0].digest[0] as u32 * 7
            )
        } else {
            format!(
                "ci: tests FAILED for {} ({} of {} changes)",
                failing
                    .iter()
                    .map(|f| f.short())
                    .collect::<Vec<_>>()
                    .join(", "),
                failing.len(),
                chunk.len()
            )
        };
        let deps = if passing.is_empty() {
            fallback_deps.clone()
        } else {
            passing
        };
        out.push(sign(ci, deps, ops, msg));
    }
    out
}

// ------------------------------------------------------------------ history

const ROUNDS: usize = 170;

/// Create and populate the demo repository if it does not exist yet.
pub fn ensure(hub: &Hub) -> Result<(), String> {
    let actors = roster();
    if let Some(h) = hub.get(REPO) {
        // A demo repo generated before v0.3 has no roots. Move it aside (never delete)
        // and regenerate, so the demo shows enforced permissions.
        let bridge = find(&actors, "git-bridge").key.public();
        let old = {
            let s = h.state.read_ok();
            s.roots.is_empty()
                && s.description == DESCRIPTION
                && s.repo.changes().take(50).any(|c| c.body.author == bridge)
        };
        if !old {
            h.state
                .write_ok()
                .set_id(demo_repo_id())
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        hub.repos.write_ok().remove(REPO);
        if let Some(d) = &hub.data {
            let from = d.join("repos").join(crate::state::dir_name(REPO));
            let attic = d.join("attic");
            std::fs::create_dir_all(&attic).map_err(|e| e.to_string())?;
            let to = attic.join(format!(
                "{}-v0.2-{}",
                crate::state::dir_name(REPO),
                now_ms()
            ));
            std::fs::rename(&from, &to)
                .map_err(|e| format!("moving the old demo repo aside: {e}"))?;
            tracing::warn!(from = %from.display(), to = %to.display(), "demo repo predates permissions (v0.3); moved it aside and regenerating");
        }
    }
    let t0 = std::time::Instant::now();
    let h = hub.create_repo(REPO, DESCRIPTION)?;
    let now = now_ms();
    {
        let mut s = h.state.write_ok();
        s.set_id(demo_repo_id()).map_err(|e| e.to_string())?;
        for (i, a) in actors.iter().enumerate() {
            s.set_agent(meta_for(a, i, now));
        }
        s.save_agents();
        let roots: Vec<[u8; 32]> = actors
            .iter()
            .filter(|a| a.kind == Kind::Human)
            .map(|a| a.key.public())
            .collect();
        s.set_roots(roots, Some(true)).map_err(|e| e.1)?;
    }
    let mut rounds = generate(&actors, 0x5eed_2026, now - 59 * 60_000);
    // The hub's own key ("you (web)") resolves conflicts from the UI: dana grants it WRITE.
    let dana = find(&actors, "dana@acme.dev");
    let web = Op::Grant {
        aud: hub.key.public(),
        label: crate::HUB_LABEL.into(),
        scope: vec![String::new()],
        actions: caps::WRITE,
        not_after: None,
        proof: None,
    };
    rounds[0].insert(
        0,
        sign(
            dana,
            vec![],
            vec![web],
            "grant the hub's web key WRITE (conflict resolutions from the UI)".into(),
        ),
    );
    // Spread receive times over the past hour, with a gentle wave so the chart looks like real traffic.
    let start = now - 59 * 60_000;
    let span = 58.0 * 60_000.0;
    let n = rounds.len() as f64;
    let mut rng = Rng::new(7);
    let mut s = h.state.write_ok();
    for (r, batch) in rounds.into_iter().enumerate() {
        let x = r as f64 / n;
        let k = 5.0 * std::f64::consts::TAU;
        let w = x + 0.6 * (k * x).sin() / k;
        let tr = start + (w * span) as i64;
        let dur = (span / n * 0.8) as i64;
        let len = batch.len().max(1) as i64;
        let timed: Vec<(Arc<Change>, i64)> = batch
            .into_iter()
            .enumerate()
            .map(|(j, c)| (c, tr + dur * j as i64 / len + rng.below(300) as i64))
            .collect();
        s.ingest(timed);
    }
    eprintln!(
        "tenun-hub: demo repo {REPO}: {} changes, {} definitions, {} open conflicts, {} grants, {} rejected at ingress ({:.1}s)",
        s.repo.len(),
        s.repo.live().len(),
        s.repo.conflicts().len(),
        s.repo.grants().len(),
        s.rejected_count(),
        t0.elapsed().as_secs_f64()
    );
    Ok(())
}

/// Generate the demo history as per-round batches of changes. `start` is the
/// time the history begins (grant expiries are relative to it).
pub fn generate(actors: &[Actor], seed: u64, start: i64) -> Vec<Vec<Arc<Change>>> {
    let mut rng = Rng::new(seed);
    let mut repo = Repo::new();
    repo.trusted_input = true;
    let mut rounds: Vec<Vec<Arc<Change>>> = Vec::new();
    let bridge = find(actors, "git-bridge");
    let ci = find(actors, "ci (github-actions)");
    let mut agents: Vec<&Actor> = actors.iter().filter(|a| a.kind == Kind::Agent).collect();
    let humans: Vec<&Actor> = actors.iter().filter(|a| a.kind == Kind::Human).collect();
    let label: HashMap<[u8; 32], String> = actors
        .iter()
        .map(|a| (a.key.public(), a.label.clone()))
        .collect();
    let roots = root_keys(actors);
    let mut ctx = Ctx {
        keep_reserved: true,
        ..Default::default()
    };

    // Round 0: the roots grant every actor its scope, then the bridge imports the existing Git history.
    let mut seed_batch = Vec::new();
    let (grants, grant_ids) = roster_grants(actors, start + 59 * 60_000);
    for c in grants {
        repo.insert(c.clone());
        seed_batch.push(c);
    }
    for (m, src) in SOURCES {
        let ops = tenun_lang::import_module(&repo, m, src).expect("seed parses");
        let c = sign(
            bridge,
            repo.heads(),
            ops,
            format!("import {m} from git (acme/payments@3f9c2e1)"),
        );
        repo.insert(c.clone());
        seed_batch.push(c);
    }
    let subjects: Vec<ChangeId> = seed_batch
        .iter()
        .filter(|c| policy_shape_is_code(c))
        .map(|c| c.id)
        .collect();
    for c in ci_change(ci, &subjects, &ctx.doomed, repo.heads()) {
        repo.insert(c.clone());
        seed_batch.push(c);
    }
    rounds.push(seed_batch);

    for r in 1..ROUNDS {
        let late = r >= ROUNDS - 10;
        ctx.claimed.clear();
        ctx.claimed_names.clear();
        let deps = clean_heads(&repo, &ctx, &|_| false);
        let mut plans: Vec<(&Actor, Plan)> = Vec::new();
        let mut batch = Vec::new();
        if r == ROUNDS / 2 {
            // Midway, the owner of REVOKED revokes its grant with a signed op. Everything
            // it did so far is in the revoke's causal past and stays; it stops working.
            let a = find(actors, REVOKED);
            let owner = find(actors, a.owner.expect("owner"));
            if let Some(g) = grant_ids.get(REVOKED) {
                // Built on the clean heads like all other work (a revoke built on a CI-failed
                // change would wait in `main` forever, and so would everything after it).
                let c = sign(
                    owner,
                    deps.clone(),
                    vec![Op::Revoke { grant: *g }],
                    format!("revoke {REVOKED}'s grant (key rotated after a laptop was lost)"),
                );
                repo.insert(c.clone());
                batch.push(c);
            }
            agents.retain(|x| x.label != REVOKED);
        }
        let label_of = |id: &ChangeId| {
            repo.get(id)
                .and_then(|c| label.get(&c.body.author))
                .cloned()
                .unwrap_or_default()
        };
        // Owners pick up open conflicts.
        for ((l, f), _) in repo.conflicts() {
            if late || rng.chance(0.5) {
                let module = crate::state::module_of(&repo, &l);
                let fit: Vec<&&Actor> = agents
                    .iter()
                    .filter(|a| scope_ok(a.scope, &module))
                    .collect();
                let who: &Actor = *if rng.chance(0.2) || fit.is_empty() {
                    rng.pick(&humans)
                } else {
                    *rng.pick(&fit)
                };
                if let Some(p) = plan_resolve(&repo, &l, f, &mut rng, &label_of) {
                    ctx.claimed.extend(p.slots.iter().copied());
                    plans.push((who, p));
                }
            }
        }
        let k = 5 + rng.below(11);
        for _ in 0..k {
            let who: &Actor = *if rng.chance(0.06) {
                rng.pick(&humans)
            } else {
                rng.pick(&agents)
            };
            ctx.allow_collide = !late && rng.chance(0.06);
            if let Some(p) = plan_edit(&repo, who.scope, &mut rng, &ctx) {
                ctx.claimed.extend(p.slots.iter().copied());
                ctx.claimed_names.extend(p.names.iter().cloned());
                plans.push((who, p));
            }
        }
        ctx.allow_collide = false;
        let mut round_doomed = HashSet::new();
        for (who, p) in plans {
            let c = sign_ok(
                &repo,
                &roots,
                None,
                who,
                &agents,
                &humans,
                &mut rng,
                deps.clone(),
                p.ops,
                p.msg,
            );
            if p.add && rng.chance(0.25) {
                round_doomed.insert(c.id);
                ctx.quarantine.insert(OpRef {
                    change: c.id,
                    op: 0,
                });
            }
            repo.insert(c.clone());
            batch.push(c);
        }
        ctx.doomed.extend(round_doomed);
        let subjects: Vec<ChangeId> = batch
            .iter()
            .filter(|c| policy_shape_is_code(c))
            .map(|c| c.id)
            .collect();
        for c in ci_change(ci, &subjects, &ctx.doomed, deps.clone()) {
            repo.insert(c.clone());
            batch.push(c);
        }
        if r == ROUNDS / 3 {
            // STRAY (scoped to fraud/) tries to edit the API. The hub rejects it at
            // ingress; it never enters this history, so nothing builds on it.
            let a = find(actors, STRAY);
            if let Some(p) = plan_body(&repo, &["api/routes.py".to_string()], &mut rng, &ctx, false)
            {
                batch.push(sign(a, deps.clone(), p.ops, p.msg));
            }
        }
        rounds.push(batch);
    }

    // Finale: deliberate concurrent edits that stay open for the demo.
    ctx.keep_reserved = false;
    ctx.claimed.clear();
    let deps = clean_heads(&repo, &ctx, &|_| false);
    let mut batch = Vec::new();
    let mut frng = rng.clone();
    let mut add = |who: &str, ops: Vec<Op>, msg: String, batch: &mut Vec<Arc<Change>>| {
        batch.push(sign_ok(
            &repo,
            &roots,
            None,
            find(actors, who),
            &agents,
            &humans,
            &mut frng,
            deps.clone(),
            ops,
            msg,
        ));
    };
    let fn_l = |repo: &Repo, m: &str, n: &str| {
        live_by_name(repo, m, n).filter(|l| body_of(repo, l).is_some())
    };
    if let Some(l) = fn_l(&repo, "billing/refunds.py", "refund") {
        let e = body_edits(&repo, &l, "billing/refunds.py");
        if e.len() >= 2 {
            add(
                "claude-code #34",
                vec![set(l, Field::Body, e[0].0.clone(), &repo)],
                e[0].1.clone(),
                &mut batch,
            );
            add(
                "cursor #10",
                vec![set(l, Field::Body, e[e.len() - 1].0.clone(), &repo)],
                e[e.len() - 1].1.clone(),
                &mut batch,
            );
        }
    }
    if let Some(l) = fn_l(&repo, "fraud/rules.py", "velocity_score") {
        add(
            "claude-code #11",
            vec![set(
                l,
                Field::Name,
                Value::Name("velocity_risk".into()),
                &repo,
            )],
            "rename velocity_score -> velocity_risk".into(),
            &mut batch,
        );
        add(
            "claude-code #42",
            vec![set(
                l,
                Field::Name,
                Value::Name("customer_velocity_score".into()),
                &repo,
            )],
            "rename velocity_score -> customer_velocity_score".into(),
            &mut batch,
        );
    }
    if let Some(l) = fn_l(&repo, "billing/refunds.py", "deprecated_refund_path") {
        add(
            "codex #9",
            vec![set(l, Field::Body, Value::Tombstone, &repo)],
            "delete deprecated_refund_path() (unused since v2 refunds)".into(),
            &mut batch,
        );
        let e = body_edits(&repo, &l, "billing/refunds.py");
        if let Some((v, m)) = e.into_iter().next() {
            add(
                "claude-code #31",
                vec![set(l, Field::Body, v, &repo)],
                m,
                &mut batch,
            );
        }
    }
    if let Some(l) = fn_l(&repo, "billing/core.py", "FEE_RATE") {
        let e = body_edits(&repo, &l, "billing/core.py");
        if e.len() >= 2 {
            add(
                "codex #12",
                vec![set(l, Field::Body, e[0].0.clone(), &repo)],
                e[0].1.clone(),
                &mut batch,
            );
            add(
                "dana@acme.dev",
                vec![set(l, Field::Body, e[1].0.clone(), &repo)],
                format!("{} (new interchange pricing)", e[1].1),
                &mut batch,
            );
        }
    }
    if let Some(l) = fn_l(&repo, "fraud/rules.py", "is_night_time") {
        add(
            "cursor #6",
            vec![set(
                l,
                Field::Loc,
                Value::Loc {
                    module: "util/clock.py".into(),
                    order: order_key(0),
                },
                &repo,
            )],
            "move is_night_time() to util/clock.py".into(),
            &mut batch,
        );
        // A root moves it concurrently: an agent scoped to fraud/ may not move a definition that now lives in util/ (finding M1).
        add(
            "dana@acme.dev",
            vec![set(
                l,
                Field::Loc,
                Value::Loc {
                    module: "fraud/signals.py".into(),
                    order: order_key(0),
                },
                &repo,
            )],
            "move is_night_time() to fraud/signals.py".into(),
            &mut batch,
        );
    }
    for c in &batch {
        repo.insert(c.clone());
    }
    let subjects: Vec<ChangeId> = batch.iter().map(|c| c.id).collect();
    for c in ci_change(ci, &subjects, &ctx.doomed, deps.clone()) {
        repo.insert(c.clone());
        batch.push(c);
    }
    rounds.push(batch);
    rounds
}

// ------------------------------------------------------------------ live

/// Keep the demo fleet working: every 1.5-3 s one agent action, plus CI.
pub async fn live(hub: Arc<Hub>) {
    let actors = roster();
    let mut rng = Rng::new(now_ms() as u64);
    let mut ctx = Ctx::default();
    if let Some(h) = hub.get(REPO) {
        let s = h.state.read_ok();
        let ci = s.ci_keys();
        for c in s.repo.changes() {
            if s.repo
                .attestations(&c.id)
                .iter()
                .any(|a| !a.pass && ci.contains(&a.author))
            {
                ctx.doomed.insert(c.id);
                if matches!(c.body.ops.first(), Some(Op::Create)) {
                    ctx.quarantine.insert(OpRef {
                        change: c.id,
                        op: 0,
                    });
                }
            }
        }
    }
    let mut pending_doom: HashSet<ChangeId> = HashSet::new();
    loop {
        tokio::time::sleep(Duration::from_millis(1500 + rng.below(1500) as u64)).await;
        let Some(h) = hub.get(REPO) else { continue };
        let evs = {
            let mut s = h.state.write_ok();
            let rep = tick(&mut s, &actors, &mut rng, &mut ctx, &mut pending_doom);
            events_for(&s, &rep)
        };
        h.publish(evs);
    }
}

fn merge(into: &mut crate::state::Ingest, r: crate::state::Ingest) {
    into.applied.extend(r.applied);
    into.pending += r.pending;
    into.rejected += r.rejected;
    into.duplicate += r.duplicate;
    into.conflicts.extend(r.conflicts);
    into.resolved.extend(r.resolved);
    into.reasons.extend(r.reasons);
}

/// Grant renewal: when an agent's grants are about to expire, its owner signs a
/// fresh one (8 h). Agents whose grant was revoked by a signed op stay retired.
fn renewals(s: &RepoState, actors: &[Actor], now: i64, deps: &[ChangeId]) -> Vec<Arc<Change>> {
    let mut out = Vec::new();
    for a in actors
        .iter()
        .filter(|a| matches!(a.kind, Kind::Agent | Kind::Ci | Kind::Bridge))
    {
        let k = a.key.public();
        if s.is_revoked(&k) {
            continue;
        }
        let st = s.key_status(&k);
        if st == "expired"
            || (st == "valid" && s.expires_soon(&k, 10 * 60_000))
            || (st == "none" && a.label != REVOKED)
        {
            let Some(owner) = a.owner.map(|o| find(actors, o)) else {
                continue;
            };
            let na = if a.kind == Kind::Agent {
                Some(now + 8 * 3_600_000)
            } else {
                None
            };
            out.push(sign(
                owner,
                deps.to_vec(),
                vec![grant_op(a, na, None)],
                format!("renew {}'s grant for 8h", a.label),
            ));
            if out.len() >= 2 {
                break;
            }
        }
    }
    out
}

fn tick(
    s: &mut RepoState,
    actors: &[Actor],
    rng: &mut Rng,
    ctx: &mut Ctx,
    pending_doom: &mut HashSet<ChangeId>,
) -> crate::state::Ingest {
    let now = now_ms();
    ctx.ticks += 1;
    let mut rep = crate::state::Ingest::default();
    let enforcing = s.enforcing();
    if enforcing {
        let excluded = |id: &ChangeId| {
            pending_doom.contains(id)
                || s.repo.get(id).is_some_and(|c| s.is_revoked(&c.body.author))
        };
        let deps = clean_heads(&s.repo, ctx, &excluded);
        let renew = renewals(s, actors, now, &deps);
        if !renew.is_empty() {
            merge(
                &mut rep,
                s.ingest(renew.into_iter().map(|c| (c, now)).collect()),
            );
        }
    }
    let roots: HashSet<[u8; 32]> = if enforcing {
        s.roots_set().clone()
    } else {
        HashSet::new()
    };
    let authorized =
        |s: &RepoState, a: &Actor| !enforcing || s.key_status(&a.key.public()) == "valid";
    let active: Vec<&Actor> = actors
        .iter()
        .filter(|a| a.kind == Kind::Agent && !s.is_revoked(&a.key.public()) && authorized(s, a))
        .collect();
    let humans: Vec<&Actor> = actors
        .iter()
        .filter(|a| a.kind == Kind::Human && !s.is_revoked(&a.key.public()))
        .collect();
    let ci = find(actors, "ci (github-actions)");
    let mut out: Vec<Arc<Change>> = Vec::new();
    if active.is_empty() || humans.is_empty() {
        return rep;
    }
    let excluded = |id: &ChangeId| {
        pending_doom.contains(id) || s.repo.get(id).is_some_and(|c| s.is_revoked(&c.body.author))
    };
    let deps = clean_heads(&s.repo, ctx, &excluded);
    ctx.claimed.clear();
    ctx.claimed_names.clear();
    let at = Some(now.max(0) as u64);
    // Now and then an agent tries to edit outside its scope; the hub rejects it.
    if enforcing && (ctx.ticks == 4 || ctx.ticks.is_multiple_of(400)) {
        let a = actors
            .iter()
            .find(|a| a.label == STRAY)
            .filter(|a| authorized(s, a))
            .or_else(|| active.iter().copied().find(|a| a.scope != "**"));
        if let Some(a) = a {
            let lay = layout(&s.repo);
            let outside: Vec<String> = lay
                .keys()
                .filter(|m| !scope_ok(a.scope, m))
                .map(|m| m.to_string())
                .collect();
            if let Some(p) = plan_body(&s.repo, &outside, rng, ctx, false) {
                let c = sign(a, deps.clone(), p.ops, p.msg);
                merge(&mut rep, s.ingest(vec![(c, now)]));
            }
        }
    }
    let conflicts = s.repo.conflicts();
    let open = conflicts.len();
    let r = rng.unit();
    let label_of = |id: &ChangeId| {
        s.repo
            .get(id)
            .map(|c| s.label(&c.body.author))
            .unwrap_or_default()
    };
    if open > 0 && (open > 6 || (open >= 4 && r < 0.12)) {
        let ((l, f), _) = &conflicts[rng.below(open)];
        let who = *rng.pick(&active);
        if let Some(p) = plan_resolve(&s.repo, l, *f, rng, &label_of) {
            out.push(sign_ok(
                &s.repo,
                &roots,
                at,
                who,
                &active,
                &humans,
                rng,
                deps.clone(),
                p.ops,
                p.msg,
            ));
        }
    } else if open < 6 && ((open < 3 && r < 0.25) || r < 0.05) {
        // Two agents edit the same function concurrently (neither has seen the other).
        let a = *rng.pick(&active);
        let lay = layout(&s.repo);
        let mods: Vec<String> = lay
            .keys()
            .filter(|m| scope_ok(a.scope, m))
            .map(|m| m.to_string())
            .collect();
        let mods = if mods.is_empty() {
            lay.keys().map(|m| m.to_string()).collect()
        } else {
            mods
        };
        let module = rng.pick(&mods).clone();
        // The second agent works in the same area.
        let peers: Vec<&Actor> = active
            .iter()
            .copied()
            .filter(|x| x.label != a.label && scope_ok(x.scope, &module))
            .collect();
        let fns: Vec<Lineage> = module_defs(&s.repo, &module)
            .iter()
            .map(|(l, _, _)| *l)
            .filter(|l| {
                !ctx.quarantine.contains(l)
                    && body_of(&s.repo, l).is_some_and(|b| b.kind == DefKind::Function)
            })
            .collect();
        if !fns.is_empty() && !peers.is_empty() {
            let b = *rng.pick(&peers);
            let l = fns[rng.below(fns.len())];
            let e = body_edits(&s.repo, &l, &module);
            if e.len() >= 2 {
                let i = rng.below(e.len());
                let j = (i + 1 + rng.below(e.len() - 1)) % e.len();
                let ca = sign_ok(
                    &s.repo,
                    &roots,
                    at,
                    a,
                    &active,
                    &humans,
                    rng,
                    deps.clone(),
                    vec![set(l, Field::Body, e[i].0.clone(), &s.repo)],
                    e[i].1.clone(),
                );
                let cb = sign_ok(
                    &s.repo,
                    &roots,
                    at,
                    b,
                    &active,
                    &humans,
                    rng,
                    deps.clone(),
                    vec![set(l, Field::Body, e[j].0.clone(), &s.repo)],
                    e[j].1.clone(),
                );
                out.push(ca);
                out.push(cb);
            }
        }
    } else {
        let who: &Actor = *if rng.chance(0.07) {
            rng.pick(&humans)
        } else {
            rng.pick(&active)
        };
        if let Some(p) = plan_edit(&s.repo, who.scope, rng, ctx) {
            let c = sign_ok(
                &s.repo,
                &roots,
                at,
                who,
                &active,
                &humans,
                rng,
                deps.clone(),
                p.ops,
                p.msg,
            );
            if p.add && rng.chance(0.15) {
                pending_doom.insert(c.id);
                ctx.quarantine.insert(OpRef {
                    change: c.id,
                    op: 0,
                });
            }
            out.push(c);
        }
    }
    // CI attests everything that has waited at least ~2.5 s and has no CI verdict yet.
    let ci_keys = s.ci_keys();
    let mut due = Vec::new();
    for id in s.order().iter().rev() {
        let Some(d) = s.derived(id) else { continue };
        if d.time < now - 15 * 60_000 {
            break;
        }
        if d.attest_only || d.time > now - 2_500 {
            continue;
        }
        if !s
            .repo
            .attestations(id)
            .iter()
            .any(|a| ci_keys.contains(&a.author))
        {
            due.push(*id);
        }
    }
    // CI runs in batches: when three changes are waiting or the oldest has waited ~9 s.
    let oldest = due.last().and_then(|id| s.time_of(id)).unwrap_or(now);
    if due.len() >= 3 || (!due.is_empty() && oldest < now - 9_000) {
        due.reverse();
        let doomed: HashSet<ChangeId> = due
            .iter()
            .filter(|d| pending_doom.contains(d))
            .copied()
            .collect();
        for c in ci_change(ci, &due, &doomed, deps.clone()) {
            out.push(c);
        }
        for d in doomed {
            pending_doom.remove(&d);
            ctx.doomed.insert(d);
        }
    }
    let batch: Vec<(Arc<Change>, i64)> = out.into_iter().map(|c| (c, now)).collect();
    merge(&mut rep, s.ingest(batch));
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_plausible() {
        let actors = roster();
        let now = now_ms();
        let rounds = generate(&actors, 0x5eed_2026, now - 3_600_000);
        let mut s = RepoState::create(REPO, DESCRIPTION, None).unwrap();
        s.set_id(demo_repo_id()).unwrap();
        for (i, a) in actors.iter().enumerate() {
            s.set_agent(meta_for(a, i, now));
        }
        s.set_roots(
            actors
                .iter()
                .filter(|a| a.kind == Kind::Human)
                .map(|a| a.key.public())
                .collect(),
            None,
        )
        .unwrap();
        assert!(s.enforcing());
        let mut n = 0;
        let mut reasons = Vec::new();
        for b in rounds {
            n += b.len();
            let rep = s.ingest(b.into_iter().map(|c| (c, now)).collect());
            assert_eq!(rep.pending, 0);
            reasons.extend(rep.reasons);
        }
        // Exactly one rejection: STRAY's out-of-scope edit of the API.
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].1.contains("not authorized for api/routes.py"),
            "{reasons:?}"
        );
        n -= 1;
        // Every actor but the humans holds a grant; one is revoked, one is delegated.
        let stray = find(&actors, STRAY).key.public();
        assert_eq!(s.key_status(&stray), "valid");
        assert_eq!(
            s.key_status(&find(&actors, REVOKED).key.public()),
            "revoked"
        );
        let grants = s.grants_json();
        assert!(
            grants
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["chain"].as_array().unwrap().len() == 2),
            "a delegated chain"
        );
        let agents = s.agents_json();
        for a in agents.as_array().unwrap() {
            let st = a["authority"]["status"].as_str().unwrap();
            match a["kind"].as_str().unwrap() {
                "human" => assert_eq!(st, "root", "{a}"),
                _ if a["label"] == REVOKED => assert_eq!(st, "revoked"),
                _ => assert_eq!(st, "valid", "{a}"),
            }
        }
        let conflicts = s.repo.conflicts().len();
        assert!((1500..=3000).contains(&n), "changes {n}");
        assert!((3..=6).contains(&conflicts), "conflicts {conflicts}");
        // Every module renders to Python that parses (conflicts are rendered as comments + alternatives,
        // so check resolved modules only).
        for (m, text) in tenun_lang::render_all(&s.repo) {
            if !text.contains(tenun_lang::CONFLICT_MARKER) {
                tenun_lang::parse_module(&tenun_lang::PYTHON, &text)
                    .unwrap_or_else(|e| panic!("{m}: {}\n{text}", e.0));
            }
        }
        let views = s.views();
        let main = &views[0];
        assert_eq!(main["pending"], 0, "{views}");
        assert!(
            main["accepted"].as_u64().unwrap() > (n as u64) * 9 / 10,
            "{views}"
        );
        assert!(
            main["policy_expr"].as_str().unwrap().contains("delegated"),
            "{views}"
        );
        // The revoked agent's work before the revocation stays in main.
        let revoked = find(&actors, REVOKED).key.public();
        let theirs: Vec<ChangeId> = s
            .repo
            .changes()
            .filter(|c| c.body.author == revoked)
            .map(|c| c.id)
            .collect();
        assert!(!theirs.is_empty());
        let roots = root_keys(&actors);
        for id in &theirs {
            assert!(caps::authorize(&s.repo, s.repo.get(id).unwrap(), &roots).is_ok());
        }
        // The live loop keeps working under enforcement.
        let mut rng = Rng::new(3);
        let mut ctx = Ctx::default();
        let mut doom = HashSet::new();
        let before = s.repo.len();
        let mut live_rejected = 0;
        for _ in 0..40 {
            let r = tick(&mut s, &actors, &mut rng, &mut ctx, &mut doom);
            live_rejected += r.rejected;
        }
        assert!(
            s.repo.len() > before + 20,
            "live loop applied {}",
            s.repo.len() - before
        );
        assert_eq!(
            live_rejected, 1,
            "only the deliberate stray attempt is rejected live"
        );
        let sum = s.summary();
        assert!(sum["tests_passing_pct"].as_f64().unwrap() > 95.0, "{sum}");
        eprintln!("{n} changes, {conflicts} conflicts, {}", sum);
    }
}
