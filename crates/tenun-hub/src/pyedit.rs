//! Small, realistic text edits to Python definitions, used by the demo fleet.
//! Every result is re-parsed by the caller with `tenun_lang::parse_def`.

/// Index of the `def` line, the line after the signature, and the insertion
/// point for new body lines (after a docstring, if any).
struct Shape {
    def_line: usize,
    body_start: usize,
    insert_at: usize,
    indent: String,
    has_doc: bool,
}

fn shape(lines: &[&str]) -> Option<Shape> {
    let def_line = lines
        .iter()
        .position(|l| l.starts_with("def ") || l.starts_with("async def "))?;
    let mut depth: i32 = 0;
    let mut sig_end = None;
    for (i, l) in lines.iter().enumerate().skip(def_line) {
        for ch in l.chars() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            }
        }
        if depth == 0 && l.trim_end().ends_with(':') {
            sig_end = Some(i);
            break;
        }
    }
    let body_start = sig_end? + 1;
    let first = *lines.get(body_start)?;
    let indent: String = first.chars().take_while(|c| *c == ' ').collect();
    if indent.is_empty() {
        return None; // one-line def
    }
    let mut insert_at = body_start;
    let t = first.trim_start();
    let has_doc = t.starts_with("\"\"\"");
    if has_doc {
        if t.len() >= 6 && t[3..].contains("\"\"\"") {
            insert_at = body_start + 1;
        } else {
            let close = lines
                .iter()
                .enumerate()
                .skip(body_start + 1)
                .find(|(_, l)| l.contains("\"\"\""))?
                .0;
            insert_at = close + 1;
        }
    }
    Some(Shape {
        def_line,
        body_start,
        insert_at,
        indent,
        has_doc,
    })
}

pub fn fn_name(text: &str) -> Option<String> {
    let l = text
        .lines()
        .find(|l| l.starts_with("def ") || l.starts_with("async def "))?;
    let rest = l.split("def ").nth(1)?;
    Some(rest.split('(').next()?.trim().to_string())
}

/// Parameter names that have no default value (excluding `self`/`cls`).
pub fn required_params(text: &str) -> Vec<String> {
    let Some(start) = text.find("def ") else {
        return vec![];
    };
    let Some(open) = text[start..].find('(') else {
        return vec![];
    };
    let s = &text[start + open + 1..];
    let mut depth = 0;
    let mut end = s.len();
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                end = i;
                break;
            }
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    s[..end]
        .split(',')
        .map(|p| p.trim())
        .filter(|p| !p.is_empty() && !p.contains('=') && !p.starts_with('*'))
        .map(|p| p.split(':').next().unwrap().trim().to_string())
        .filter(|p| p != "self" && p != "cls" && p.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .collect()
}

fn humanize(name: &str) -> String {
    let words: Vec<&str> = name
        .trim_start_matches('_')
        .split('_')
        .filter(|w| !w.is_empty())
        .collect();
    let mut s = words.join(" ");
    if let Some(f) = s.get(0..1) {
        s = f.to_uppercase() + &s[1..];
    }
    s
}

fn doc_for(name: &str) -> String {
    let d = match name {
        "to_cents" => "Convert a decimal amount to integer cents (banker's rounding).",
        "from_cents" => "Convert integer cents back to a Decimal amount.",
        "round_money" => "Round to whole cents using banker's rounding.",
        "format_money" => "Format cents for display, e.g. $1,234.50.",
        "compute_fee" | "processing_fee" => "Processing fee in cents: percentage plus fixed fee.",
        "charge" | "charge_usd" | "charge_card" => {
            "Charge a customer through the gateway, including processing fees."
        }
        "charge_with_retry" => "Charge with exponential backoff on gateway timeouts.",
        "capture" => "Capture a previously authorized charge.",
        "void" => "Void an uncaptured charge.",
        "legacy_charge_v1" => "Deprecated: v1 gateway charge path.",
        "is_refundable" | "can_refund" => {
            "True if the charge is inside the refund window and not disputed."
        }
        "refund" => "Refund a charge (fully or partially) and post the ledger entry.",
        "partial_refund" | "refund_partial" => {
            "Refund part of a charge; falls back to a full refund."
        }
        "deprecated_refund_path" => "Deprecated: refunds without ledger entries.",
        "due_date" | "invoice_due_date" => "Date the invoice is due under net terms.",
        "is_overdue" => "True if the invoice is past its due date.",
        "render_invoice_line" => "One fixed-width line of a plain-text invoice.",
        "plan_price" | "price_for_plan" => "Monthly price of a plan, in cents.",
        "renew" => "Invoice and charge a subscription for the next period.",
        "prorate" | "prorated_amount" => "Prorated price in cents for a partial period.",
        "cancel" => "Cancel a subscription now or at the end of the period.",
        "post_entry" => "Append an entry to the ledger.",
        "balance" => "Current balance of an account, in cents.",
        "transfer" | "transfer_funds" => "Move cents between two ledger accounts.",
        "reconcile" | "reconcile_account" => {
            "Compare the ledger balance against a bank statement total."
        }
        "velocity_score" | "velocity_risk" | "customer_velocity_score" => {
            "Risk from how often this customer charged recently."
        }
        "amount_score" | "amount_risk" => "Risk from the size of the charge.",
        "country_score" | "geo_risk" => "Risk from the card's country.",
        "score_transaction" => "Combined fraud risk score in [0, 1].",
        "is_night_time" => "True between midnight and 6am local time.",
        "create_charge" => "POST /charges: score, then charge.",
        "capture_charge" => "POST /charges/<id>/capture.",
        "create_refund" => "POST /refunds.",
        "health" => "Liveness probe.",
        "send_email" | "deliver_email" => "Queue an email for delivery.",
        "send_receipt" => "Email a receipt for a successful charge.",
        "send_refund_notice" => "Email the customer that a refund was issued.",
        "send_dunning" | "send_dunning_email" => "Email the customer about a failed payment.",
        "idempotency_key" => "Stable key so retried charges are not double-billed.",
        "is_retryable" => "True for transient gateway errors.",
        "charge_summary" => "Compact view of a gateway result for API responses.",
        "clamp_cents" => "Clamp an amount into the allowed range.",
        "same_currency" => "Case-insensitive currency comparison.",
        "parse_amount" => "Parse a user-entered amount like \"$1,200.50\".",
        "entries_for" => "Ledger entries for an account, optionally for one reference.",
        "total_volume" => "Total absolute volume across accounts.",
        "is_high_risk" => "True if the fraud score exceeds the threshold.",
        "bin_country_mismatch" => "True if card country and IP country differ.",
        "explain_score" => "Per-signal breakdown of the fraud score.",
        "send_payment_failed" => "First dunning email after a failed payment.",
        "mask_email" => "Mask an email address for logs.",
        "get_charge" => "GET /charges/<id>.",
        "readiness" => "Readiness probe for the load balancer.",
        "max_refundable" => "Cents still refundable on a charge.",
        "days_overdue" => "Days past due (0 if not overdue).",
        "is_in_grace_period" => "True while a failed subscription is still in its grace period.",
        "annual_price" => "Annual price in cents with the default discount.",
        _ => return format!("{}.", humanize(name)),
    };
    d.to_string()
}

/// A candidate edit: new text and a commit message.
pub type Edit = (String, String);

fn join(lines: Vec<String>) -> String {
    lines.join("\n")
}

/// All applicable instrumentation edits (add or remove) for a function.
/// `module_dot` is e.g. `billing.core`; `has_log` says the module defines `log`.
pub fn function_edits(text: &str, module_dot: &str, has_log: bool) -> Vec<Edit> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(sh) = shape(&lines) else {
        return vec![];
    };
    let Some(name) = fn_name(text) else {
        return vec![];
    };
    let params = required_params(text);
    let ind = &sh.indent;
    let mut out = Vec::new();
    let owned = || lines.iter().map(|s| s.to_string()).collect::<Vec<String>>();
    let insert = |at: usize, new: Vec<String>| {
        let mut v = owned();
        for (k, n) in new.into_iter().enumerate() {
            v.insert(at + k, n);
        }
        join(v)
    };
    let remove_where = |pred: &dyn Fn(&str) -> bool| {
        join(
            lines
                .iter()
                .filter(|l| !pred(l))
                .map(|s| s.to_string())
                .collect(),
        )
    };

    // debug logging
    let has_debug = text.contains("log.debug(");
    if has_log && !has_debug {
        let line = match params.first() {
            Some(p) => format!("{ind}log.debug(\"{name}(%s)\", {p})"),
            None => format!("{ind}log.debug(\"{name}()\")"),
        };
        out.push((
            insert(sh.insert_at, vec![line]),
            format!("add debug logging to {name}()"),
        ));
    } else if has_debug {
        out.push((
            remove_where(&|l| l.trim_start().starts_with("log.debug(")),
            format!("remove noisy debug log from {name}()"),
        ));
    }
    // metrics
    if !text.contains("metrics.increment(") {
        out.push((
            insert(
                sh.insert_at,
                vec![format!(
                    "{ind}metrics.increment(\"{module_dot}.{name}.calls\")"
                )],
            ),
            format!("instrument {name}() with a call counter"),
        ));
    } else {
        out.push((
            remove_where(&|l| l.trim_start().starts_with("metrics.increment(")),
            format!("drop per-call metric in {name}() (high cardinality)"),
        ));
    }
    // None guard on the first required parameter
    if let Some(p) = params.first() {
        let guard = format!("{ind}if {p} is None:");
        if !text.contains(&guard) {
            out.push((
                insert(
                    sh.insert_at,
                    vec![
                        guard,
                        format!("{ind}    raise ValueError(\"{p} is required\")"),
                    ],
                ),
                format!("validate {p} in {name}()"),
            ));
        } else {
            let mut v = Vec::new();
            let mut skip = false;
            for l in &lines {
                if *l == guard {
                    skip = true;
                    continue;
                }
                if skip && l.trim_start().starts_with("raise ValueError(") {
                    skip = false;
                    continue;
                }
                skip = false;
                v.push(l.to_string());
            }
            out.push((join(v), format!("remove redundant None check in {name}()")));
        }
    }
    // tracing decorator
    if !text.contains("@traced(") {
        out.push((
            insert(
                sh.def_line,
                vec![format!("@traced(\"{module_dot}.{name}\")")],
            ),
            format!("add tracing span to {name}()"),
        ));
    } else {
        out.push((
            remove_where(&|l| l.starts_with("@traced(")),
            format!("remove tracing from hot path {name}()"),
        ));
    }
    // retries around gateway calls
    if text.contains("gateway.") {
        if !text.contains("@retry(") {
            out.push((
                insert(
                    sh.def_line,
                    vec![
                        "@retry(attempts=3, backoff=0.5, on=(TimeoutError, ConnectionError))"
                            .to_string(),
                    ],
                ),
                format!("retry transient gateway errors in {name}()"),
            ));
        } else {
            out.push((
                remove_where(&|l| l.starts_with("@retry(")),
                format!("remove retry from {name}() (callers already retry)"),
            ));
        }
    }
    // docstring
    if !sh.has_doc {
        out.push((
            insert(
                sh.body_start,
                vec![format!("{ind}\"\"\"{}\"\"\"", doc_for(&name))],
            ),
            format!("document {name}()"),
        ));
    }
    out
}

/// Tune a numeric module constant (`NAME = 30`). `pick` selects among choices.
pub fn tune_constant(text: &str, pick: u64) -> Option<Edit> {
    let (lhs, rhs) = text.split_once(" = ")?;
    let name = lhs.trim();
    if !name
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        || text.lines().count() != 1
    {
        return None;
    }
    let (val, comment) = match rhs.split_once('#') {
        Some((v, c)) => (v.trim(), Some(c)),
        None => (rhs.trim(), None),
    };
    let new = if let Ok(n) = val.replace('_', "").parse::<i64>() {
        let step = (n / 5).max(1);
        let mult = [1i64, 2, -1, 3][(pick % 4) as usize];
        let m = (n + step * mult).max(1);
        if m == n {
            return None;
        }
        if val.contains('_') || m >= 100_000 {
            let s = m.to_string();
            let mut o = String::new();
            for (i, ch) in s.chars().enumerate() {
                if i > 0 && (s.len() - i).is_multiple_of(3) {
                    o.push('_');
                }
                o.push(ch);
            }
            o
        } else {
            m.to_string()
        }
    } else if let Ok(f) = val.parse::<f64>() {
        let decimals = val.split('.').nth(1).map(|d| d.len()).unwrap_or(1).max(1);
        let factor = [1.1, 0.9, 1.05, 1.2][(pick % 4) as usize];
        let g = f * factor;
        let s = format!("{g:.decimals$}");
        if s == val {
            return None;
        }
        s
    } else {
        return None;
    };
    let mut t = format!("{name} = {new}");
    if let Some(c) = comment {
        t.push_str("  #");
        t.push_str(c);
    }
    let msg = format!("tune {name}: {val} -> {new}");
    Some((t, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_parse() {
        let src = "def refund(charge, amount_cents=None, reason=\"x\"):\n    \"\"\"Doc.\"\"\"\n    result = gateway.refund(charge.id, amount_cents)\n    return result";
        let edits = function_edits(src, "billing.refunds", true);
        assert!(edits.len() >= 5);
        for (t, m) in &edits {
            tenun_lang::parse_def(&tenun_lang::PYTHON, t)
                .unwrap_or_else(|e| panic!("{m}: {}\n{t}", e.0));
            for (t2, m2) in function_edits(t, "billing.refunds", true) {
                tenun_lang::parse_def(&tenun_lang::PYTHON, &t2)
                    .unwrap_or_else(|e| panic!("{m} then {m2}: {}\n{t2}", e.0));
            }
        }
        assert_eq!(required_params(src), vec!["charge"]);
        assert_eq!(
            tune_constant("REFUND_WINDOW_DAYS = 30", 0).unwrap().0,
            "REFUND_WINDOW_DAYS = 36"
        );
        assert_eq!(
            tune_constant("AMOUNT_THRESHOLD_CENTS = 500_000", 0)
                .unwrap()
                .0,
            "AMOUNT_THRESHOLD_CENTS = 600_000"
        );
        assert_eq!(
            tune_constant("FEE_RATE = 0.029", 0).unwrap().0,
            "FEE_RATE = 0.032"
        );
        assert!(tune_constant("PLANS = {\"a\": 1}", 0).is_none());
    }
}
