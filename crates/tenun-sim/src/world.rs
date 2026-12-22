//! A seeded Python codebase and simulated agents that edit it structurally.

use std::sync::Arc;

use tenun_core::{
    Body, Change, ChangeBody, Field, Keypair, Lineage, Op, RefTarget, Repo, Slot, Target, Value,
};
use tenun_lang::{module_defs, parse_def, render_body, to_body};

/// SplitMix64: tiny, fast, deterministic.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x9e37_79b9_7f4a_7c15)
    }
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
    /// Skewed pick: low indices are "hot" (approximately Zipf-like).
    pub fn hot(&mut self, n: usize, skew: f64) -> usize {
        ((self.unit().powf(skew)) * n as f64) as usize % n.max(1)
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i + 1);
            v.swap(i, j);
        }
    }
}

pub fn module_name(m: usize) -> String {
    format!("pkg/mod_{m:02}.py")
}

/// Seed codebase: `modules` files, each with an import and `defs` functions
/// that call their predecessor (so there are real cross-references).
pub fn seed_sources(modules: usize, defs: usize) -> Vec<(String, String)> {
    (0..modules)
        .map(|m| {
            let mut s = String::from("import math\n");
            for d in 0..defs {
                s.push_str("\n\n");
                if d == 0 {
                    s.push_str(&format!(
                        "def f{m}_{d}(x):\n    return math.floor(x) + {d}\n"
                    ));
                } else {
                    s.push_str(&format!(
                        "def f{m}_{d}(x):\n    y = f{m}_{}(x)\n    return y * {d}\n",
                        d - 1
                    ));
                }
            }
            (module_name(m), s)
        })
        .collect()
}

pub fn seed_repo(key: &Keypair, modules: usize, defs: usize) -> (Repo, Vec<Arc<Change>>) {
    let mut repo = Repo::new();
    let mut out = Vec::new();
    for (m, src) in seed_sources(modules, defs) {
        let ops = tenun_lang::import_module(&repo, &m, &src).expect("seed parses");
        let c = Arc::new(key.sign(ChangeBody {
            author: [0; 32],
            deps: repo.heads(),
            ops,
            msg: format!("seed {m}"),
        }));
        repo.insert(c.clone());
        out.push(c);
    }
    (repo, out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditKind {
    Body,
    Call,
    Rename,
    Add,
    Move,
    Delete,
    Resolve,
}

pub struct Agent {
    pub idx: usize,
    pub key: Keypair,
    pub repo: Repo,
    pub rng: Rng,
    pub n: u64,
}

pub struct EditCfg {
    pub skew: f64,
}

fn body_of(repo: &Repo, l: &Lineage) -> Option<Arc<Body>> {
    match repo.slot(l, Field::Body)? {
        Slot::Resolved(w) => match w.value {
            Value::Body(b) => Some(b),
            _ => None,
        },
        Slot::Conflict(_) => None,
    }
}

impl Agent {
    pub fn new(idx: usize, seed: u64, base: &Repo) -> Agent {
        Agent {
            idx,
            key: Keypair::derive("sim agent", idx as u64),
            repo: base.clone(),
            rng: Rng::new(seed.wrapping_mul(1_000_003).wrapping_add(idx as u64)),
            n: 0,
        }
    }

    fn resolver<'a>(
        defs: &'a [(Lineage, Arc<str>, Arc<str>)],
    ) -> impl Fn(&str) -> Option<RefTarget> + 'a {
        move |name: &str| {
            defs.iter()
                .find(|(_, n, _)| &**n == name)
                .map(|(l, _, _)| RefTarget::Def(*l))
        }
    }

    /// Make one structural edit against the local view. Returns the change and its kind.
    pub fn edit(
        &mut self,
        modules: usize,
        cfg: &EditCfg,
        resolve_owner: Option<&dyn Fn(&Lineage) -> bool>,
    ) -> Option<(Arc<Change>, EditKind)> {
        self.n += 1;
        let (kind, ops) = self.plan(modules, cfg, resolve_owner)?;
        let c = Arc::new(self.key.sign(ChangeBody {
            author: [0; 32],
            deps: self.repo.heads(),
            ops,
            msg: format!("agent {} edit {} {:?}", self.idx, self.n, kind),
        }));
        let r = self.repo.insert(c.clone());
        debug_assert_eq!(r, tenun_core::Insert::Applied, "{kind:?}");
        Some((c, kind))
    }

    fn plan(
        &mut self,
        modules: usize,
        cfg: &EditCfg,
        resolve_owner: Option<&dyn Fn(&Lineage) -> bool>,
    ) -> Option<(EditKind, Vec<Op>)> {
        // Resolve a conflict this agent owns, if any.
        if let Some(owns) = resolve_owner {
            if let Some(((l, f), ws)) = self
                .repo
                .conflicts()
                .into_iter()
                .find(|((l, _), _)| owns(l))
            {
                let pick = ws
                    .iter()
                    .find(|w| w.value != Value::Tombstone)
                    .unwrap_or(&ws[0])
                    .value
                    .clone();
                let base = self.repo.frontier(&l, f);
                return Some((
                    EditKind::Resolve,
                    vec![Op::Set {
                        target: Target::Def(l),
                        field: f,
                        value: pick,
                        base,
                    }],
                ));
            }
            return None;
        }
        let module = tenun_lang_module(self.rng.below(modules));
        let defs = module_defs(&self.repo, &module);
        let funcs: Vec<&(Lineage, Arc<str>, Arc<str>)> = defs
            .iter()
            .filter(|(l, _, _)| {
                body_of(&self.repo, l).is_some_and(|b| b.kind == tenun_core::DefKind::Function)
            })
            .collect();
        if funcs.is_empty() {
            return None;
        }
        let (l, name, _) = funcs[self.rng.hot(funcs.len(), cfg.skew)].clone();
        let roll = self.rng.below(100);
        let kind = match roll {
            0..=39 => EditKind::Body,
            40..=54 => EditKind::Call,
            55..=69 => EditKind::Rename,
            70..=84 => EditKind::Add,
            85..=94 => EditKind::Move,
            _ => EditKind::Delete,
        };
        let me = self.idx;
        let n = self.n;
        let resolve = Self::resolver(&defs);
        let ops = match kind {
            EditKind::Body | EditKind::Call => {
                let cur = body_of(&self.repo, &l)?;
                let mut text = render_body(&self.repo, &cur);
                if kind == EditKind::Body {
                    text.push_str(&format!("\n    _a{me}_{n} = {}", self.rng.below(1000)));
                } else {
                    let (_, callee, _) = funcs[self.rng.below(funcs.len())];
                    text.push_str(&format!(
                        "\n    _c{me}_{n} = {callee}({})",
                        self.rng.below(10)
                    ));
                }
                let s = parse_def(&tenun_lang::PYTHON, &text).ok()?;
                let body = to_body(&s, &resolve);
                vec![Op::Set {
                    target: Target::Def(l),
                    field: Field::Body,
                    value: Value::Body(Arc::new(body)),
                    base: self.repo.frontier(&l, Field::Body),
                }]
            }
            EditKind::Rename => {
                let stem = name.split("_r").next().unwrap_or(&name).to_string();
                vec![Op::Set {
                    target: Target::Def(l),
                    field: Field::Name,
                    value: Value::Name(format!("{stem}_r{me}x{n}").into()),
                    base: self.repo.frontier(&l, Field::Name),
                }]
            }
            EditKind::Add => {
                let new_name = format!("g{me}_{n}");
                let text = format!("def {new_name}(x):\n    return {name}(x) - 1");
                let s = parse_def(&tenun_lang::PYTHON, &text).ok()?;
                let body = to_body(&s, &resolve);
                let order = format!("{:08}", self.rng.below(100_000_000));
                vec![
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
                        value: Value::Name(new_name.into()),
                        base: vec![],
                    },
                    Op::Set {
                        target: Target::Local(0),
                        field: Field::Loc,
                        value: Value::Loc {
                            module: module.clone().into(),
                            order: order.into(),
                        },
                        base: vec![],
                    },
                ]
            }
            EditKind::Move => {
                let order = format!("{:08}", self.rng.below(100_000_000));
                vec![Op::Set {
                    target: Target::Def(l),
                    field: Field::Loc,
                    value: Value::Loc {
                        module: module.clone().into(),
                        order: order.into(),
                    },
                    base: self.repo.frontier(&l, Field::Loc),
                }]
            }
            EditKind::Delete => {
                vec![Op::Set {
                    target: Target::Def(l),
                    field: Field::Body,
                    value: Value::Tombstone,
                    base: self.repo.frontier(&l, Field::Body),
                }]
            }
            EditKind::Resolve => unreachable!(),
        };
        Some((kind, ops))
    }
}

fn tenun_lang_module(m: usize) -> String {
    module_name(m)
}
