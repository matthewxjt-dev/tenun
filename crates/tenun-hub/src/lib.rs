//! Tenun Hub: an HTTP server hosting Tenun repositories.

pub mod api;
pub mod auth;
pub mod compat;
pub mod demo;
pub mod hosted;
pub mod pyedit;
pub mod state;
pub mod store;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tenun_core::Keypair;
use tokio::sync::broadcast;

pub use api::router;
use state::{field_str, lin, HubError, Ingest, Kind, RepoState};
use store::entry::{self, Entry};
use store::{Created, LogItem, LogStore, RepoMeta};

pub const HUB_LABEL: &str = "you (web)";

/// A server-sent event: (event name, JSON data).
pub type Ev = (&'static str, String);

/// Events kept per repository for `GET .../events?after=<seq>` (polling).
pub const EVENTS_KEPT: usize = 2000;

pub struct RepoHandle {
    pub state: RwLock<RepoState>,
    pub tx: broadcast::Sender<Ev>,
    /// Recent events with the sequence number of the mutation that made them.
    events: Mutex<EventLog>,
    /// Last use (a hub-wide counter), for evicting cold repositories.
    used: AtomicU64,
    /// The in-memory state may differ from the shared log (a failed write):
    /// reload before serving.
    pub stale: std::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct EventLog {
    /// Sequence number of the newest mutation published.
    seq: u64,
    /// Oldest sequence number whose events are all still in `buf`.
    since: u64,
    buf: VecDeque<(u64, Ev)>,
}

/// What `events?after=` returns.
pub struct Polled {
    pub events: Vec<(u64, Ev)>,
    pub next: u64,
    /// The client is too far behind (or this copy started later): refetch.
    pub reset: bool,
}

impl RepoHandle {
    pub fn new(s: RepoState) -> Arc<RepoHandle> {
        let (tx, _) = broadcast::channel(4096);
        let seq = s.seq;
        Arc::new(RepoHandle {
            state: RwLock::new(s),
            tx,
            events: Mutex::new(EventLog {
                seq,
                since: seq,
                buf: VecDeque::new(),
            }),
            used: AtomicU64::new(0),
            stale: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Ingest-and-broadcast helper used by every writer (API, sync, demo):
    /// the events of one local mutation.
    pub fn publish(&self, evs: Vec<Ev>) {
        let seq = self.events.lock_ok().seq + 1;
        self.publish_at(seq, evs);
    }

    /// Publish the events of the mutation with sequence number `seq`.
    pub fn publish_at(&self, seq: u64, evs: Vec<Ev>) {
        {
            let mut l = self.events.lock_ok();
            l.seq = l.seq.max(seq);
            for e in &evs {
                l.buf.push_back((seq, e.clone()));
            }
            while l.buf.len() > EVENTS_KEPT {
                if let Some((s, _)) = l.buf.pop_front() {
                    l.since = l.since.max(s);
                }
            }
        }
        for e in evs {
            let _ = self.tx.send(e);
        }
    }

    /// Events after `after` (see [`Polled`]).
    pub fn poll(&self, after: u64) -> Polled {
        let l = self.events.lock_ok();
        let reset = after < l.since || after > l.seq;
        let events = l
            .buf
            .iter()
            .filter(|(s, _)| *s > after && !reset)
            .cloned()
            .collect();
        Polled {
            events,
            next: l.seq,
            reset,
        }
    }
}

/// Events describing an ingest: `change` per applied change, then `conflict` / `resolved`.
pub fn events_for(s: &RepoState, rep: &Ingest) -> Vec<Ev> {
    let mut out = Vec::new();
    for id in &rep.applied {
        if let Some(j) = s.change_json(id) {
            out.push(("change", j.to_string()));
        }
    }
    for (l, f) in &rep.conflicts {
        if let Some(j) = s.conflict_json(l, *f) {
            out.push(("conflict", j.to_string()));
        }
    }
    for (l, f) in &rep.resolved {
        out.push((
            "resolved",
            serde_json::json!({"lineage": lin(l), "field": field_str(*f)}).to_string(),
        ));
    }
    out
}

/// Where the hub keeps its repositories.
pub enum Backend {
    /// Nothing persisted (`Hub::open(None)`, tests and the demo).
    Memory,
    /// A data directory owned by this process (`--data DIR`).
    Fs(store::fs::FsStore),
    /// A store shared by many hub copies (MemStore in tests).
    Log(Arc<dyn LogStore>),
}

/// One mutation of a repository, as [`Hub::mutate`] runs it.
pub struct Mutation<T> {
    /// The log entry (shared stores; ignored by single-writer stores).
    pub entry: Entry,
    /// Changes the entry stores (its segment).
    pub stored: Vec<Arc<tenun_core::Change>>,
    /// Stored changes logged as tombstones (refused, past the retained-bytes cap).
    pub tombs: HashMap<tenun_core::ChangeId, store::entry::Tomb>,
    pub out: T,
    pub events: Vec<Ev>,
}

impl<T> Mutation<T> {
    pub fn new(entry: Entry, out: T) -> Mutation<T> {
        Mutation {
            entry,
            stored: vec![],
            tombs: HashMap::new(),
            out,
            events: vec![],
        }
    }
}

pub struct Hub {
    pub repos: RwLock<BTreeMap<String, Arc<RepoHandle>>>,
    pub key: Keypair,
    pub data: Option<PathBuf>,
    pub started: std::time::Instant,
    /// Flipped to true on graceful shutdown; long-lived streams (SSE) end on it.
    pub shutdown: tokio::sync::watch::Sender<bool>,
    pub backend: Backend,
    /// This process in log reservations (random per start).
    pub writer: String,
    /// Shared stores: repositories kept in memory (least recently used evicted).
    pub cache_max: usize,
    tick: AtomicU64,
}

/// Lock access that survives a panic in another thread (security finding L7).
///
/// A `std::sync` lock is "poisoned" when a thread panics while holding it, and
/// every later `.unwrap()` panics too: one bad request would make a repository
/// fail until restart. The hub's state is updated with whole-value writes and
/// append-only logs, so after a panic the data under the lock is still
/// consistent: these methods take the lock anyway (logging once) instead.
pub trait Recover<T: ?Sized> {
    type Read<'a>
    where
        Self: 'a;
    type Write<'a>
    where
        Self: 'a;
    fn read_ok(&self) -> Self::Read<'_>;
    fn write_ok(&self) -> Self::Write<'_>;
}

fn poisoned(what: &str) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::error!(
            lock = what,
            "a thread panicked while holding a lock; continuing with the data as left (L7)"
        )
    });
}

impl<T: ?Sized> Recover<T> for std::sync::RwLock<T> {
    type Read<'a>
        = std::sync::RwLockReadGuard<'a, T>
    where
        T: 'a;
    type Write<'a>
        = std::sync::RwLockWriteGuard<'a, T>
    where
        T: 'a;
    fn read_ok(&self) -> Self::Read<'_> {
        self.read().unwrap_or_else(|e| {
            poisoned("rwlock");
            e.into_inner()
        })
    }
    fn write_ok(&self) -> Self::Write<'_> {
        self.write().unwrap_or_else(|e| {
            poisoned("rwlock");
            e.into_inner()
        })
    }
}

/// [`Recover`] for mutexes.
pub trait RecoverMutex<T: ?Sized> {
    fn lock_ok(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T: ?Sized> RecoverMutex<T> for std::sync::Mutex<T> {
    fn lock_ok(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| {
            poisoned("mutex");
            e.into_inner()
        })
    }
}

/// One `owner` or `name` segment of a repository name: `[a-z0-9][a-z0-9._-]*`
/// without `__` (the folder and S3 prefix of `owner/name` is `owner__name`,
/// so a segment holding `__` could share another repository's prefix:
/// review 2, L1).
pub fn valid_segment(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 100
        && !s.contains("__")
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

/// The folder of the web UI: `explicit` (`--static` / `TENUN_STATIC`), else
/// `<folder of this binary>/../share/tenun/web` if it holds an `index.html`.
/// Never a folder relative to the current directory (review 2, M1: a hub
/// started inside some project would serve that project's scripts from its
/// own origin).
pub fn static_dir(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if explicit.is_some() {
        return explicit;
    }
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let d = exe.parent()?.parent()?.join("share/tenun/web");
    d.join("index.html").is_file().then_some(d)
}

/// The answer to a write while a repository is frozen (review 2, M6).
pub fn frozen_error(why: &str) -> HubError {
    HubError(
        503,
        format!("writes to this repository are stopped: the hub found that replaying its log does not give the recorded result ({why}). The operator has been alerted; reads still work, and your changes are safe to push again once it is resolved."),
    )
}

/// `^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$`, no `__`.
pub fn valid_repo_name(name: &str) -> bool {
    match name.split_once('/') {
        Some((o, n)) => valid_segment(o) && valid_segment(n),
        None => false,
    }
}

impl Hub {
    fn build(
        repos: Vec<RepoState>,
        key: Keypair,
        data: Option<PathBuf>,
        backend: Backend,
    ) -> Arc<Hub> {
        let writer = random_seed()
            .map(|s| tenun_core::hash::hex(&s[..12]))
            .unwrap_or_else(|_| format!("pid{}", std::process::id()));
        let hub = Arc::new(Hub {
            repos: RwLock::new(
                repos
                    .into_iter()
                    .map(|s| (s.name.clone(), RepoHandle::new(s)))
                    .collect(),
            ),
            key,
            data,
            started: std::time::Instant::now(),
            shutdown: tokio::sync::watch::channel(false).0,
            backend,
            writer,
            cache_max: 64,
            tick: AtomicU64::new(1),
        });
        for h in hub.repos.read_ok().values() {
            h.state
                .write_ok()
                .ensure_agent(hub.key.public(), HUB_LABEL, Kind::Human);
        }
        hub
    }

    /// Open (or initialize) a hub data directory (FsStore). `None` keeps
    /// everything in memory.
    pub fn open(data: Option<&Path>) -> Result<Arc<Hub>, String> {
        match data {
            Some(d) => {
                let fs = store::fs::FsStore::open(d)?;
                let seed = fs.hub_seed()?;
                let repos = fs.load_all()?;
                Ok(Hub::build(
                    repos,
                    Keypair::from_seed(seed),
                    Some(d.to_path_buf()),
                    Backend::Fs(fs),
                ))
            }
            None => Ok(Hub::build(
                vec![],
                Keypair::from_seed(random_seed()?),
                None,
                Backend::Memory,
            )),
        }
    }

    /// A hub copy on a shared store (MemStore). Repositories are
    /// loaded on first use and kept up to date from the store's log.
    pub fn open_store(store: Arc<dyn LogStore>) -> Result<Arc<Hub>, String> {
        let seed = store.hub_seed()?;
        let mut hub = Hub::build(vec![], Keypair::from_seed(seed), None, Backend::Log(store));
        if let Some(n) = std::env::var("TENUN_CACHE_REPOS")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            if let Some(h) = Arc::get_mut(&mut hub) {
                h.cache_max = n;
            }
        }
        Ok(hub)
    }

    /// The shared store, if this hub is one copy of many.
    pub fn shared(&self) -> Option<&Arc<dyn LogStore>> {
        match &self.backend {
            Backend::Log(s) => Some(s),
            _ => None,
        }
    }

    fn touch(&self, h: &RepoHandle) {
        h.used
            .store(self.tick.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
    }

    /// A repository this hub holds (shared stores: loading it if needed, without
    /// catching up; handlers use [`Hub::fresh`]).
    pub fn get(&self, name: &str) -> Option<Arc<RepoHandle>> {
        if let Some(h) = self.repos.read_ok().get(name).cloned() {
            if !h.stale.load(Ordering::Relaxed) {
                self.touch(&h);
                return Some(h);
            }
        }
        let store = self.shared()?;
        match self.load_shared(store.as_ref(), name) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(repo = %name, error = %e.1, "cannot load repository");
                None
            }
        }
    }

    /// A repository, up to date with the shared log before it is served
    /// (single-writer hubs: as held). 404 if it does not exist.
    pub fn fresh(&self, name: &str) -> Result<Arc<RepoHandle>, HubError> {
        let Some(store) = self.shared() else {
            return self
                .get(name)
                .ok_or_else(|| HubError::not_found(format!("no repository {name}")));
        };
        for attempt in 0..2 {
            let cached = self
                .repos
                .read_ok()
                .get(name)
                .cloned()
                .filter(|h| !h.stale.load(Ordering::Relaxed));
            let h = match cached {
                Some(h) => h,
                None => self
                    .load_shared(store.as_ref(), name)?
                    .ok_or_else(|| HubError::not_found(format!("no repository {name}")))?,
            };
            self.touch(&h);
            let r = {
                let mut s = h.state.write_ok();
                self.catch_up(store.as_ref(), &h, &mut s)
            };
            match r {
                Ok(()) => {
                    let unrecorded = h.state.read_ok().freeze_unrecorded;
                    if unrecorded {
                        if let Err(e) = self.record_freeze(&h) {
                            tracing::error!(repo = %name, error = %e.1, "cannot record the freeze");
                        }
                    }
                    return Ok(h);
                }
                Err(store::pack::CatchUpError::Missing(_)) if attempt == 0 => {
                    h.stale.store(true, Ordering::Relaxed);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(HubError(503, "repository is being repacked; retry".into()))
    }

    fn catch_up(
        &self,
        store: &dyn LogStore,
        h: &RepoHandle,
        s: &mut RepoState,
    ) -> Result<(), store::pack::CatchUpError> {
        store::pack::catch_up(store, s, |seq, s, a| {
            let evs = a
                .ingest
                .as_ref()
                .map(|r| events_for(s, r))
                .unwrap_or_default();
            h.publish_at(seq, evs);
        })
    }

    fn load_shared(
        &self,
        store: &dyn LogStore,
        name: &str,
    ) -> Result<Option<Arc<RepoHandle>>, HubError> {
        let t0 = std::time::Instant::now();
        // Events of the last entries replayed, so pollers on this copy see them.
        let mut recent: VecDeque<(u64, Vec<Ev>)> = VecDeque::new();
        let loaded = store::pack::load(store, name, self.key.public(), |seq, s, a| {
            if let Some(r) = &a.ingest {
                recent.push_back((seq, events_for(s, r)));
                if recent.len() > 100 {
                    recent.pop_front();
                }
            }
        })?;
        let Some(l) = loaded else { return Ok(None) };
        tracing::info!(
            repo = %name, seq = l.state.seq, changes = l.state.repo.len(), packs = l.chain.len(),
            ms = t0.elapsed().as_millis() as u64, "cold load"
        );
        let first = recent.front().map(|(s, _)| s - 1);
        let h = RepoHandle::new(l.state);
        if let Some(f) = first {
            h.events.lock_ok().since = f;
        }
        for (seq, evs) in recent {
            h.publish_at(seq, evs);
        }
        self.touch(&h);
        let mut repos = self.repos.write_ok();
        let h = match repos.get(name) {
            Some(x) if !x.stale.load(Ordering::Relaxed) => x.clone(),
            _ => {
                repos.insert(name.to_string(), h.clone());
                h
            }
        };
        while repos.len() > self.cache_max.max(1) {
            let Some(victim) = repos
                .iter()
                .filter(|(n, _)| n.as_str() != name)
                .min_by_key(|(_, x)| x.used.load(Ordering::Relaxed))
                .map(|(n, _)| n.clone())
            else {
                break;
            };
            repos.remove(&victim);
        }
        Ok(Some(h))
    }

    pub fn names(&self) -> Vec<String> {
        if let Some(store) = self.shared() {
            match store.repo_names() {
                Ok(n) => return n,
                Err(e) => tracing::error!(error = %e, "cannot list repositories"),
            }
        }
        self.repos.read_ok().keys().cloned().collect()
    }

    /// Repositories on this hub (all of them, not only those in memory).
    pub fn repo_count(&self) -> Result<usize, HubError> {
        match self.shared() {
            Some(s) => s
                .repo_names()
                .map(|n| n.len())
                .map_err(|e| HubError(503, format!("store unavailable: {e}"))),
            None => Ok(self.repos.read_ok().len()),
        }
    }

    /// Repositories whose names `allows` accepts (one team's repositories).
    pub fn repo_count_where(&self, allows: impl Fn(&str) -> bool) -> Result<usize, HubError> {
        let names = match self.shared() {
            Some(s) => s
                .repo_names()
                .map_err(|e| HubError(503, format!("store unavailable: {e}")))?,
            None => self.repos.read_ok().keys().cloned().collect(),
        };
        Ok(names.iter().filter(|n| allows(n)).count())
    }

    /// Run one mutation of a repository. Single-writer hubs apply it under the
    /// repository lock (persisted by the store's sink). On a shared store it
    /// becomes the next entry of the repository's log (see `crate::store`):
    /// `f` runs on the state exactly as of the entry before it, with the
    /// entry's hub time, so every copy that replays the entry gets the same
    /// result. `f` must not change the state when it returns an error.
    pub fn mutate<T>(
        &self,
        h: &RepoHandle,
        f: impl FnOnce(&mut RepoState, i64) -> Result<Mutation<T>, HubError>,
    ) -> Result<T, HubError> {
        self.mutate_inner(h, false, f)
    }

    /// Record in the log that this repository's writes stop (a divergence
    /// this copy found), so every other copy stops too.
    fn record_freeze(&self, h: &RepoHandle) -> Result<(), HubError> {
        self.mutate_inner(h, true, |s, t| {
            let why = s.frozen.clone().unwrap_or_default();
            s.freeze_unrecorded = false;
            Ok(Mutation::new(
                Entry {
                    t,
                    op: entry::Op::Freeze { why },
                },
                (),
            ))
        })
    }

    /// Operator: lift a freeze (after the cause is understood and fixed).
    pub fn unfreeze(&self, name: &str, why: &str) -> Result<(), HubError> {
        let h = self.fresh(name)?;
        self.mutate_inner(&h, true, |s, t| {
            s.frozen = None;
            s.freeze_unrecorded = false;
            Ok(Mutation::new(
                Entry {
                    t,
                    op: entry::Op::Unfreeze {
                        why: why.to_string(),
                    },
                },
                (),
            ))
        })
    }

    fn mutate_inner<T>(
        &self,
        h: &RepoHandle,
        allow_frozen: bool,
        f: impl FnOnce(&mut RepoState, i64) -> Result<Mutation<T>, HubError>,
    ) -> Result<T, HubError> {
        let Some(store) = self.shared() else {
            let m = {
                let mut s = h.state.write_ok();
                f(&mut s, state::now_ms())?
            };
            h.publish(m.events);
            return Ok(m.out);
        };
        let store = store.as_ref();
        let mut s = h.state.write_ok();
        if h.stale.load(Ordering::Relaxed) {
            return Err(HubError(503, "repository is reloading; retry".into()));
        }
        let name = s.name.clone();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut wait = std::time::Duration::from_millis(5);
        let seq = loop {
            if let Err(e) = self.catch_up(store, h, &mut s) {
                if matches!(e, store::pack::CatchUpError::Missing(_)) {
                    h.stale.store(true, Ordering::Relaxed);
                }
                return Err(e.into());
            }
            if let Some(why) = s.frozen.clone().filter(|_| !allow_frozen) {
                let unrecorded = s.freeze_unrecorded;
                drop(s);
                if unrecorded {
                    if let Err(e) = self.record_freeze(h) {
                        tracing::error!(repo = %name, error = %e.1, "cannot record the freeze");
                    }
                }
                return Err(frozen_error(&why));
            }
            let seq = s.seq + 1;
            let now = state::now_ms();
            let unavailable = |e: String| HubError(503, format!("store unavailable: {e}"));
            if store
                .log_reserve(&name, seq, &self.writer, now)
                .map_err(unavailable)?
            {
                break seq;
            }
            if let Some(LogItem::Reserved { writer, at }) =
                store.log_get(&name, seq).map_err(unavailable)?
            {
                if now - at > store::RESERVE_TTL_MS {
                    tracing::warn!(repo = %name, seq, writer = %writer, "taking over a log slot whose writer timed out");
                    let e = Entry::noop(at, "writer timed out").to_json();
                    store
                        .log_takeover(&name, seq, &writer, &e)
                        .map_err(unavailable)?;
                    continue;
                }
                if std::time::Instant::now() > deadline {
                    return Err(HubError(
                        503,
                        "repository busy (another hub copy is writing); retry".into(),
                    ));
                }
                std::thread::sleep(wait);
                wait = (wait * 2).min(std::time::Duration::from_millis(200));
            }
        };
        let t = state::now_ms().max(s.last_t);
        let give_up = |s: &mut RepoState, why: &str| {
            // The slot must not stay reserved; the state is consistent with a no-op.
            let ok = store
                .log_finalize(
                    &name,
                    seq,
                    &self.writer,
                    &Entry::noop(t, why).to_json(),
                    false,
                )
                .unwrap_or(false);
            if ok {
                s.seq = seq;
                s.last_t = t;
            } else {
                h.stale.store(true, Ordering::Relaxed);
            }
        };
        let mut m = match f(&mut s, t) {
            Ok(m) => m,
            Err(e) => {
                give_up(&mut s, &e.1);
                return Err(e);
            }
        };
        m.entry.t = t;
        if !m.stored.is_empty() {
            let bytes = entry::encode_segment(&entry::segment_frames(&m.stored, &m.tombs));
            let key = store::segment_key(&name, seq, &bytes);
            if let Err(e) = store.put_blob(&key, &bytes) {
                // The in-memory state already has the push: reload it from the log.
                h.stale.store(true, Ordering::Relaxed);
                let _ = store.log_finalize(
                    &name,
                    seq,
                    &self.writer,
                    &Entry::noop(t, "segment write failed").to_json(),
                    false,
                );
                return Err(HubError(503, format!("store unavailable: {e}")));
            }
            if let entry::Op::Push { seg, .. } = &mut m.entry.op {
                *seg = Some(key);
            }
        }
        let ok = store.log_finalize(
            &name,
            seq,
            &self.writer,
            &m.entry.to_json(),
            seq % store::COMPACT_EVERY == 0,
        );
        if !matches!(ok, Ok(true)) {
            h.stale.store(true, Ordering::Relaxed);
            return Err(HubError(
                503,
                "the write could not be recorded (the slot timed out); retry".into(),
            ));
        }
        s.seq = seq;
        s.last_t = t;
        drop(s);
        h.publish_at(seq, m.events);
        Ok(m.out)
    }

    /// Get or create a repository (used by the demo).
    pub fn create_repo(&self, name: &str, description: &str) -> Result<Arc<RepoHandle>, String> {
        match self.create_new_repo(name, description) {
            Ok(h) => Ok(h),
            Err(e) if e.0 == 409 => self.get(name).ok_or(e.1),
            Err(e) => Err(e.1),
        }
    }

    /// Create a repository that must not exist yet: 409 if it does. The name is
    /// not validated here (the API validates); the directory name is sanitized.
    pub fn create_new_repo(
        &self,
        name: &str,
        description: &str,
    ) -> Result<Arc<RepoHandle>, state::HubError> {
        self.create_new_repo_with(name, description, None)
    }

    /// [`Hub::create_new_repo`] with a chosen repository id (e.g. the id of a
    /// replica that already has changes signed for it). The id must not be
    /// used by another repository on this hub.
    pub fn create_new_repo_with(
        &self,
        name: &str,
        description: &str,
        id: Option<tenun_core::RepoId>,
    ) -> Result<Arc<RepoHandle>, state::HubError> {
        if let Some(store) = self.shared() {
            let rid = match id {
                Some(i) => i,
                None => random_seed().map_err(|e| HubError(500, e))?,
            };
            let meta = RepoMeta {
                name: name.to_string(),
                description: description.to_string(),
                id: tenun_core::hash::hex(&rid),
                accept_legacy_v1: false,
                created: state::now_ms(),
            };
            match store
                .create_meta(&meta)
                .map_err(|e| HubError(503, format!("store unavailable: {e}")))?
            {
                Created::Yes => {}
                Created::NameTaken => {
                    return Err(HubError(409, format!("repository {name} already exists")))
                }
                Created::IdTaken => {
                    return Err(HubError(
                        409,
                        "another repository on this hub already has that id".into(),
                    ))
                }
            }
            return self
                .load_shared(store.as_ref(), name)?
                .ok_or_else(|| HubError(500, "repository vanished after creation".into()));
        }
        let mut repos = self.repos.write_ok();
        if repos.contains_key(name) {
            return Err(state::HubError(
                409,
                format!("repository {name} already exists"),
            ));
        }
        if let Some(id) = id {
            if repos.values().any(|h| h.state.read_ok().id == id) {
                return Err(state::HubError(
                    409,
                    "another repository on this hub already has that id".into(),
                ));
            }
        }
        let dir = match &self.backend {
            Backend::Fs(fs) => Some(fs.repo_dir(name)),
            _ => None,
        };
        if let Some(d) = &dir {
            if d.join("repo.json").exists() {
                return Err(state::HubError(
                    409,
                    format!("repository directory for {name} already exists"),
                ));
            }
        }
        let mut s = RepoState::create(name, description, None)
            .map_err(|e| state::HubError(500, e.to_string()))?;
        if let Some(id) = id {
            s.set_id(id)
                .map_err(|e| state::HubError(500, e.to_string()))?;
        }
        if let Some(d) = dir {
            s.attach_dir(d)
                .map_err(|e| state::HubError(500, e.to_string()))?;
        }
        s.ensure_agent(self.key.public(), HUB_LABEL, Kind::Human);
        let h = RepoHandle::new(s);
        repos.insert(name.to_string(), h.clone());
        Ok(h)
    }

    /// Ask long-lived streams to end (graceful shutdown).
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Emit `stats` (a RepoSummary) at most once per 2 s per repo, when something changed.
    pub fn spawn_stats(self: &Arc<Self>) {
        let hub = self.clone();
        tokio::spawn(async move {
            let mut last: BTreeMap<String, u64> = BTreeMap::new();
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tick.tick().await;
                let repos: Vec<(String, Arc<RepoHandle>)> = hub
                    .repos
                    .read_ok()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                for (name, h) in repos {
                    if h.tx.receiver_count() == 0 {
                        continue;
                    }
                    let (v, j) = {
                        let s = h.state.read_ok();
                        if last.get(&name) == Some(&s.version) {
                            continue;
                        }
                        (s.version, s.summary())
                    };
                    last.insert(name, v);
                    let _ = h.tx.send(("stats", j.to_string()));
                }
            }
        });
    }
}

/// 32 bytes from the OS random source. Fails closed: there is no fallback
/// (it used to derive a guessable seed from the time and pid, finding L2).
pub(crate) fn random_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    use std::io::Read;
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| {
            format!("no OS randomness (/dev/urandom): {e}; refusing to create keys or tokens")
        })?;
    Ok(seed)
}

/// Create a directory (and parents) readable only by the hub's user (0700),
/// tightening an existing one (finding M3).
pub fn private_dir(d: &Path) -> Result<(), String> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(d).map_err(|e| format!("{}: {e}", d.display()))?;
    tighten(d, 0o700);
    Ok(())
}

/// Atomically write a secret file with mode 0600.
pub fn write_private(p: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = p.with_extension("tmp-private");
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let r = o.open(&tmp).and_then(|mut f| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(data)?;
        f.sync_all()
    });
    r.and_then(|_| fs::rename(&tmp, p))
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Narrow `p` to `mode` if group or others can access it, with a warning.
pub fn tighten(p: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::symlink_metadata(p) {
            let cur = m.permissions().mode() & 0o777;
            if !m.file_type().is_symlink() && cur & 0o077 != 0 {
                match fs::set_permissions(p, fs::Permissions::from_mode(mode)) {
                    Ok(()) => {
                        tracing::warn!(path = %p.display(), from = format!("{cur:o}"), to = format!("{mode:o}"), "was readable by other users; tightened")
                    }
                    Err(e) => {
                        tracing::warn!(path = %p.display(), error = %e, "is readable by other users and could not be tightened")
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (p, mode);
}
