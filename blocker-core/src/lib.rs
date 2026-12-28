//! `blocker_core` — DNS-level ad/tracker blocking for the Free Ad Blocker
//! Android app.
//!
//! This crate is OS-agnostic: it exposes a small Rust API
//! ([`init_engine`], [`should_block_domain`], allowlist/denylist
//! management, [`reload_lists`]) plus a JNI bridge (see `jni_bridge`)
//! matching the Kotlin `com.baig.freeadblocker.NativeBlocker` object.
//! The Android side runs a local `VpnService` DNS sinkhole and calls
//! [`should_block_domain`] for every queried hostname.
//!
//! # How blocking is decided
//!
//! Precedence, highest first:
//!
//! 1. **Allowlist** (user-managed, persisted): exact or parent-domain
//!    match always allows. `example.com` on the allowlist also allows
//!    `sub.example.com`, but not `badexample.com`.
//! 2. **Denylist** (user-managed, persisted): exact or parent-domain
//!    match always blocks.
//! 3. **Filter lists**: the bundled starter list
//!    (`assets/starter-blocklist.txt`, embedded with `include_str!` so
//!    first launch works offline) plus every `*.txt` file in the lists
//!    directory, evaluated by Brave's `adblock` engine.
//!
//! # DNS checks vs URL checks
//!
//! `adblock-rust` is built for URL-level filtering in a browser, while a
//! DNS sinkhole only sees a hostname. Two mechanisms bridge that gap:
//!
//! * An **exact-domain set**: every plain `||domain^` rule (and every
//!   hosts/plain-domain line, converted to that form) is also stored in
//!   a `HashSet`, and a query matches if the domain or any parent of it
//!   is in the set. This is fast and exactly matches DNS semantics:
//!   blocking `doubleclick.net` blocks all of its subdomains. Rules with
//!   `$options` (e.g. `$script`, `$third-party`, `$domain=...`) are
//!   deliberately *not* put in this set, because their meaning depends
//!   on request context a DNS query does not have. The one exception
//!   is `$important`, which is context-free: `||domain^$important` and
//!   `@@||domain^$important` are tracked in their own sets and resolved
//!   in adblock precedence order (`@@$important` > `||$important` >
//!   `@@` > `||`) before the engine is consulted. Rules anchored at a
//!   public suffix (`||co.uk^`, `@@||github.io^`, `||*.co.uk^`, …) are
//!   dropped entirely so a list can never block or unblock a whole
//!   suffix.
//! * The **engine itself**: if the exact set misses, the domain is
//!   checked as a synthetic request `https://<domain>/` with request
//!   type `other` and no source page (so it counts as third-party) via
//!   `Engine::check_network_request`. This catches URL-pattern,
//!   wildcard and option-bearing rules from downloaded lists such as
//!   EasyList/EasyPrivacy.
//!
//! Cosmetic rules (`##`, `#@#`, …) are skipped at load time: they hide
//! page elements and are meaningless at the DNS layer.
//!
//! # Threading
//!
//! The live engine sits behind `RwLock<Option<Arc<EngineState>>>`.
//! Lookups clone the `Arc` under a short read lock and then run
//! lock-free. [`init_engine`]/[`reload_lists`] build a brand-new
//! `Engine` off to the side and atomically swap the `Arc`, so in-flight
//! DNS lookups never see a half-built engine. Mutations (init, reload,
//! allow/deny edits) are serialised with a separate write mutex.
//!
//! # License
//!
//! This crate is MPL-2.0, the same license as Brave's `adblock-rust`
//! (the `adblock` crate on crates.io), which it wraps. MPL-2.0 is a
//! file-level copyleft: modifications to MPL-covered files must be made
//! available under MPL-2.0, while the larger combined work may be
//! distributed under other terms. See the crate README for details.

mod jni_bridge;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use adblock::lists::{ParseOptions, RuleTypes};
use adblock::request::Request;
use adblock::{Engine, FilterSet};

/// Bundled starter blocklist, always loaded (see module docs).
const STARTER_BLOCKLIST: &str = include_str!("../assets/starter-blocklist.txt");

const ALLOWLIST_FILE: &str = "allowlist.txt";
const DENYLIST_FILE: &str = "denylist.txt";

// Resource caps. Downloaded filter lists are untrusted input: without
// limits, one corrupt/malicious multi-GB file (or thousands of files,
// or a single multi-MB regex line) would OOM or wedge the VPN process
// at init/reload. The caps are generous versus real lists (EasyList +
// EasyPrivacy + AdGuard DNS together are well under 10 MiB / 200k
// rules); anything beyond them is skipped, not fatal, so blocking
// degrades instead of disappearing.
const MAX_LIST_FILES: usize = 64;
const MAX_LIST_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_LIST_BYTES: u64 = 96 * 1024 * 1024;
const MAX_RULES: usize = 600_000;
const MAX_RULE_LINE_BYTES: usize = 16 * 1024;
const MAX_USER_LIST_BYTES: u64 = 1024 * 1024;
const MAX_USER_ENTRIES: usize = 10_000;

/// Immutable snapshot of everything needed to answer lookups, except the
/// user lists, which can be edited in place (each behind its own lock).
struct EngineState {
    engine: Engine,
    /// Domains from plain `||domain^` / hosts / plain-domain rules.
    exact_domains: HashSet<String>,
    /// Domains from bare `@@||domain^` exception rules. Checked before
    /// the exact set so a subdomain exception (@@||sub.example.com^)
    /// is not overridden by a parent exact entry (example.com).
    exception_domains: HashSet<String>,
    /// Domains from `||domain^$important` rules: these beat plain
    /// `@@||domain^` exceptions in the exact-set layer, mirroring
    /// adblock semantics (the engine alone cannot, because the exact
    /// set is consulted first).
    important_domains: HashSet<String>,
    /// Domains from `@@||domain^$important` rules: the strongest
    /// exception, beating even `$important` block rules.
    important_exception_domains: HashSet<String>,
    /// Number of (deduplicated) network rules fed to the engine,
    /// starter list included; allow/deny entries are not counted.
    rule_count: usize,
    lists_dir: PathBuf,
    allowlist: RwLock<HashSet<String>>,
    denylist: RwLock<HashSet<String>>,
}

/// The live state. `None` until [`init_engine`] succeeds.
static STATE: RwLock<Option<Arc<EngineState>>> = RwLock::new(None);

/// Serialises init/reload/allow-deny mutations against each other.
/// Lookups never take this lock.
static WRITE_LOCK: Mutex<()> = Mutex::new(());

// Lock helpers that recover from poisoning instead of panicking: a
// panic in some earlier call must not wedge blocking for the process.
fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}
fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}
fn mutex_lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|e| e.into_inner())
}

fn current_state() -> Option<Arc<EngineState>> {
    read_lock(&STATE).clone()
}

/// Initialise (or re-initialise) the engine from `lists_dir`.
///
/// Creates `lists_dir` if needed. Loads the bundled starter list plus
/// every `*.txt` file in the directory (filter-list syntax, hosts
/// syntax and plain-domain lines are all accepted; `allowlist.txt` and
/// `denylist.txt` are treated as the user lists, not filter lists).
/// Individual unreadable, symlinked or oversize list files are
/// skipped (invalid UTF-8 is lossy-decoded) so one bad download
/// cannot disable blocking entirely; see the `MAX_*` caps.
///
/// Returns the number of network rules loaded.
pub fn init_engine(lists_dir: &Path) -> Result<usize, String> {
    let _guard = mutex_lock(&WRITE_LOCK);
    let state = build_state(lists_dir)?;
    let count = state.rule_count;
    *write_lock(&STATE) = Some(Arc::new(state));
    Ok(count)
}

/// Rebuild the engine from the directory given to [`init_engine`] and
/// atomically swap it in. Returns the new rule count, or an error if
/// the engine was never initialised.
pub fn reload_lists() -> Result<usize, String> {
    let _guard = mutex_lock(&WRITE_LOCK);
    let lists_dir = current_state()
        .map(|s| s.lists_dir.clone())
        .ok_or_else(|| "engine not initialised".to_string())?;
    let state = build_state(&lists_dir)?;
    let count = state.rule_count;
    *write_lock(&STATE) = Some(Arc::new(state));
    Ok(count)
}

/// Whether `domain` should be blocked (sinkholed) at the DNS layer.
///
/// Accepts a bare domain or anything domain-like (scheme, port, path,
/// trailing dot, mixed case are normalised away). Invalid input and
/// calls before [`init_engine`] return `false` — fail open, never break
/// the user's DNS because of a blocker bug.
pub fn should_block_domain(domain: &str) -> bool {
    let Some(domain) = normalize_domain(domain) else {
        return false;
    };
    let Some(state) = current_state() else {
        return false;
    };

    // 1. Allowlist wins over everything.
    if set_matches(&read_lock(&state.allowlist), &domain) {
        return false;
    }
    // 2. Denylist wins over the filter lists.
    if set_matches(&read_lock(&state.denylist), &domain) {
        return true;
    }
    // 3a. Exact-domain set (plain ||domain^ / hosts / plain rules),
    // with @@ exceptions and $important rules resolved in adblock
    // precedence order: @@$important > ||$important > @@ > ||.
    if set_matches(&state.important_exception_domains, &domain) {
        // Strongest exception: allow outright. (Falling through to
        // the engine would let its own $important block rule win,
        // which is the opposite of the intended precedence; user
        // allow/deny lists above still take priority over this.)
        return false;
    }
    if set_matches(&state.important_domains, &domain)
        || (!set_matches(&state.exception_domains, &domain)
            && set_matches(&state.exact_domains, &domain))
    {
        return true;
    }
    // 3b. Full adblock engine against a synthetic URL, for wildcard,
    // URL-pattern and $option rules. Empty source => third-party.
    let url = format!("https://{domain}/");
    match Request::new(&url, "", "other", "GET") {
        Ok(request) => state.engine.check_network_request(&request).should_block(),
        Err(_) => false,
    }
}

/// Add `domain` to the persisted allowlist. Returns `true` if the
/// domain is on the allowlist afterwards (including if it already
/// was); `false` for invalid input, an uninitialised engine, or a
/// persistence failure (in which case the in-memory change is rolled
/// back so memory and disk never disagree).
pub fn add_allowlist(domain: &str) -> bool {
    edit_user_list(domain, UserList::Allow, true)
}

/// Remove `domain` from the allowlist. Returns `true` only if it was
/// present and the removal was persisted.
pub fn remove_allowlist(domain: &str) -> bool {
    edit_user_list(domain, UserList::Allow, false)
}

/// Add `domain` to the persisted denylist. Same return semantics as
/// [`add_allowlist`]. A domain may sit on both lists; the allowlist
/// takes precedence in [`should_block_domain`].
pub fn add_denylist(domain: &str) -> bool {
    edit_user_list(domain, UserList::Deny, true)
}

/// Remove `domain` from the denylist. Returns `true` only if it was
/// present and the removal was persisted.
pub fn remove_denylist(domain: &str) -> bool {
    edit_user_list(domain, UserList::Deny, false)
}

/// Number of network rules currently loaded (0 before init).
pub fn rule_count() -> usize {
    current_state().map(|s| s.rule_count).unwrap_or(0)
}

/// Current allowlist entries, sorted. Empty before init.
pub fn allowlist() -> Vec<String> {
    user_list_entries(UserList::Allow)
}

/// Current denylist entries, sorted. Empty before init.
pub fn denylist() -> Vec<String> {
    user_list_entries(UserList::Deny)
}

/// Whether [`init_engine`] has succeeded at least once.
pub fn is_initialized() -> bool {
    current_state().is_some()
}

/// Normalise user/DNS input into a bare lowercase domain, or `None` if
/// it is not a plausible domain. Strips scheme, userinfo, port, path,
/// query, fragment, a leading `*.`/`.` and trailing dots. Rejects
/// empty/overlong input, IP addresses, single labels (no dot),
/// empty/overlong labels, labels starting or ending with `-`/`_`,
/// non-alphabetic TLDs (except `xn--` punycode TLDs), public suffixes,
/// and non-ASCII input (IDNA/punycode conversion is the caller's job;
/// `xn--…` passes). The ASCII check runs before lowercasing so Unicode
/// characters that lowercase into ASCII (e.g. U+212A KELVIN SIGN -> `k`)
/// cannot smuggle a different domain past validation.
pub fn normalize_domain(input: &str) -> Option<String> {
    // A domain is at most 253 chars; allow generous room for a pasted
    // URL around it, but do not scan unbounded input on the DNS path.
    if input.len() > 4096 {
        return None;
    }
    let trimmed = input.trim();
    if !trimmed.is_ascii() {
        return None;
    }
    // Work on slices of the input (no allocation) until validation;
    // only the final lowercase copy allocates. DNS queries arrive
    // already lowercase, so that copy is the only one on the hot path.
    let mut s = trimmed;
    if let Some(idx) = s.find("://") {
        let scheme = &s[..idx];
        let valid_scheme = !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if !valid_scheme {
            return None;
        }
        s = &s[idx + 3..];
    }
    // Cut path / query / fragment.
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }
    // Strip userinfo.
    if let Some(idx) = s.rfind('@') {
        s = &s[idx + 1..];
    }
    if s.starts_with('[') {
        return None; // IP literal, not a domain.
    }
    // Strip port, validating it is a real TCP/UDP port.
    if let Some(idx) = s.rfind(':') {
        let (host, port) = s.split_at(idx);
        let port = &port[1..];
        match port.parse::<u16>() {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if host.contains(':') {
            return None;
        }
        s = host;
    }
    let s = s.trim_end_matches('.');
    let s = s.strip_prefix("*.").unwrap_or(s);
    let s = s.strip_prefix('.').unwrap_or(s);

    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        validate_domain(&s.to_ascii_lowercase())
    } else {
        validate_domain(s)
    }
}

/// Validate an already-lowercase ASCII candidate domain.
fn validate_domain(s: &str) -> Option<String> {
    if s.len() < 4 || s.len() > 253 || !s.contains('.') || !s.is_ascii() {
        return None;
    }
    let mut labels = s.split('.').peekable();
    while let Some(label) = labels.next() {
        let is_tld = labels.peek().is_none();
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with(['-', '_']) || label.ends_with(['-', '_']) {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        if is_tld {
            // TLDs are alphabetic (or xn-- punycode). This also rejects
            // IPv4 addresses (numeric TLD), 1-char TLDs, and nonsense
            // like `example.c_m` / `example.c0m`.
            let punycode_tld = label.starts_with("xn--") && label.len() > 4;
            if label.len() < 2 || !(punycode_tld || label.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                return None;
            }
        }
    }
    // Reject public suffixes themselves (co.uk, github.io, ...): as a
    // list entry they would block/allow everything underneath them.
    if psl::suffix_str(s) == Some(s) {
        return None;
    }
    Some(s.to_string())
}

/// True if `domain` (already normalised) is itself a public suffix.
fn is_public_suffix(domain: &str) -> bool {
    psl::suffix_str(domain) == Some(domain)
}

/// True if `domain` or any parent of it is in `set`.
fn set_matches(set: &HashSet<String>, domain: &str) -> bool {
    let mut candidate = domain;
    loop {
        if set.contains(candidate) {
            return true;
        }
        match candidate.find('.') {
            Some(idx) => candidate = &candidate[idx + 1..],
            None => return false,
        }
    }
}

#[derive(Clone, Copy)]
enum UserList {
    Allow,
    Deny,
}

impl UserList {
    fn file_name(self) -> &'static str {
        match self {
            UserList::Allow => ALLOWLIST_FILE,
            UserList::Deny => DENYLIST_FILE,
        }
    }
    fn set(self, state: &EngineState) -> &RwLock<HashSet<String>> {
        match self {
            UserList::Allow => &state.allowlist,
            UserList::Deny => &state.denylist,
        }
    }
}

fn user_list_entries(list: UserList) -> Vec<String> {
    let Some(state) = current_state() else {
        return Vec::new();
    };
    let mut entries: Vec<String> = read_lock(list.set(&state)).iter().cloned().collect();
    entries.sort();
    entries
}

fn edit_user_list(domain: &str, list: UserList, add: bool) -> bool {
    let Some(domain) = normalize_domain(domain) else {
        return false;
    };
    let _guard = mutex_lock(&WRITE_LOCK);
    let Some(state) = current_state() else {
        return false;
    };
    let changed = {
        let mut set = write_lock(list.set(&state));
        if add {
            if !set.contains(&domain) && set.len() >= MAX_USER_ENTRIES {
                return false; // cap: refuse rather than grow unbounded
            }
            set.insert(domain.clone())
        } else {
            set.remove(&domain)
        }
    };
    if !changed {
        // Add: already present => success. Remove: was absent => failure.
        return add;
    }
    if persist_user_list(&state, list).is_err() {
        // Roll back so in-memory state matches what is on disk.
        let mut set = write_lock(list.set(&state));
        if add {
            set.remove(&domain);
        } else {
            set.insert(domain);
        }
        return false;
    }
    true
}

/// Write a user list to `<lists_dir>/<allowlist|denylist>.txt`, one
/// sorted domain per line, via a temp file + rename so a crash
/// mid-write cannot truncate the previous list. The temp file is
/// created with `create_new` after removing any stale one, so a
/// planted symlink at the temp path cannot redirect the write outside
/// the lists directory; the rename replaces (never follows) any
/// symlink at the destination. File and directory are fsynced so the
/// edit survives a power loss, not just a process crash.
fn persist_user_list(state: &EngineState, list: UserList) -> Result<(), String> {
    let mut entries: Vec<String> = read_lock(list.set(state)).iter().cloned().collect();
    entries.sort();
    let mut text = entries.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    let path = state.lists_dir.join(list.file_name());
    let tmp_path = state.lists_dir.join(format!("{}.tmp", list.file_name()));
    // Remove a stale temp file/symlink; create_new below then refuses
    // to follow anything planted in its place.
    let _ = fs::remove_file(&tmp_path);
    let write_tmp = || -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("creating {}: {e}", tmp_path.display()))?;
        file.write_all(text.as_bytes())
            .map_err(|e| format!("writing {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("syncing {}: {e}", tmp_path.display()))
    };
    if let Err(e) = write_tmp() {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    fs::rename(&tmp_path, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("renaming to {}: {e}", path.display())
    })?;
    // Best-effort directory fsync so the rename itself is durable.
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(&state.lists_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Read a regular file as text, refusing symlinks, non-regular files
/// and anything over `max_bytes`. Invalid UTF-8 is lossy-decoded so a
/// few bad bytes cannot discard a whole downloaded list (the affected
/// lines simply fail domain validation downstream). `None` on any
/// problem; callers skip the file and keep blocking with the rest.
fn read_capped_text(path: &Path, max_bytes: u64) -> Option<String> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > max_bytes {
        return None; // symlink, directory, fifo, or oversize
    }
    // O_NOFOLLOW (Linux/Android value) closes the stat/open TOCTOU
    // window: even if the path is swapped for a symlink after the
    // metadata check, the open fails instead of following it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(0o400_000) // O_NOFOLLOW
            .open(path)
            .ok()?
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    // take(max+1) also guards against the file growing after stat.
    file.take(max_bytes + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Load a persisted user list; missing/oversize/symlinked file means
/// empty, invalid lines and `#`/`!` comments are ignored, and at most
/// [`MAX_USER_ENTRIES`] entries are kept.
fn load_user_list(lists_dir: &Path, list: UserList) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Some(text) = read_capped_text(&lists_dir.join(list.file_name()), MAX_USER_LIST_BYTES) {
        for line in text.lines() {
            if set.len() >= MAX_USER_ENTRIES {
                break;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', '!']) {
                continue;
            }
            if let Some(domain) = normalize_domain(line) {
                set.insert(domain);
            }
        }
    }
    set
}

/// Accumulates rules while parsing list text.
#[derive(Default)]
struct RuleCollector {
    rules: Vec<String>,
    seen: HashSet<String>,
    exact_domains: HashSet<String>,
    exception_domains: HashSet<String>,
    important_domains: HashSet<String>,
    important_exception_domains: HashSet<String>,
}

impl RuleCollector {
    fn add_rule(&mut self, rule: String) {
        if self.rules.len() < MAX_RULES && self.seen.insert(rule.clone()) {
            self.rules.push(rule);
        }
    }

    fn add_domain_rule(&mut self, domain: String) {
        self.add_rule(format!("||{domain}^"));
        self.exact_domains.insert(domain);
    }

    fn process_text(&mut self, text: &str) {
        for line in text.lines() {
            if self.rules.len() >= MAX_RULES {
                break;
            }
            self.process_line(line);
        }
    }

    fn process_line(&mut self, raw_line: &str) {
        if raw_line.len() > MAX_RULE_LINE_BYTES {
            return; // pathological line (e.g. giant regex): skip it
        }
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('!')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            return; // blank, comment, or "[Adblock Plus ...]" header
        }
        // Cosmetic / scriptlet rules are meaningless for DNS blocking.
        // Only treat ##/#@#/#?#/#%# as cosmetic markers on lines that
        // are not network rules: `||ads.example.com/##banner` and
        // `/ad##/` are network patterns, not cosmetic rules.
        let network_prefixed = line.starts_with("||")
            || line.starts_with('|')
            || line.starts_with('/')
            || line.starts_with("@@||");
        if !network_prefixed
            && (line.contains("##")
                || line.contains("#@#")
                || line.contains("#?#")
                || line.contains("#%#"))
        {
            return;
        }
        // Strip a trailing " # comment" (hosts-file style). Regex rules
        // may legitimately contain " #", so leave those untouched.
        let line = if line.starts_with('/') {
            line
        } else {
            match line.find(" #") {
                Some(idx) => line[..idx].trim_end(),
                None => line,
            }
        };
        if line.is_empty() {
            return;
        }

        // Domain-anchored rules, blocking (||domain^...) and exception
        // (@@||domain^...) alike.
        let (exception, anchored) = match line.strip_prefix("@@") {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        if let Some(rest) = anchored.strip_prefix("||") {
            self.process_anchored_rule(line, rest, exception);
            return;
        }
        if exception {
            // Non-anchored exception (@@/regex/, @@|url...): engine-only.
            self.add_rule(line.to_string());
            return;
        }

        // Other adblock-syntax network rules: |url..., /regex/,
        // anything carrying $options. Pass through untouched.
        if line.starts_with('|') || line.starts_with('/') || line.contains('$') {
            self.add_rule(line.to_string());
            return;
        }

        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else { return };
        let rest: Vec<&str> = tokens.collect();

        // Hosts syntax: "0.0.0.0 domain [domain...]" (any IP works;
        // the IP itself is ignored, the domain is sinkholed).
        if !rest.is_empty() && first.parse::<IpAddr>().is_ok() {
            for token in rest {
                // Tolerate a comment glued to the last hostname.
                let token = token.split('#').next().unwrap_or("");
                if let Some(domain) = normalize_domain(token) {
                    self.add_domain_rule(domain);
                }
            }
            return;
        }

        // Plain-domain line.
        if rest.is_empty() {
            let token = first.split('#').next().unwrap_or("");
            if let Some(domain) = normalize_domain(token) {
                self.add_domain_rule(domain);
            }
        }
        // Anything else is not a rule we understand; ignore it.
    }

    /// Handle a `||...` / `@@||...` rule. `rest` is the part after
    /// the `||`; `line` is the full original rule for the engine.
    fn process_anchored_rule(&mut self, line: &str, rest: &str, exception: bool) {
        // A leading wildcard (||*.example.com^) is part of the host
        // pattern, not a separator: strip it before segmenting, or
        // ||*.co.uk^ would segment to "" and slip past the suffix
        // guard below into the engine. Wildcard rules never earn an
        // exact-set entry; the engine evaluates them.
        let (wildcard, rest) = match rest.strip_prefix("*.").or_else(|| rest.strip_prefix('*')) {
            Some(stripped) => (true, stripped),
            None => (false, rest),
        };
        // The anchored host segment ends at the first separator,
        // option, path, wildcard, port or anchor character.
        let end = rest
            .find(['^', '$', '/', '*', ':', '|'])
            .unwrap_or(rest.len());
        let segment = &rest[..end];
        let remainder = &rest[end..];

        // Drop rules anchored at a public suffix (||co.uk^,
        // @@||github.io^, ||*.co.uk^, ||co.uk.^, ||CO.UK:80^): they
        // would block or unblock everything underneath it. The check
        // uses the normalised candidate so case, a leading wildcard
        // and a trailing dot cannot bypass it.
        let candidate = segment
            .trim_start_matches('*')
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !candidate.is_empty() && is_public_suffix(&candidate) {
            return;
        }

        // Only a bare ||domain^ (optionally $important) has pure DNS
        // semantics and earns an exact-set entry; rules with a path or
        // other $options ($script, $domain=..., $third-party) depend
        // on request context and are left for the engine. The domain
        // is normalised from the raw segment, and the remainder is
        // measured from the segment end, so `||ADS.example.com.^`
        // (trailing dot, mixed case) still registers correctly.
        let bare = !wildcard && remainder == "^";
        let important = !wildcard && remainder == "^$important";
        if bare || important {
            if let Some(domain) = normalize_domain(segment) {
                match (exception, important) {
                    (false, false) => {
                        self.exact_domains.insert(domain);
                    }
                    (false, true) => {
                        self.exact_domains.insert(domain.clone());
                        self.important_domains.insert(domain);
                    }
                    (true, false) => {
                        self.exception_domains.insert(domain);
                    }
                    (true, true) => {
                        self.exception_domains.insert(domain.clone());
                        self.important_exception_domains.insert(domain);
                    }
                }
            }
        }
        self.add_rule(line.to_string());
    }
}

/// Build a complete new [`EngineState`] from `lists_dir` without
/// touching the live state; callers swap it in atomically.
fn build_state(lists_dir: &Path) -> Result<EngineState, String> {
    fs::create_dir_all(lists_dir)
        .map_err(|e| format!("creating lists dir {}: {e}", lists_dir.display()))?;

    let mut collector = RuleCollector::default();
    collector.process_text(STARTER_BLOCKLIST);

    // Downloaded lists: every regular *.txt file except the user
    // lists, in sorted order for determinism. Symlinks and other
    // non-regular files are skipped so a planted link cannot make the
    // engine read (and parse) files outside the lists directory, and
    // the user-list name check is case-insensitive so an
    // `ALLOWLIST.TXT` can never be misread as a block list. Unreadable
    // or oversize files are skipped (see init_engine docs); file
    // count and total bytes are capped (see MAX_* constants).
    let mut list_files: Vec<PathBuf> = Vec::new();
    let entries = fs::read_dir(lists_dir)
        .map_err(|e| format!("reading lists dir {}: {e}", lists_dir.display()))?;
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue; // symlink, directory, fifo, ...
        }
        let path = entry.path();
        let is_txt = path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
        let is_user_list = path.file_name().is_some_and(|name| {
            name.eq_ignore_ascii_case(ALLOWLIST_FILE) || name.eq_ignore_ascii_case(DENYLIST_FILE)
        });
        if is_txt && !is_user_list {
            list_files.push(path);
        }
    }
    list_files.sort();
    list_files.truncate(MAX_LIST_FILES);
    let mut total_bytes: u64 = 0;
    for path in list_files {
        if total_bytes >= MAX_TOTAL_LIST_BYTES {
            break;
        }
        let budget = MAX_LIST_FILE_BYTES.min(MAX_TOTAL_LIST_BYTES - total_bytes);
        if let Some(text) = read_capped_text(&path, budget) {
            total_bytes += text.len() as u64;
            collector.process_text(&text);
        }
    }

    // @@||domain^ exceptions are consulted at lookup time (before the
    // exact set), which also handles subdomain exceptions correctly.

    let rule_count = collector.rules.len();
    let mut filter_set = FilterSet::new(false);
    filter_set.add_filter_list(
        collector.rules.join("\n"),
        ParseOptions {
            // Network rules only: cosmetic rules were already dropped,
            // and this keeps the engine smaller/faster.
            rule_types: RuleTypes::NetworkOnly,
            ..ParseOptions::default()
        },
    );
    let engine = Engine::new_with_filter_set(filter_set);

    Ok(EngineState {
        engine,
        exact_domains: collector.exact_domains,
        exception_domains: collector.exception_domains,
        important_domains: collector.important_domains,
        important_exception_domains: collector.important_exception_domains,
        rule_count,
        lists_dir: lists_dir.to_path_buf(),
        allowlist: RwLock::new(load_user_list(lists_dir, UserList::Allow)),
        denylist: RwLock::new(load_user_list(lists_dir, UserList::Deny)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The engine is global state, so tests must not run concurrently.
    static TEST_LOCK: Mutex<()> = Mutex::new(());
    static DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let n = DIR_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "blocker-core-test-{}-{name}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn serial() -> MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn starter_list_blocks_ads_and_trackers() {
        let _g = serial();
        let dir = TempDir::new("starter");
        let count = init_engine(dir.path()).unwrap();
        assert!(count >= 150, "starter rule count was {count}");
        assert_eq!(rule_count(), count);
        assert!(is_initialized());

        for blocked in [
            "doubleclick.net",
            "ads.doubleclick.net",
            "googleadservices.com",
            "pagead2.googlesyndication.com",
            "connect.facebook.net",
            "google-analytics.com",
            "adnxs.com",
            "criteo.com",
        ] {
            assert!(should_block_domain(blocked), "{blocked} should be blocked");
        }
        for allowed in [
            "example.com",
            "wikipedia.org",
            "en.wikipedia.org",
            "google.com",
            "github.com",
            "facebook.com",
        ] {
            assert!(!should_block_domain(allowed), "{allowed} should be allowed");
        }
    }

    #[test]
    fn normalisation_of_queries() {
        let _g = serial();
        let dir = TempDir::new("normalisation");
        init_engine(dir.path()).unwrap();

        assert!(should_block_domain(
            "HTTPS://Ads.DoubleClick.NET.:443/path?q=1"
        ));
        assert!(should_block_domain("doubleclick.net."));
        assert!(!should_block_domain("EXAMPLE.COM."));
        assert!(!should_block_domain("https://example.com:8080/some/path"));
        assert!(!should_block_domain(""));
        assert!(!should_block_domain("not a domain"));
        assert!(!should_block_domain("localhost"));
        assert!(!should_block_domain("127.0.0.1"));
    }

    #[test]
    fn normalize_domain_cases() {
        assert_eq!(
            normalize_domain("  Sub.Example.COM. ").as_deref(),
            Some("sub.example.com")
        );
        assert_eq!(
            normalize_domain("https://user@ads.example.com:8443/x?y#z").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            normalize_domain("*.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            normalize_domain("xn--nxasmq6b.example").as_deref(),
            Some("xn--nxasmq6b.example")
        );
        for invalid in [
            "",
            "example",
            "-bad.example.com",
            "bad-.example.com",
            "exa mple.com",
            "example..com",
            "example.com:abc",
            "[::1]",
            "192.168.1.1",
            "example.c",
        ] {
            assert_eq!(
                normalize_domain(invalid),
                None,
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn allowlist_overrides_and_persists() {
        let _g = serial();
        let dir = TempDir::new("allowlist");
        init_engine(dir.path()).unwrap();
        assert!(should_block_domain("ads.doubleclick.net"));

        assert!(add_allowlist("doubleclick.net"));
        assert!(add_allowlist("doubleclick.net")); // already present: still true
        assert!(!should_block_domain("doubleclick.net"));
        assert!(!should_block_domain("ads.doubleclick.net")); // parent match
        assert_eq!(allowlist(), vec!["doubleclick.net".to_string()]);

        // Persisted to disk and reloaded by a fresh init.
        let on_disk = fs::read_to_string(dir.path().join("allowlist.txt")).unwrap();
        assert!(on_disk.contains("doubleclick.net"));
        init_engine(dir.path()).unwrap();
        assert!(!should_block_domain("ads.doubleclick.net"));

        assert!(remove_allowlist("doubleclick.net"));
        assert!(!remove_allowlist("doubleclick.net")); // already gone
        assert!(should_block_domain("ads.doubleclick.net"));
        assert!(allowlist().is_empty());
    }

    #[test]
    fn denylist_add_remove_and_precedence() {
        let _g = serial();
        let dir = TempDir::new("denylist");
        init_engine(dir.path()).unwrap();
        assert!(!should_block_domain("example.com"));

        assert!(add_denylist("example.com"));
        assert!(should_block_domain("example.com"));
        assert!(should_block_domain("sub.example.com")); // parent match
        assert!(!should_block_domain("badexample.com")); // not a suffix match
        assert_eq!(denylist(), vec!["example.com".to_string()]);

        // Allowlist beats denylist.
        assert!(add_allowlist("example.com"));
        assert!(!should_block_domain("sub.example.com"));
        assert!(remove_allowlist("example.com"));
        assert!(should_block_domain("sub.example.com"));

        assert!(remove_denylist("example.com"));
        assert!(!remove_denylist("example.com"));
        assert!(!should_block_domain("example.com"));
        assert!(!add_denylist("not a domain"));
    }

    #[test]
    fn custom_lists_hosts_plain_rules_exceptions_and_reload() {
        let _g = serial();
        let dir = TempDir::new("custom");
        fs::write(
            dir.path().join("custom.txt"),
            "\
! a comment
[Adblock Plus 2.0]
0.0.0.0 tracker.example.org
127.0.0.1 localads.example.net # hosts comment
plainads.example.com
||ruleads.example.com^
||allowedads.example.com^
@@||allowedads.example.com^
example.com##.ad-banner
||optads.example.com^$third-party
",
        )
        .unwrap();

        let count_before = init_engine(dir.path()).unwrap();
        assert!(should_block_domain("tracker.example.org")); // hosts syntax
        assert!(should_block_domain("www.tracker.example.org"));
        assert!(should_block_domain("localads.example.net"));
        assert!(should_block_domain("plainads.example.com")); // plain domain
        assert!(should_block_domain("ruleads.example.com")); // ||rule^
        assert!(!should_block_domain("allowedads.example.com")); // @@ exception
        assert!(!should_block_domain("example.com")); // cosmetic rule ignored
        assert!(should_block_domain("optads.example.com")); // $third-party via engine

        // Add a rule to the file and reload: new domain blocked, count grows.
        fs::write(
            dir.path().join("custom.txt"),
            "0.0.0.0 tracker.example.org\n||newads.example.com^\n",
        )
        .unwrap();
        let count_after = reload_lists().unwrap();
        assert!(should_block_domain("newads.example.com"));
        assert!(!should_block_domain("plainads.example.com")); // old rule gone
        assert!(count_after < count_before);
        assert_eq!(rule_count(), count_after);
    }

    #[test]
    fn subdomain_exception_and_public_suffix_guard() {
        let _g = serial();
        let dir = TempDir::new("exceptions");
        fs::write(
            dir.path().join("custom.txt"),
            "||example.com^\n@@||sub.example.com^\n||co.uk^\n",
        )
        .unwrap();
        init_engine(dir.path()).unwrap();
        assert!(should_block_domain("example.com"));
        assert!(should_block_domain("other.example.com"));
        assert!(!should_block_domain("sub.example.com")); // @@ exception wins
        assert!(!should_block_domain("deep.sub.example.com"));
        // Public suffixes can never be list entries.
        assert_eq!(normalize_domain("co.uk"), None);
        assert_eq!(normalize_domain("github.io"), None);
        assert!(!add_denylist("co.uk"));
        assert!(!should_block_domain("news.example.co.uk"));
    }

    #[test]
    fn user_list_files_are_not_treated_as_filter_lists() {
        let _g = serial();
        let dir = TempDir::new("userfiles");
        // A denylist.txt on disk must load as the denylist, and must not
        // also be parsed as a filter list (which would double-count and,
        // worse, keep blocking after removal + reload).
        fs::write(dir.path().join("denylist.txt"), "denied.example.com\n").unwrap();
        init_engine(dir.path()).unwrap();
        assert!(should_block_domain("denied.example.com"));

        assert!(remove_denylist("denied.example.com"));
        reload_lists().unwrap();
        assert!(!should_block_domain("denied.example.com"));
    }
    #[test]
    fn normalize_domain_hardening_cases() {
        // Unicode that lowercases into ASCII must not smuggle a domain.
        assert_eq!(normalize_domain("\u{212A}elvin.example.com"), None);
        assert_eq!(normalize_domain("bücher.example.com"), None);
        assert_eq!(
            normalize_domain("xn--bcher-kva.example").as_deref(),
            Some("xn--bcher-kva.example")
        );
        // Port must be a real port; scheme must be a real scheme.
        assert_eq!(normalize_domain("example.com:65536"), None);
        assert_eq!(normalize_domain("example.com:0"), None);
        assert_eq!(
            normalize_domain("example.com:00080").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_domain("://example.com"), None);
        assert_eq!(normalize_domain("1http://example.com"), None);
        // TLDs are alphabetic or punycode; underscore labels elsewhere ok.
        assert_eq!(normalize_domain("example.c_m"), None);
        assert_eq!(normalize_domain("example.c0m"), None);
        // Service labels (_dmarc, _srv) are never blocked: leading
        // underscore labels are rejected, so they fail open even if a
        // parent domain is denylisted.
        assert_eq!(normalize_domain("_dmarc.example.com"), None);
        assert_eq!(
            normalize_domain("example.xn--vermgensberatung-pwb").as_deref(),
            Some("example.xn--vermgensberatung-pwb")
        );
        // Unbounded input is rejected without scanning it all.
        assert_eq!(normalize_domain(&"a".repeat(5000)), None);
    }

    #[test]
    fn public_suffix_guard_cannot_be_bypassed() {
        let _g = serial();
        let dir = TempDir::new("suffix-bypass");
        fs::write(
            dir.path().join("custom.txt"),
            "||co.uk^
||*.co.uk^
||co.uk.^
||CO.UK:80^
@@||github.io^
||ads.example.co.uk^
@@||tracker.example.com^$important
||tracker.example.com^
||imp.example.com^$important
@@||imp.example.com^
||both.example.com^$important
@@||both.example.com^$important
||trailing.example.com.^
",
        )
        .unwrap();
        init_engine(dir.path()).unwrap();
        // No suffix-wide blocking/unblocking, however it is spelled.
        assert!(!should_block_domain("news.example.co.uk"));
        assert!(!should_block_domain("anything.github.io"));
        // A real registrable domain under a suffix still blocks.
        assert!(should_block_domain("ads.example.co.uk"));
        assert!(should_block_domain("sub.ads.example.co.uk"));
        // $important precedence: @@$important > ||$important > @@ > ||.
        assert!(!should_block_domain("tracker.example.com"));
        assert!(should_block_domain("imp.example.com"));
        assert!(!should_block_domain("both.example.com"));
        // Trailing-dot anchored rule still registers in the exact set.
        assert!(should_block_domain("trailing.example.com"));
    }

    #[test]
    fn oversize_and_malformed_lists_are_skipped_not_fatal() {
        let _g = serial();
        let dir = TempDir::new("oversize");
        // A list file over the per-file cap is skipped entirely.
        let big = "||bigads.example.com^\n".repeat(2_000_000);
        assert!(big.len() as u64 > MAX_LIST_FILE_BYTES);
        fs::write(dir.path().join("big.txt"), big).unwrap();
        // Invalid UTF-8 in one line does not discard the whole file.
        let mut bytes = b"||goodads.example.com^\n\xff\xfe garbage\n".to_vec();
        bytes.extend_from_slice(b"||moreads.example.net^\n");
        fs::write(dir.path().join("mixed.txt"), bytes).unwrap();
        // A pathological single line is skipped; neighbours still load.
        let long_line = format!("/{} /\n||lineads.example.org^\n", "a".repeat(20_000));
        fs::write(dir.path().join("long.txt"), long_line).unwrap();
        // Uppercase user-list name is never read as a block list.
        fs::write(dir.path().join("ALLOWLIST.TXT"), "sneaky.example.com\n").unwrap();

        init_engine(dir.path()).unwrap();
        assert!(!should_block_domain("bigads.example.com"));
        assert!(should_block_domain("goodads.example.com"));
        assert!(should_block_domain("moreads.example.net"));
        assert!(should_block_domain("lineads.example.org"));
        assert!(!should_block_domain("sneaky.example.com"));
        // Starter list still active throughout.
        assert!(should_block_domain("doubleclick.net"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lists_and_temp_files_are_not_followed() {
        let _g = serial();
        let dir = TempDir::new("symlinks");
        let outside = TempDir::new("symlinks-outside");
        fs::write(
            outside.path().join("evil.txt"),
            "||linkedads.example.com^\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("evil.txt"),
            dir.path().join("linked.txt"),
        )
        .unwrap();
        // A symlinked user list is ignored, not read.
        fs::write(outside.path().join("allow.txt"), "doubleclick.net\n").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("allow.txt"),
            dir.path().join("allowlist.txt"),
        )
        .unwrap();
        init_engine(dir.path()).unwrap();
        assert!(!should_block_domain("linkedads.example.com"));
        assert!(should_block_domain("doubleclick.net")); // not allowlisted via link

        // A planted symlink at the persist temp path must not redirect
        // the write onto its target.
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, "original\n").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("denylist.txt.tmp")).unwrap();
        assert!(add_denylist("denied.example.com"));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original\n");
        assert!(should_block_domain("denied.example.com"));
        // And the persisted list survives a reload.
        reload_lists().unwrap();
        assert!(should_block_domain("denied.example.com"));
        assert_eq!(denylist(), vec!["denied.example.com".to_string()]);
    }

    #[test]
    fn user_list_entry_cap_is_enforced() {
        let _g = serial();
        let dir = TempDir::new("usercap");
        // Seed a full allowlist on disk; one more add must be refused,
        // while re-adding an existing entry still succeeds.
        let mut text = String::new();
        for i in 0..MAX_USER_ENTRIES {
            text.push_str(&format!("host{i}.example.com\n"));
        }
        fs::write(dir.path().join("allowlist.txt"), text).unwrap();
        init_engine(dir.path()).unwrap();
        assert_eq!(allowlist().len(), MAX_USER_ENTRIES);
        assert!(!add_allowlist("onemore.example.com"));
        assert!(add_allowlist("host0.example.com"));
        assert!(remove_allowlist("host0.example.com"));
        assert!(add_allowlist("onemore.example.com"));
    }

    #[test]
    fn concurrent_lookups_during_reload_and_edits() {
        let _g = serial();
        let dir = TempDir::new("concurrent");
        init_engine(dir.path()).unwrap();
        let path = dir.path().to_path_buf();
        let lookup = std::thread::spawn(|| {
            for _ in 0..2_000 {
                // Starter blocking must hold throughout every swap.
                assert!(should_block_domain("ads.doubleclick.net"));
                let _ = should_block_domain("example.com");
            }
        });
        for i in 0..20 {
            assert!(add_denylist(&format!("host{i}.example.com")));
            reload_lists().unwrap();
            assert!(remove_denylist(&format!("host{i}.example.com")));
        }
        lookup.join().unwrap();
        init_engine(&path).unwrap();
        assert!(should_block_domain("doubleclick.net"));
    }
}
