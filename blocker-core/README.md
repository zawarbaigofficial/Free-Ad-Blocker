# blocker-core

OS-agnostic Rust core for the **Free Ad Blocker** Android app. It wraps
[Brave's adblock-rust](https://github.com/brave/adblock-rust) (crates.io
crate `adblock`, pinned `=0.13.2`) and answers one question for the
app's local `VpnService` DNS sinkhole: *should this hostname be
blocked?*

The crate builds as both a `cdylib` (`libblocker_core.so`, loaded by
Android via JNI) and an `rlib` (for tests and the bench example).

## Kotlin contract

```kotlin
package com.baig.freeadblocker

object NativeBlocker {
    init { System.loadLibrary("blocker_core") }

    external fun initEngine(listsDir: String): Boolean
    external fun shouldBlockDomain(domain: String): Boolean
    external fun addAllowlist(domain: String): Boolean
    external fun removeAllowlist(domain: String): Boolean
    external fun addDenylist(domain: String): Boolean
    external fun removeDenylist(domain: String): Boolean
    external fun reloadLists(): Boolean
    external fun ruleCount(): Int
}
```

JNI symbols are `Java_com_baig_freeadblocker_NativeBlocker_<method>`
(see `src/jni_bridge.rs`). Every entry point is panic-guarded
(`catch_unwind`) and returns `false`/`0` on any error instead of
throwing into Kotlin — a blocker bug must fail open, never crash the
app or break the user's DNS. `initEngine` returns whether
initialisation succeeded; call `ruleCount()` for the loaded rule count.

## Behaviour

- **Starter list**: `assets/starter-blocklist.txt` (~210 well-known
  ad/tracker domains) is embedded via `include_str!` and always
  loaded, so blocking works offline on first launch.
- **Downloaded lists**: every `*.txt` file in the lists directory is
  loaded on `initEngine`/`reloadLists`. Adblock Plus syntax
  (`||domain^`, `@@` exceptions, `$options`, …), hosts syntax
  (`0.0.0.0 domain`) and plain-domain lines are all accepted; hosts and
  plain lines are converted to `||domain^` rules. Cosmetic rules
  (`##`, …) are skipped — they are meaningless at the DNS layer.
  Unreadable list files are skipped rather than failing the whole load.
- **User lists**: `allowlist.txt` / `denylist.txt` in the lists
  directory, one sorted domain per line, written atomically
  (temp file + rename) on every add/remove and reloaded on
  init/reload. They are *not* parsed as filter lists.
- **Precedence**: allowlist (exact or parent-domain match) > denylist
  (exact or parent-domain match) > filter lists. Allowing
  `example.com` also allows `sub.example.com`, never `badexample.com`.
- **DNS vs URL semantics**: adblock-rust is a URL filter; a DNS
  sinkhole sees only hostnames. Plain `||domain^` rules therefore also
  go into an exact-domain `HashSet` matched against the domain and its
  parents (fast, and exactly DNS-shaped). Rules with `$options` stay
  out of that set (their meaning needs request context) and
  `@@||domain^` exceptions remove domains from it. On an exact-set
  miss, the domain is checked through the full engine as a synthetic
  third-party request `https://<domain>/` (type `other`), which
  catches wildcard/URL-pattern/option rules from lists like EasyList.
- **Normalisation**: queries may be bare domains or URL-like strings;
  scheme, userinfo, port, path, trailing dot and case are normalised
  away. Invalid input (empty, IP address, single label, non-ASCII —
  IDNA conversion is the caller's job) is never blocked.
- **Threading**: the live engine is behind
  `RwLock<Option<Arc<EngineState>>>`; lookups clone the `Arc` and run
  lock-free, reload builds a new engine off to the side and swaps it
  in atomically. This is why the `adblock` dependency disables
  default features: the default `single-thread` feature makes
  `Engine` non-`Sync` (it holds a `RefCell`); without it the engine
  is `Send + Sync` and safe to share across DNS threads.
- **Rule count** = deduplicated network rules fed to the engine
  (starter list included, allow/deny entries excluded).

## Build & test

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo test -j 2
cargo build --release -j 2
cargo run --release --example bench   # 100k should_block_domain calls
```

For Android, build the `cdylib` per ABI (e.g. with `cargo-ndk`) and
ship `libblocker_core.so` in `jniLibs/<abi>/`.

### Release profile

`opt-level = 3` (not `"z"`): `should_block_domain` runs on every DNS
query, and the engine/regex code benefits from full optimisation.
Binary size is recovered with thin LTO, one codegen unit and symbol
stripping. `panic` stays `"unwind"` — `panic = "abort"` would defeat
the JNI bridge's `catch_unwind` guards and crash the app process on
any Rust panic.

## License

MPL-2.0. This crate wraps Brave's `adblock-rust`, which is licensed
under the Mozilla Public License 2.0, and is itself distributed under
MPL-2.0. MPL-2.0 is file-level copyleft: modifications to MPL-covered
files must be made available under MPL-2.0 (with source), while the
larger combined work (e.g. the Android app) may be distributed under
other terms, provided MPL notices are preserved. This is a summary,
not legal advice; see <https://www.mozilla.org/en-US/MPL/2.0/>.
