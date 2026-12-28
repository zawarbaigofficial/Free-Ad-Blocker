# Free Ad Blocker — blocker-core verification + NaraRouter model review

Date: 2026-12-24 (Asia/Karachi). Scope: Task A only — verification of
`blocker-core`, three free-model review calls, this file. No source,
`MODEL_USAGE.md`, or android-app files were edited.

## 1. Verification results

Run in `blocker-core/` with `PATH="$HOME/.cargo/bin:$PATH"`, `-j 2`,
`--locked` throughout.

| Check | Command | Result |
|---|---|---|
| Unit tests | `cargo test --locked -j 2` | **7 passed, 0 failed, 0 ignored** (0.03 s); doc-tests 0 |
| Release build | `cargo build --release --locked -j 2` | OK, exit 0 |
| Bench | `cargo run --release --locked --example bench -j 2` (no args = bundled starter list in a temp dir) | `loaded 212 rules`; **100,000 lookups in 63.46 ms = 635 ns/lookup, 50,000 blocked** |
| Warnings | test/build output | **0 warnings** observed |
| cdylib | `target/release/libblocker_core.so` | **3,413,952 bytes (3.3 MB / 3.26 MiB)**, host x86_64 build (not an Android ABI build) |
| JNI symbols | `nm -D --defined-only … \| grep Java` | **All 8 expected symbols present**, type `T` |

Tests that passed: `starter_list_blocks_ads_and_trackers`,
`normalisation_of_queries`, `normalize_domain_cases`,
`allowlist_overrides_and_persists`, `denylist_add_remove_and_precedence`,
`custom_lists_hosts_plain_rules_exceptions_and_reload`,
`user_list_files_are_not_treated_as_filter_lists`.

JNI symbols found (exactly the expected set, no extras):
`Java_com_baig_freeadblocker_NativeBlocker_` + `initEngine`,
`shouldBlockDomain`, `addAllowlist`, `removeAllowlist`, `addDenylist`,
`removeDenylist`, `reloadLists`, `ruleCount`.

Bench sanity: 5 of the 10 cycled domains block, so 50,000/100,000 blocked
is the expected count; the work was not optimised away. Note the bench
covers only the 212-rule starter list — re-run with a real downloaded
list directory (`-- /path/to/lists`) before quoting the number for
EasyList-scale lists.

## 2. How the model calls were made

Connector: `custom.nararouter` (`router.bynara.id`), via the model
manager at `~/workspace/proactivity/nararouter-model-manager/`.
`model_manager.py` has no `--help`/CLI subcommands other than `status`
(running it bare reads a prompt from stdin and rotates least-used-first,
so it cannot pin a model). To get one review per named model *and* keep
the token ledger honest, each call used the manager's `ModelManager`
class with `models=[<the one model>]`, which routes through the same
connector helper and records usage in `usage-ledger.json`. No secrets
were sent; prompts contained only design summaries.

### Model availability — read this before planning more calls

- **`glm-5.3-flash-free`: timed out 3 times** (180 s manager timeout) on
  review-length prompts (max-tokens 1200, then 900, then a shortened
  prompt at 700). It worked earlier today for a tiny 68-token test call,
  so it is not dead — but it did not complete any substantive prompt.
  No tokens were recorded for the timed-out attempts (usage unknown;
  the ledger only records completed calls).
- **`gpt-6-luna-free`: HTTP 403** — "This model is not available on
  your usage tier. Top up to reach a tier that includes it." It is
  listed on the account but not callable on the current tier.
- **`mistral-medium-free`: works well** — 3/3 calls completed in
  ~7–29 s. All three reviews below are therefore Mistral's, with the
  Rust and VPN topics falling back to it after GLM/Luna failed.
- One anomaly: the VPN review reported `completion_tokens: 3569`
  despite `--max-tokens 1200` — the provider did not honour the cap on
  that call. Budget planning should not assume `max_tokens` bounds cost.

## 3. Token usage

Budget: 3,000,000 free tokens/day. 68 tokens were already used today
(GLM test call, seeded in the ledger).

| # | Model (intended → actual) | Purpose | Prompt | Completion | Total | Outcome |
|---|---|---|---|---|---|---|
| 0 | glm-5.3-flash-free | earlier test call (pre-existing) | — | — | 68 | success |
| 1 | glm-5.3-flash-free | Rust core review | — | — | 0 recorded | **timeout ×3** |
| 2 | gpt-6-luna-free | VPN/DNS review | — | — | 0 | **HTTP 403, tier** |
| 3 | mistral-medium-free | Compose UX review | 511 | 1,200 (hit cap, truncated mid-§7) | **1,711** | success |
| 4 | mistral-medium-free (fallback for GLM) | Rust core review | 392 | 415 | **807** | success |
| 5 | mistral-medium-free (fallback for Luna) | VPN/DNS review | 711 | 3,569 (cap not honoured) | **4,280** | success |

**Running total today: 68 + 1,711 + 807 + 4,280 = 6,866 / 3,000,000**
(2,993,134 remaining). Ledger (`usage-ledger.json`) agrees: 4 calls,
glm 68, mistral 6,798.

## 4. Findings

Each finding was checked against the actual code/design before being
listed. Model claims that are wrong or already handled are flagged in
§4.4 so nobody "fixes" them.

### 4.1 Rust blocker-core (Mistral, fallback for GLM)

Worth applying:

1. **Subdomain `@@` exceptions are overridden by the exact set.**
   `build_state` removes exact-set entries that match an exception
   domain, but if the exact set holds `example.com` and a list has
   `@@||sub.example.com^`, a query for `sub.example.com` parent-matches
   `example.com` at step 3a and blocks before the engine ever sees the
   exception. Fix options: keep an exception set checked (exact-or-parent)
   before the exact set, or only remove/keep at matching granularity.
   Add a regression test — the existing `@@` test uses the same domain
   for rule and exception, which is the case that already works.
2. **Over-broad `@@` handling in the other direction.** Any `@@||d^…`
   line — including ones with `$options` or a path — puts `d` in
   `exception_domains` and strips `d` and subdomains from the exact
   set, even though the exception may be narrow. Restrict exact-set
   removal to bare `@@||domain^` (mirror the block-side rule).
3. **Public-suffix parent matching.** `set_matches` walks parents up to
   a single label, and `normalize_domain` accepts `co.uk`. A list (or a
   user) entry of `co.uk` would block/allow everything under it.
   Guard: reject entries that are public suffixes (the `psl` crate is
   already in the dependency tree via adblock), or stop parent-walking
   at the registrable domain. Same for allowlist entries.
4. **No JNI getters for allow/deny lists.** Rust has `allowlist()` /
   `denylist()` but they are not exported, so the Kotlin
   DNS & Rules editors cannot display current entries. Add two JNI
   exports returning string arrays (or a newline-joined string).
5. **`initEngine`/`reloadLists` return bare Boolean** — Kotlin cannot
   show *why* init failed (bad dir vs unreadable lists). Consider an
   error-string export or a last-error getter. Lower priority; fail-open
   behaviour is correct.
6. **IDN:** non-ASCII input is rejected (fail-open). Fine for DNS
   QNAMEs (already punycode), but a user typing a Unicode domain into
   allow/deny gets a silent failure. Convert with IDNA in Kotlin before
   calling, or surface the rejection in UI. Document either way.
7. **Missing tests worth adding:** subdomain-`@@` (above), `$domain=` /
   `$third-party` rule behaviour under the synthetic request (empty
   source ⇒ third-party; `$domain=`-restricted rules will not match —
   pin that as intended), concurrent lookup-during-reload smoke test,
   allowlist entry that is a public suffix.

### 4.2 Android VpnService DNS sinkhole (Mistral, fallback for Luna)

Worth applying:

1. **TCP/53 fallback will break, not bypass.** `addRoute` is by IP
   prefix, not protocol, so TCP to 10.8.0.1/fd00:8::1 *does* enter the
   TUN; a UDP-only reader drops it, so TC-bit retries hang/fail instead
   of leaking. Decide explicitly: implement minimal TCP DNS handling,
   RST/refuse TCP fast so clients fail quickly, or cap EDNS0 buffer
   sizes in forwarded queries to make truncation rare. Test with a
   large-answer domain.
2. **IPv6-only / NAT64 networks:** forwarding to a public upstream
   (1.1.1.1 etc.) bypasses the carrier's DNS64 synthesis, so IPv4-only
   destinations may get no AAAA and fail on IPv6-only networks. Test on
   such a network; at minimum document it, and consider detecting
   DNS64 (`ipv4only.arpa`) and warning.
3. **Blocked-response choice:** model recommends `0.0.0.0`/`::`
   (Pi-hole-style NULL) over NXDOMAIN to avoid client retries/DoH
   fallback. Either is defensible; whichever is chosen, apply it to
   **all QTYPEs** (A, AAAA, HTTPS/SVCB 65, …) for a blocked QNAME, use
   a short TTL, and echo the question section + transaction ID exactly.
4. **CNAME cloaking:** check CNAME targets in upstream answers against
   the blocker; if a first-party name CNAMEs to a blocked tracker,
   sinkhole the answer. This is the biggest real-world coverage gap of
   QNAME-only checking.
5. **Upstream reply validation:** match replies to pending queries by
   transaction ID + source port, validate the question section matches,
   enforce a timeout, drop late/spoofed replies. Use a fresh source
   port (or connected socket) per upstream query where practical.
6. **Checksums:** always compute UDP checksums (mandatory for IPv6,
   cheap for IPv4); verify synthesized packets in unit tests with
   known vectors, including odd-length payloads. Keep blocked answers
   small enough to avoid fragmentation; for large allowed answers,
   respect the TUN MTU (truncate + TC, or fragment correctly).
7. **Robustness:** drop non-DNS/malformed packets arriving at the
   virtual DNS address instead of crashing the parser; close the TUN
   fd in `onRevoke` to unblock the reader thread (thread interrupt
   alone will not unblock a blocking fd read); handle stop/start races
   and pending-query cleanup on shutdown.
8. **Privacy messaging:** upstream resolver sees all allowed queries —
   say so in the provider picker, default to a no-logging provider,
   and note Private DNS (DoT) / in-app DoH bypass in the limitations
   section (already planned).

### 4.3 Compose UX (Mistral, as intended; truncated at token cap)

Worth applying:

1. **Shield affordance:** a tap-to-toggle shield alone is ambiguous.
   Pair it with an explicit Material 3 `Switch` (labelled "Ad
   blocking") and a status chip stating *why* it is off/on
   ("Off", "On — N blocked today", "Blocked — another VPN is active",
   "On, but Private DNS may bypass"). TalkBack: switch role + state,
   live region for state changes.
2. **Empty states with a next action:** Logs empty ⇒ "No DNS queries
   yet — start protection" + Start button + "logs stay on this
   device"; Home never-enabled ⇒ replace zero counters with the
   one-line explanation and local-VPN note.
3. **Warning hierarchy, not alarm fatigue:** critical (another VPN
   active) = non-dismissible with "Open VPN settings" action; warning
   (Private DNS bypass) = dismissible, reappears while true, with
   "Learn more"; info = transient. Never colour-only: icon + bold text
   alongside colour.
4. **Accessibility:** blocked/allowed in Logs needs icon + text label,
   not just colour; ≥48 dp touch targets/row height; TalkBack row
   labels ("domain, blocked, double-tap to allowlist"); test 150%
   font scaling on counters/chips.
5. **Trust copy up front:** one pre-consent dialog only — "local ad
   blocker, uses Android's VPN API, no traffic leaves your phone
   except DNS to your chosen provider, no account/ads/tracking" — then
   straight to the system consent. Cut any further onboarding screens.
6. **Honest stats:** "queries checked" is vanity; lead with blocked
   count and protection state. (The rest of this section was cut off
   by the 1,200-token cap.)

### 4.4 Model claims checked and rejected / already handled

- "Exact set ignores `@@` exceptions" — **already handled** for
  same-domain exceptions (`exception_domains` removal in
  `build_state`, covered by a test). The real gap is the subdomain
  case in §4.1.1, which the model did not identify.
- "Public-suffix parent match missing; `co.uk` parent not blocked" —
  **backwards.** Parent matching exists and is the risk (§4.1.3);
  blocking everything under `co.uk` is the failure mode, not the goal.
- "Poisoned-lock recovery drops data" — **wrong.** `into_inner()`
  returns the guarded data; recovery is a deliberate, documented choice
  so one panic cannot wedge DNS. Logging on poison would still be nice.
- "Synthetic URL breaks `$third-party`" — **mostly handled:** empty
  source makes the request third-party by design (documented in
  `lib.rs`). `$domain=`-restricted rules not matching is a real,
  accepted trade-off to pin with a test (§4.1.7).
- "TCP/53 bypasses the VPN" — **wrong mechanism** (§4.2.1): it enters
  the TUN and gets dropped. Still needs a decision, for breakage
  rather than leakage.
- "Block DNS64 prefixes in the core" / "per-app bypass race needs a
  thread-safe allowlist checked per packet" / "TUN polling battery
  drain, use epoll" / "DNS rebinding via cached 0.0.0.0" —
  **not applicable or misconceived** for this design:
  `addDisallowedApplication` changes require rebuilding the VPN, the
  reader blocks on fd read (no polling), and rebinding is not created
  by sinkholing. Do not implement these.
- "DoH upstream requires full-tunnel mode" — **wrong**; the app itself
  could query an upstream over DoH/DoT on a protected socket without
  tunnelling user traffic. A possible future privacy upgrade, not a
  current-design flaw.
- UX: replacing the shield entirely with a switch is a taste call;
  keeping the shield as the state display *plus* a switch/chip (§4.3.1)
  preserves the product identity. Emoji icons suggested by the model
  should be Material icons instead.

## 5. Bottom line for the coordinator

- blocker-core is green: 7/7 tests, clean release build, 635 ns/lookup
  on the starter list, 3.3 MB host .so, all 8 JNI symbols correct.
- Highest-value fixes from the review: subdomain-`@@` exception
  handling + public-suffix guard + JNI list getters (Rust); TCP/53
  decision + CNAME-cloaking check + all-QTYPE sinkholing (VPN);
  shield+switch+status chip, empty states, non-colour-only log rows
  (UX).
- Only `mistral-medium-free` is currently usable for substantive
  review work: GLM times out on long prompts, Luna is tier-blocked.
  Total spend today 6,866 of 3,000,000 tokens.

## 6. Hardening pass (2026-12-24 evening)

37 further model audit calls (88,415 tokens; day total 95,281 / 3,000,000).
GLM completed two substantive short-prompt audits; Luna retested once and
is still tier-blocked; Mistral carried the remaining passes. Every claim
was verified against the code before applying.

Applied (verified): Rust resource caps, symlink/non-regular list-file
rejection, public-suffix guard bypasses (`@@||github.io^`, `||*.co.uk^`,
trailing-dot/port variants), `$important` exact-layer semantics,
normalize hardening, symlink-safe atomic persist, JNI allow/deny getters
with fail-open Kotlin wrappers, bounded native-entry handling;
DnsPacket length/extension-header/fragment/QDCOUNT/label validation,
exact question-echo response matching, TCP RST fixes, TC truncation;
VpnService generation guard, bounded queue, ID randomisation + connected
socket + source validation, DoH fail-closed (no silent cleartext
downgrade), counter/notification throttling; https-only manual redirects
and content sanity in the list updater, strict DoH URL validation,
IP-literal-only upstreams; query-log 7-day retention + throttled persist;
boot/permission crash guards. Tests: Rust 8 -> 14, DnsPacketTest 5 -> 17.

Rejected (verified wrong, already handled, or harmful): filtering
RFC1918/ULA system DNS, certificate pinning for list downloads, DNS64
prefix filtering, MTU 1280, TUN checksum verification, re-nagging the
notification permission, starter-list removals of real trackers, claims
that jni 0.22.5 clears pending exceptions automatically (checked in
source — it does not, so the bridge now clears explicitly), "unvalidated
path to native" (path is app-private filesDir; native code is our own),
and round-2 adversarial parser cases (all invalid on inspection).
