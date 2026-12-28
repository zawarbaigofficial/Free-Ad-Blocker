# NaraRouter free-model usage — Free Ad Blocker

Budget: 3,000,000 free tokens/day (input + output). Manager/ledger:
`~/workspace/proactivity/nararouter-model-manager/` (rotates
glm-5.3-flash-free, gpt-6-luna-free, mistral-medium-free least-used first,
15-minute cooldown fallback, hard stop at budget). Full findings:
`MODEL_REVIEW.md`.

| Date | Model | Purpose | Tokens | Result |
| --- | --- | --- | --- | --- |
| 2026-12-24 | glm-5.3-flash-free | Pre-task connectivity test | 68 | Success |
| 2026-12-24 | glm-5.3-flash-free | Rust core review | 0 recorded | Timed out ×3 on review-length prompts (usage unknown) |
| 2026-12-24 | gpt-6-luna-free | VPN/DNS review | 0 | HTTP 403 — not available on current usage tier |
| 2026-12-24 | mistral-medium-free | Compose UX review | 1,711 | Success (hit token cap, truncated) |
| 2026-12-24 | mistral-medium-free (fallback for GLM) | Rust core review | 807 | Success |
| 2026-12-24 | mistral-medium-free (fallback for Luna) | VPN/DNS review | 4,280 | Success (provider exceeded max-tokens cap) |

Running total after the initial build: **6,866 / 3,000,000** (see hardening pass below for the final total).
Ledger agrees: 4 completed calls, glm 68, mistral 6,798.

Notes:
- Only `mistral-medium-free` completed substantive review work today;
  GLM timed out on long prompts and Luna is tier-blocked despite being
  listed. No Agnes alias exists on this account.
- Review findings were verified against the code before applying;
  wrong/already-handled model claims are listed in `MODEL_REVIEW.md` §4.4.
- Applied from the review: subdomain `@@` exception handling,
  public-suffix guard (Rust); TCP/53 RST, CNAME-cloaking check,
  upstream response validation (Android).

## Hardening pass — 2026-12-24 evening

37 further audit calls, 88,415 tokens. Every claim was verified against the code before applying; rejected claims are summarised in `MODEL_REVIEW.md` §6.

| Date | Model | Purpose | Tokens | Result |
| --- | --- | --- | ---: | --- |
| 2026-12-24 | glm-5.3-flash-free | glm: normalize_domain audit | 0 | HTTP 520 |
| 2026-12-24 | mistral-medium-free | mistral: build_state list loading DoS/path | 1,259 | Success |
| 2026-12-24 | mistral-medium-free | mistral: process_line rule parsing bypasses | 1,776 | Success |
| 2026-12-24 | mistral-medium-free | mistral: allow/deny semantics PSL IDN | 1,970 | Success |
| 2026-12-24 | mistral-medium-free | mistral: concurrency hot reload lock poisoning | 1,863 | Success |
| 2026-12-24 | glm-5.3-flash-free | glm: normalize_domain audit (retry) | 0 | Timed out |
| 2026-12-24 | mistral-medium-free | glm: normalize_domain audit (mistral fallback) | 1,377 | Success |
| 2026-12-24 | mistral-medium-free | mistral: starter list quality | 4,409 | Success |
| 2026-12-24 | mistral-medium-free | mistral: adversarial test generation | 2,078 | Success |
| 2026-12-24 | mistral-medium-free | mistral: hot path perf clippy review | 2,157 | Success |
| 2026-12-24 | mistral-medium-free | mistral: NativeBlocker.kt audit | 1,754 | Success |
| 2026-12-24 | mistral-medium-free | mistral: regex and synthetic URL engine check | 1,600 | Success |
| 2026-12-24 | glm-5.3-flash-free | glm: jni_bridge audit | 0 | Timed out |
| 2026-12-24 | glm-5.3-flash-free | glm: jni_bridge audit (retry) | 0 | Timed out |
| 2026-12-24 | mistral-medium-free | glm: jni_bridge audit (mistral fallback) | 2,143 | Success |
| 2026-12-24 | mistral-medium-free | mistral: regression review of hardening diff | 5,500 | Success |
| 2026-12-24 | mistral-medium-free | mistral: new JNI bridge + Kotlin wrappers review | 5,790 | Success |
| 2026-12-24 | mistral-medium-free | mistral: adversarial round 2 vs hardened parser | 2,135 | Success |
| 2026-12-24 | glm-5.3-flash-free | glm: persist/load user list audit | 8,502 | Success |
| 2026-12-24 | gpt-6-luna-free | retest tier availability (short) | 0 | Failed |
| 2026-12-24 | glm-5.3-flash-free | DnsPacket parse audit (short GLM attempt 1) | 0 | Failed |
| 2026-12-24 | glm-5.3-flash-free | DnsPacket question parser audit (short GLM attempt 2) | 3,511 | Success |
| 2026-12-24 | mistral-medium-free | DnsPacket parse audit malformed/compression/truncation/IPv6 | 3,057 | Success |
| 2026-12-24 | mistral-medium-free | DnsPacket response/checksum/spoofing/CNAME/TCP-RST audit | 4,467 | Success |
| 2026-12-24 | mistral-medium-free | VpnService lifecycle/FGS/races/leaks audit part1 | 3,095 | Success |
| 2026-12-24 | mistral-medium-free | VpnService handlePacket/forward/counters/spoofing audit part2 | 2,456 | Success |
| 2026-12-24 | mistral-medium-free | UpstreamResolver/DoH/DnsTester audit | 2,245 | Success |
| 2026-12-24 | mistral-medium-free | FilterListUpdater/PrivateDns/InstalledApps audit | 2,281 | Success |
| 2026-12-24 | mistral-medium-free | SettingsStore/QueryLogStore privacy retention audit | 2,402 | Success |
| 2026-12-24 | mistral-medium-free | BootReceiver/MainActivity permission flows audit | 1,518 | Success |
| 2026-12-24 | mistral-medium-free | Adversarial DnsPacketTest generation | 10,626 | Success |
| 2026-12-24 | mistral-medium-free | NAT64/DNS64 IPv6-only limitation audit | 2,507 | Success |
| 2026-12-24 | mistral-medium-free | Fix-design review upstream spoofing/ID-randomization | 577 | Success |
| 2026-12-24 | mistral-medium-free | Fix-design review filter-list updater hardening | 662 | Success |
| 2026-12-24 | mistral-medium-free | Fix-design review query-log privacy/throttling | 616 | Success |
| 2026-12-24 | mistral-medium-free | Coordinator final review: NativeBlocker fail-open wrappers + getters | 1,888 | Success |
| 2026-12-24 | mistral-medium-free | Coordinator final review: JNI bridge exception/string safety | 2,194 | Success |

**Running total today: 95,281 / 3,000,000** (2,904,719 remaining).
GLM completed 2 substantive audits on short prompts (persist/load, DNS question parser) and timed out otherwise; Luna retested once, still HTTP 403 tier-blocked; Mistral carried the rest. Passes stopped when reviews stopped finding verified issues — the remaining ~2.9M was deliberately not burned on filler.
