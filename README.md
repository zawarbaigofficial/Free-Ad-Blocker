# Free Ad Blocker

A free, no-tracking Android ad/tracker blocker. It combines Brave's
open-source Rust engine [`adblock-rust`](https://github.com/brave/adblock-rust)
(running locally on your phone) with your choice of free DNS providers.

**How it works:** the app creates a local `VpnService` tunnel that captures
*only DNS traffic* — the virtual DNS servers `10.8.0.1` and `fd00:8::1` are
the only addresses routed into the tunnel, so your normal app traffic
(HTTPS, video, games) never enters the VPN and there is no speed cost.
Every DNS query is checked against the Rust blocking engine:

- **Blocked** ad/tracker domains get an immediate `0.0.0.0` / `::` /
  NXDOMAIN answer, so the ad never loads.
- **Allowed** queries are forwarded to your selected free upstream DNS
  (AdGuard, Cloudflare, Quad9, system, or your own IP / DNS-over-HTTPS
  endpoint) and the real answer is returned.

No root required. No account, no paid API, no analytics, no tracking.
The only network traffic the app itself makes is DNS forwarding and
downloading public filter lists when you tap **Update filter lists**.

> **Status (v1.0.0):** Built and released by GitHub Actions
> (`.github/workflows/build-release.yml`). The workflow runs the Rust core
> tests (14 cases), cross-compiles `libblocker_core.so` for arm64-v8a and
> x86_64 with NDK r27c, runs the Kotlin unit tests (17 cases), and builds a
> signed release APK. Pushing a `v*` tag publishes a GitHub Release with
> the APK attached. A push to `main` also publishes `v1.0.0` when that
> release does not exist yet. On-device behaviour is not tested by CI.
>
> Release signing: the workflow uses the optional repository secrets
> `RELEASE_KEYSTORE_BASE64`, `RELEASE_KEYSTORE_PASSWORD`,
> `RELEASE_KEY_ALIAS` and `RELEASE_KEY_PASSWORD`. If they are not set, it
> generates a temporary signing key for that build.

## Features

- One-tap connect with animated shield (Disconnected / Connecting /
  Protected / Paused), haptics, live blocked/allowed counters, uptime,
  active DNS provider, and a data-saved estimate.
- Rust `blocker-core` wrapping `adblock-rust`: bundled starter blocklist
  (works offline on first launch), downloadable EasyList / EasyPrivacy /
  AdGuard DNS / Peter Lowe / StevenBlack lists with atomic hot-reload.
- Free DNS providers built in: System Default, AdGuard DNS
  (94.140.14.14), Cloudflare (1.1.1.1), Quad9 (9.9.9.9), and
  NextDNS/Custom (custom IP and/or DNS-over-HTTPS URL), with a real
  **Test DNS** latency check.
- Live, searchable query log with Blocked/Allowed badges and one-tap
  Allow/Block per domain.
- Allowlist / denylist manager (persisted, parent-domain matching).
- Per-app bypass (split tunnelling) for banking apps, games, other VPNs.
- Foreground notification with live blocked count and Pause/Disconnect.
- Auto-start on boot option, Private DNS (DNS-over-TLS) bypass warning,
  battery-optimisation helper, dark/light/system theme.

## Honest limitations (unrooted Android)

- DNS blocking stops ads/trackers served from known ad domains. Ads
  served from the **same domain** as the content (first-party ads, e.g.
  some in-app and social-media ads) cannot be separated at the DNS layer
  and may still appear.
- If Android **Private DNS** (DNS-over-TLS) is enabled, apps may bypass
  local DNS filtering. The app detects this and warns you; turn Private
  DNS off for full blocking.
- Only one VPN can run at a time on Android, so this cannot run alongside
  another VPN app (use per-app bypass for apps that need their own VPN
  only if that VPN is not the active system VPN).
- The query log cannot reliably name the app that made each query (the
  TUN interface does not expose the originating app), so entries show the
  domain and status only.

## Repository layout

```text
FreeAdBlocker/
├── blocker-core/                  # Rust crate wrapping adblock-rust (MPL-2.0)
│   ├── Cargo.toml
│   ├── src/lib.rs                 # engine, allow/deny, atomic hot reload
│   ├── src/jni_bridge.rs          # JNI exports for Kotlin NativeBlocker
│   ├── assets/starter-blocklist.txt
│   └── examples/bench.rs          # 100k-lookup benchmark
├── android-app/                   # Kotlin + Jetpack Compose app
│   ├── app/src/main/java/com/baig/freeadblocker/
│   │   ├── MainActivity.kt        # VPN consent + Compose host
│   │   ├── ui/FreeAdBlockerApp.kt # 4 tabs: Home / Logs / DNS & Rules / Settings
│   │   ├── BlockerVpnService.kt   # local VpnService DNS sinkhole/forwarder
│   │   ├── DnsPacket.kt           # IPv4/IPv6 + UDP + DNS parse/build, checksums
│   │   ├── NativeBlocker.kt       # JNI bridge object
│   │   ├── SettingsStore.kt       # settings + DNS provider catalogue
│   │   ├── QueryLogStore.kt       # bounded persisted query log
│   │   ├── Helpers.kt             # DNS tester, list updater, Private DNS, apps
│   │   └── BootReceiver.kt        # auto-start on boot
│   ├── app/src/main/jniLibs/      # libblocker_core.so per ABI (built by script)
│   └── build.gradle.kts / settings.gradle.kts / gradle wrapper properties
├── build-rust.sh                  # builds Rust core for arm64-v8a + x86_64
├── MODEL_USAGE.md                 # free-model token usage during development
└── MODEL_REVIEW.md                # free-model review findings
```

`blocker-core` is OS-agnostic (no Android APIs in the engine): the same
crate can later back a Windows service or Linux `systemd` daemon without
rewriting the blocking logic. Only `jni_bridge.rs` is Android-specific.

## Build from source

### Prerequisites

1. **Rust** via [rustup](https://rustup.rs), plus Android targets:
   ```sh
   rustup target add aarch64-linux-android x86_64-linux-android
   cargo install cargo-ndk   # recommended
   ```
2. **Android Studio** (or standalone SDK + JDK 17) with:
   - Android SDK Platform 35, Build-Tools, Platform-Tools
   - Android NDK (SDK Manager → SDK Tools → NDK)
   - Set `ANDROID_HOME` (and `ANDROID_NDK_HOME=$ANDROID_HOME/ndk/<version>`
     if you are not using `cargo-ndk`).

### 1. Build the Rust core into the app

```sh
cd FreeAdBlocker
./build-rust.sh            # release; use ./build-rust.sh debug for debug
```

This produces `android-app/app/src/main/jniLibs/arm64-v8a/libblocker_core.so`
and `.../x86_64/libblocker_core.so`. The script checks prerequisites and
fails with a clear message if the NDK or targets are missing.

### 2. Build the APK

```sh
cd android-app
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

> Note: this repo ships `gradle/wrapper/gradle-wrapper.properties`
> (Gradle 8.9). If `gradlew` itself is missing in your checkout, generate
> it once with `gradle wrapper --gradle-version 8.9` or open the
> `android-app` folder in Android Studio, which will create it.

For a release build: `./gradlew assembleRelease` (sign with your own
keystore via Android Studio → Build → Generate Signed App Bundle / APK).

### 3. Sideload onto your phone

1. Copy `app-debug.apk` to the phone (USB, or `adb install app-debug.apk`).
2. Open the APK on the phone and allow "Install unknown apps" for your
   file manager/browser when Android asks.
3. Open **Free Ad Blocker**, tap the shield, and accept the Android VPN
   permission dialog. Allow notifications so the protection notification
   (with Pause/Disconnect) is visible.
4. Optional: Settings tab → enable auto-start, exclude banking apps via
   per-app bypass, and check the Private DNS status. DNS & Rules tab →
   pick a provider, run **Test DNS**, and tap **Update filter lists**.

## DNS providers

| Provider | Primary | Secondary | Notes |
| --- | --- | --- | --- |
| System Default / Auto | — | — | Your network's DNS; local blocking still applies |
| AdGuard DNS | 94.140.14.14 | 94.140.15.15 | Ad/tracker filtering upstream (default) |
| Cloudflare | 1.1.1.1 | 1.0.0.1 | Fast & privacy-focused |
| Quad9 | 9.9.9.9 | 149.112.112.112 | Malware/security filtering |
| NextDNS / Custom | your IP | — | Custom IPv4 and/or DNS-over-HTTPS URL |

Blocking always happens locally first; the upstream only sees queries that
were allowed. With a custom DoH URL, allowed queries are sent over HTTPS
(RFC 8484) instead of plain UDP, falling back to UDP if DoH fails.

## Rust core

```sh
cd blocker-core
cargo test --locked
cargo build --release --locked
cargo run --release --locked --example bench
```

API: `init_engine(lists_dir)`, `should_block_domain(domain)`,
`add_allowlist` / `remove_allowlist`, `add_denylist` / `remove_denylist`,
`reload_lists()`, `rule_count()`. Precedence: allowlist > denylist >
filter lists. See `blocker-core/README.md` for the DNS-vs-URL matching
design and `blocker-core/Cargo.toml` for pinned dependencies
(`adblock =0.13.2`, `jni =0.22.5`).

## License

`blocker-core` is **MPL-2.0**, matching Brave's `adblock-rust` which it
wraps. MPL-2.0 is file-level copyleft: modifications to MPL-covered files
must be made available under MPL-2.0 with source, while the larger
combined work may be distributed under other terms provided MPL notices
are preserved. Filter lists remain under their own licences (EasyList /
EasyPrivacy are CC BY-SA / GPL; see each list's header). This is a
summary, not legal advice.
