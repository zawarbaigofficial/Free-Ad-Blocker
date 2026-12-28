#!/usr/bin/env bash
# Build blocker-core (Rust) for Android and install the .so files into
# android-app/app/src/main/jniLibs/<abi>/libblocker_core.so
#
# Prerequisites:
#   - Rust toolchain (rustup) with targets:
#       rustup target add aarch64-linux-android x86_64-linux-android
#   - Android NDK (via Android Studio SDK Manager or standalone) with
#     ANDROID_NDK_HOME set, OR cargo-ndk installed (cargo install cargo-ndk)
#     which finds the NDK itself.
#
# Usage: ./build-rust.sh [release|debug]   (default: release)
set -euo pipefail

PROFILE="${1:-release}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE="$ROOT/blocker-core"
JNILIBS="$ROOT/android-app/app/src/main/jniLibs"
export PATH="$HOME/.cargo/bin:$PATH"

fail() { echo "ERROR: $*" >&2; exit 1; }

command -v cargo >/dev/null 2>&1 || fail "cargo not found. Install Rust: https://rustup.rs"
command -v rustup >/dev/null 2>&1 || fail "rustup not found. Install Rust via https://rustup.rs"

for target in aarch64-linux-android x86_64-linux-android; do
    if ! rustup target list --installed | grep -qx "$target"; then
        echo "Installing Rust target $target ..."
        rustup target add "$target"
    fi
done

mkdir -p "$JNILIBS/arm64-v8a" "$JNILIBS/x86_64"

CARGO_PROFILE_ARGS=()
if [ "$PROFILE" = "release" ]; then
    CARGO_PROFILE_ARGS=(--release)
elif [ "$PROFILE" != "debug" ]; then
    fail "unknown profile '$PROFILE' (use release or debug)"
fi

if command -v cargo-ndk >/dev/null 2>&1; then
    echo "Building with cargo-ndk ($PROFILE) ..."
    (cd "$CORE" && cargo ndk \
        -t arm64-v8a -t x86_64 \
        -o "$JNILIBS" \
        build "${CARGO_PROFILE_ARGS[@]}" --locked)
else
    echo "cargo-ndk not found; falling back to manual NDK linker setup."
    echo "Tip: 'cargo install cargo-ndk' makes this simpler."
    NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
    [ -n "$NDK" ] && [ -d "$NDK" ] || fail \
        "ANDROID_NDK_HOME is not set (and cargo-ndk is not installed). Install the Android NDK via Android Studio > SDK Manager > SDK Tools > NDK, then export ANDROID_NDK_HOME=\$ANDROID_HOME/ndk/<version>"

    # Pick the host toolchain directory.
    case "$(uname -s)" in
        Linux)  HOST_TAG="linux-x86_64" ;;
        Darwin) HOST_TAG="darwin-x86_64" ;;
        *) fail "unsupported host OS for manual NDK build; install cargo-ndk instead" ;;
    esac
    TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
    [ -d "$TOOLCHAIN" ] || fail "NDK toolchain not found at $TOOLCHAIN"
    API=26

    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android${API}-clang"
    export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN/x86_64-linux-android${API}-clang"
    export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${API}-clang"
    export CC_x86_64_linux_android="$TOOLCHAIN/x86_64-linux-android${API}-clang"
    export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
    export AR_x86_64_linux_android="$TOOLCHAIN/llvm-ar"

    (cd "$CORE" && cargo build "${CARGO_PROFILE_ARGS[@]}" --locked \
        --target aarch64-linux-android --target x86_64-linux-android)

    cp "$CORE/target/aarch64-linux-android/$PROFILE/libblocker_core.so" \
        "$JNILIBS/arm64-v8a/libblocker_core.so"
    cp "$CORE/target/x86_64-linux-android/$PROFILE/libblocker_core.so" \
        "$JNILIBS/x86_64/libblocker_core.so"
fi

for abi in arm64-v8a x86_64; do
    so="$JNILIBS/$abi/libblocker_core.so"
    [ -f "$so" ] || fail "expected $so after build but it is missing"
    echo "OK  $so ($(du -h "$so" | cut -f1))"
done
echo "Rust core built. Now build the APK:  cd android-app && ./gradlew assembleDebug"
