//! JNI exports matching the Kotlin contract. The `external fun`s are
//! private `native*` methods; `NativeBlocker` wraps each in a public
//! Kotlin function of the same name minus the prefix, which guards
//! against the library failing to load (an unguarded call would throw
//! `UnsatisfiedLinkError` into e.g. the VPN thread):
//!
//! ```kotlin
//! package com.baig.freeadblocker
//! object NativeBlocker {
//!     private external fun nativeInitEngine(listsDir: String): Boolean
//!     private external fun nativeShouldBlockDomain(domain: String): Boolean
//!     private external fun nativeAddAllowlist(domain: String): Boolean
//!     private external fun nativeRemoveAllowlist(domain: String): Boolean
//!     private external fun nativeAddDenylist(domain: String): Boolean
//!     private external fun nativeRemoveDenylist(domain: String): Boolean
//!     private external fun nativeReloadLists(): Boolean
//!     private external fun nativeRuleCount(): Int
//!     // Sorted entries joined with '\n' ("" when empty, null on error);
//!     // domains cannot contain '\n', so this is unambiguous and avoids
//!     // building a Java array element by element.
//!     private external fun nativeAllowlist(): String?
//!     private external fun nativeDenylist(): String?
//! }
//! ```
//!
//! Because `NativeBlocker` is a Kotlin `object`, the second JNI
//! argument is the singleton instance (`JObject`), not a `JClass`.
//! Symbol names follow the standard JNI mangling:
//! `Java_com_baig_freeadblocker_NativeBlocker_<method>`.
//!
//! # Panic and exception safety
//!
//! Every entry point is guarded so a Rust panic can never unwind into
//! the JVM (which would be undefined behaviour / a process crash):
//! string-taking methods run inside `EnvUnowned::with_env`, which
//! `catch_unwind`s internally, and are additionally wrapped in our own
//! `catch_unwind`; the no-argument methods use `catch_unwind` directly.
//! On any failure — panic, JNI error, null string — the method returns
//! the safe default (`false` / `0` / null) instead of throwing into
//! Kotlin: a blocker bug must fail open, not crash the app or its DNS.
//! JNI errors that may have left a pending Java exception (e.g.
//! `OutOfMemoryError` from `GetStringUTFChars`/`NewStringUTF`) are
//! explicitly cleared, because a pending exception would otherwise
//! propagate on return despite the safe default value, and
//! `LogErrorAndDefault` does not clear it.
//!
//! Note: `jni` 0.22's `sys::jboolean` is Rust `bool` (1 byte, 0/1),
//! matching the JNI `jboolean` ABI.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use jni::errors::LogErrorAndDefault;
use jni::objects::{JObject, JString};
use jni::sys::{jboolean, jint};
use jni::EnvUnowned;

/// Run `f` with the contents of a Java string, returning `false` on
/// any JNI error, null string, or panic.
fn with_java_string<'caller>(
    env: &mut EnvUnowned<'caller>,
    arg: &JString<'caller>,
    f: impl FnOnce(&str) -> bool,
) -> jboolean {
    let result = catch_unwind(AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<bool> {
            match arg.mutf8_chars(env) {
                Ok(chars) => Ok(f(&String::from(chars))),
                Err(_) => {
                    // Null string or a JNI failure that may have set a
                    // pending exception; clear it so the `false`
                    // below is what Kotlin actually observes.
                    env.exception_clear();
                    Ok(false)
                }
            }
        })
        .resolve::<LogErrorAndDefault>()
    }));
    result.unwrap_or(false)
}

/// Run `f`, returning `false` if it panics.
fn guarded_bool(f: impl FnOnce() -> bool) -> jboolean {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(false)
}

/// Return `entries` as one newline-joined Java string, or null on any
/// JNI error or panic (Kotlin falls back to reading the persisted
/// file in that case).
fn joined_entries<'caller>(
    env: &mut EnvUnowned<'caller>,
    entries: Vec<String>,
) -> JObject<'caller> {
    let joined = entries.join("\n");
    let result = catch_unwind(AssertUnwindSafe(|| {
        env.with_env(|env| -> jni::errors::Result<JObject<'caller>> {
            match env.new_string(&joined) {
                Ok(string) => Ok(string.into()),
                Err(_) => {
                    env.exception_clear();
                    Ok(JObject::null())
                }
            }
        })
        .resolve::<LogErrorAndDefault>()
    }));
    result.unwrap_or_else(|_| JObject::null())
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeInitEngine<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    lists_dir: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &lists_dir, |dir| {
        // A real app-private path is far below this; refuse nonsense
        // rather than handing an unbounded path to the filesystem.
        !dir.is_empty() && dir.len() <= 4096 && crate::init_engine(Path::new(dir)).is_ok()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeShouldBlockDomain<
    'caller,
>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    domain: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &domain, crate::should_block_domain)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeAddAllowlist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    domain: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &domain, crate::add_allowlist)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeRemoveAllowlist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    domain: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &domain, crate::remove_allowlist)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeAddDenylist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    domain: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &domain, crate::add_denylist)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeRemoveDenylist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    domain: JString<'caller>,
) -> jboolean {
    with_java_string(&mut env, &domain, crate::remove_denylist)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeReloadLists<'caller>(
    _env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
) -> jboolean {
    guarded_bool(|| crate::reload_lists().is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeRuleCount<'caller>(
    _env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
) -> jint {
    catch_unwind(|| jint::try_from(crate::rule_count()).unwrap_or(jint::MAX)).unwrap_or(0)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeAllowlist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
) -> JObject<'caller> {
    let entries = catch_unwind(crate::allowlist).unwrap_or_default();
    joined_entries(&mut env, entries)
}

#[no_mangle]
pub extern "system" fn Java_com_baig_freeadblocker_NativeBlocker_nativeDenylist<'caller>(
    mut env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
) -> JObject<'caller> {
    let entries = catch_unwind(crate::denylist).unwrap_or_default();
    joined_entries(&mut env, entries)
}
