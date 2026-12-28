package com.baig.freeadblocker

import android.content.Context
import android.util.Log
import java.io.File

/**
 * JNI bridge to blocker-core (Rust, wrapping Brave's adblock-rust).
 * Symbol names: Java_com_baig_freeadblocker_NativeBlocker_native<Method>.
 *
 * The `external fun`s are private; every public entry point guards on
 * [libraryLoaded] and catches link errors, so if the .so is missing or
 * for the wrong ABI, callers (including the VPN thread calling
 * [shouldBlockDomain] per DNS query) fail open with false / 0 instead
 * of crashing with UnsatisfiedLinkError. The Rust side likewise fails
 * open on any error or panic.
 */
object NativeBlocker {
    private const val TAG = "NativeBlocker"

    // Mirrors the Rust-side caps (MAX_USER_ENTRIES / MAX_USER_LIST_BYTES).
    private const val MAX_USER_ENTRIES = 10_000
    private const val MAX_USER_LIST_BYTES = 1024L * 1024L

    @Volatile private var libraryLoaded = false
    @Volatile private var initialized = false

    init {
        libraryLoaded = try {
            System.loadLibrary("blocker_core")
            true
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "blocker_core library failed to load; blocking disabled", e)
            false
        } catch (e: SecurityException) {
            Log.e(TAG, "blocker_core library load denied; blocking disabled", e)
            false
        }
    }

    fun isLibraryLoaded(): Boolean = libraryLoaded

    fun listsDir(context: Context): File =
        File(context.filesDir, "lists").apply { mkdirs() }

    /** Initialise the Rust engine once per process. Safe to call repeatedly. */
    @Synchronized
    fun ensureInit(context: Context): Boolean {
        if (!libraryLoaded) return false
        if (initialized) return true
        initialized = initEngine(listsDir(context).absolutePath)
        return initialized
    }

    /**
     * Current allowlist entries, sorted. Prefers the Rust engine's
     * in-memory list (authoritative once initialised); falls back to
     * the persisted file before init or if the library is unavailable.
     */
    fun allowlist(context: Context): List<String> =
        nativeEntries { nativeAllowlist() } ?: readUserList(context, "allowlist.txt")

    /** Current denylist entries, sorted. See [allowlist]. */
    fun denylist(context: Context): List<String> =
        nativeEntries { nativeDenylist() } ?: readUserList(context, "denylist.txt")

    /** Newline-joined native entries, or null to use the file fallback. */
    private fun nativeEntries(call: () -> String?): List<String>? {
        if (!libraryLoaded || !initialized) return null
        val joined = try {
            call()
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "native user-list getter unavailable", e)
            null
        } catch (e: SecurityException) {
            Log.e(TAG, "native user-list getter denied", e)
            null
        } ?: return null
        if (joined.isEmpty()) return emptyList()
        // Defence in depth: Rust caps user lists at MAX_USER_ENTRIES /
        // MAX_USER_LIST_BYTES, but never trust a native return value to
        // be bounded before splitting it in the UI process.
        if (joined.length > MAX_USER_LIST_BYTES) return null
        return joined.split('\n').filter { it.isNotEmpty() }.take(MAX_USER_ENTRIES)
    }

    private fun readUserList(context: Context, name: String): List<String> {
        val f = File(listsDir(context), name)
        // Bounded read: a corrupt/oversize file must not OOM the UI.
        if (!f.isFile || f.length() > MAX_USER_LIST_BYTES) return emptyList()
        return try {
            f.bufferedReader().useLines { lines ->
                lines.map { it.trim().lowercase() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("!") }
                    .take(MAX_USER_ENTRIES)
                    .toList()
            }.distinct().sorted()
        } catch (e: Exception) {
            emptyList()
        }
    }

    // Public wrappers: same signatures callers have always used, but
    // guarded so a missing library fails open instead of throwing.

    fun initEngine(listsDir: String): Boolean = guardedBool { nativeInitEngine(listsDir) }

    fun shouldBlockDomain(domain: String): Boolean =
        guardedBool { nativeShouldBlockDomain(domain) }

    fun addAllowlist(domain: String): Boolean = guardedBool { nativeAddAllowlist(domain) }

    fun removeAllowlist(domain: String): Boolean =
        guardedBool { nativeRemoveAllowlist(domain) }

    fun addDenylist(domain: String): Boolean = guardedBool { nativeAddDenylist(domain) }

    fun removeDenylist(domain: String): Boolean =
        guardedBool { nativeRemoveDenylist(domain) }

    fun reloadLists(): Boolean = guardedBool { nativeReloadLists() }

    fun ruleCount(): Int {
        if (!libraryLoaded) return 0
        return try {
            nativeRuleCount()
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "nativeRuleCount unavailable", e)
            0
        } catch (e: SecurityException) {
            Log.e(TAG, "nativeRuleCount denied", e)
            0
        }
    }

    private inline fun guardedBool(call: () -> Boolean): Boolean {
        if (!libraryLoaded) return false
        return try {
            call()
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "native blocker call unavailable", e)
            false
        } catch (e: SecurityException) {
            Log.e(TAG, "native blocker call denied", e)
            false
        }
    }

    private external fun nativeInitEngine(listsDir: String): Boolean
    private external fun nativeShouldBlockDomain(domain: String): Boolean
    private external fun nativeAddAllowlist(domain: String): Boolean
    private external fun nativeRemoveAllowlist(domain: String): Boolean
    private external fun nativeAddDenylist(domain: String): Boolean
    private external fun nativeRemoveDenylist(domain: String): Boolean
    private external fun nativeReloadLists(): Boolean
    private external fun nativeRuleCount(): Int

    /** Sorted entries joined with '\n'; "" when empty, null on error. */
    private external fun nativeAllowlist(): String?
    private external fun nativeDenylist(): String?
}
