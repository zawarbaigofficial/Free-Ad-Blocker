package com.baig.freeadblocker

import android.content.Context
import android.content.SharedPreferences

enum class DnsProviderId { SYSTEM, ADGUARD, CLOUDFLARE, QUAD9, CUSTOM }

data class DnsProvider(
    val id: DnsProviderId,
    val label: String,
    val primary: String,
    val secondary: String,
    val description: String,
)

object DnsProviders {
    val all: List<DnsProvider> = listOf(
        DnsProvider(
            DnsProviderId.SYSTEM, "System Default / Auto", "", "",
            "Use the DNS servers from your current network. Blocking still happens locally in the app.",
        ),
        DnsProvider(
            DnsProviderId.ADGUARD, "AdGuard DNS", "94.140.14.14", "94.140.15.15",
            "Free ad/tracker-blocking DNS. Recommended default upstream.",
        ),
        DnsProvider(
            DnsProviderId.CLOUDFLARE, "Cloudflare", "1.1.1.1", "1.0.0.1",
            "Fast & privacy-focused. No ad filtering upstream; local blocking still applies.",
        ),
        DnsProvider(
            DnsProviderId.QUAD9, "Quad9", "9.9.9.9", "149.112.112.112",
            "Security / malware-blocking DNS.",
        ),
        DnsProvider(
            DnsProviderId.CUSTOM, "NextDNS / Custom", "", "",
            "Enter your own DNS server IP (e.g. your NextDNS IPv4) and/or a DNS-over-HTTPS URL.",
        ),
    )

    fun byId(id: DnsProviderId): DnsProvider = all.first { it.id == id }
}

enum class ThemeMode { SYSTEM, DARK, LIGHT }

/**
 * All persisted app settings + lifetime counters (SharedPreferences).
 *
 * Privacy note: the manifest sets allowBackup=false, so these
 * preferences — including a custom DoH URL, whose path often embeds a
 * per-user config id — cannot leave the device in an app backup.
 * Values are also length-capped and stripped of control characters.
 */
class SettingsStore(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var dnsProviderId: DnsProviderId
        get() = try {
            DnsProviderId.valueOf(prefs.getString(KEY_PROVIDER, DnsProviderId.ADGUARD.name)!!)
        } catch (e: Exception) {
            DnsProviderId.ADGUARD
        }
        set(v) = prefs.edit().putString(KEY_PROVIDER, v.name).apply()

    var customDnsIp: String
        get() = prefs.getString(KEY_CUSTOM_IP, "") ?: ""
        set(v) = prefs.edit().putString(KEY_CUSTOM_IP, sanitize(v, 45)).apply()

    var customDohUrl: String
        get() = prefs.getString(KEY_CUSTOM_DOH, "") ?: ""
        set(v) = prefs.edit().putString(KEY_CUSTOM_DOH, sanitize(v, 2048)).apply()

    var autoStart: Boolean
        get() = prefs.getBoolean(KEY_AUTOSTART, false)
        set(v) = prefs.edit().putBoolean(KEY_AUTOSTART, v).apply()

    /** Set when the user has connected at least once; used by boot auto-start. */
    var wasConnected: Boolean
        get() = prefs.getBoolean(KEY_WAS_CONNECTED, false)
        set(v) = prefs.edit().putBoolean(KEY_WAS_CONNECTED, v).apply()

    var themeMode: ThemeMode
        get() = try {
            ThemeMode.valueOf(prefs.getString(KEY_THEME, ThemeMode.DARK.name)!!)
        } catch (e: Exception) {
            ThemeMode.DARK
        }
        set(v) = prefs.edit().putString(KEY_THEME, v.name).apply()

    var totalBlocked: Long
        get() = prefs.getLong(KEY_TOTAL_BLOCKED, 0L).coerceAtLeast(0L)
        set(v) = prefs.edit().putLong(KEY_TOTAL_BLOCKED, v.coerceAtLeast(0L)).apply()

    var totalAllowed: Long
        get() = prefs.getLong(KEY_TOTAL_ALLOWED, 0L).coerceAtLeast(0L)
        set(v) = prefs.edit().putLong(KEY_TOTAL_ALLOWED, v.coerceAtLeast(0L)).apply()

    /**
     * Atomically add session deltas to the lifetime counters. The plain
     * `totalBlocked += x` read-modify-write is not atomic across the
     * many SettingsStore instances the service creates; this serialises
     * on a process-wide lock. [commit] forces a synchronous disk write
     * (used on VPN stop, where apply() could be lost to process death).
     */
    fun addTotals(blockedDelta: Long, allowedDelta: Long, commit: Boolean = false) {
        if (blockedDelta <= 0 && allowedDelta <= 0) return
        synchronized(COUNTER_LOCK) {
            val editor = prefs.edit()
                .putLong(
                    KEY_TOTAL_BLOCKED,
                    (prefs.getLong(KEY_TOTAL_BLOCKED, 0L) + blockedDelta)
                        .coerceAtLeast(0L),
                )
                .putLong(
                    KEY_TOTAL_ALLOWED,
                    (prefs.getLong(KEY_TOTAL_ALLOWED, 0L) + allowedDelta)
                        .coerceAtLeast(0L),
                )
            if (commit) editor.commit() else editor.apply()
        }
    }

    var lastListUpdate: Long
        get() = prefs.getLong(KEY_LAST_UPDATE, 0L)
        set(v) = prefs.edit().putLong(KEY_LAST_UPDATE, v).apply()

    fun bypassPackages(): Set<String> =
        prefs.getStringSet(KEY_BYPASS, emptySet())?.toSet() ?: emptySet()

    fun setBypass(pkg: String, bypass: Boolean) {
        // Package names only, and a sane cap: this set is read on every
        // VPN start and written to disk on every toggle.
        if (!PACKAGE_NAME.matches(pkg)) return
        synchronized(COUNTER_LOCK) {
            val current = bypassPackages().toMutableSet()
            if (bypass) {
                if (current.size >= MAX_BYPASS_PACKAGES && pkg !in current) return
                current.add(pkg)
            } else {
                current.remove(pkg)
            }
            prefs.edit().putStringSet(KEY_BYPASS, current).apply()
        }
    }

    private fun sanitize(value: String, maxLength: Int): String =
        value.trim()
            .filter { !it.isISOControl() && !it.isWhitespace() }
            .take(maxLength)

    companion object {
        private val COUNTER_LOCK = Any()
        private val PACKAGE_NAME =
            Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
        private const val MAX_BYPASS_PACKAGES = 512
        private const val KEY_PROVIDER = "dns_provider"
        private const val KEY_CUSTOM_IP = "custom_dns_ip"
        private const val KEY_CUSTOM_DOH = "custom_doh_url"
        private const val KEY_AUTOSTART = "auto_start"
        private const val KEY_WAS_CONNECTED = "was_connected"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_TOTAL_BLOCKED = "total_blocked"
        private const val KEY_TOTAL_ALLOWED = "total_allowed"
        private const val KEY_LAST_UPDATE = "last_list_update"
        private const val KEY_BYPASS = "bypass_packages"
    }
}
