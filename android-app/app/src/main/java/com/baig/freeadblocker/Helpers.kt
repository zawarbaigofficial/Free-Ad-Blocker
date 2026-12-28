package com.baig.freeadblocker

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection

/** Resolves which upstream DNS server(s) allowed queries go to. */
object UpstreamResolver {
    /**
     * Ordered upstream IPs for plain UDP forwarding. For SYSTEM this reads
     * the current network's DNS servers (call before the VPN is up, or the
     * VPN network itself may be reported); falls back to Cloudflare.
     *
     * Only IP literals are ever returned: a hostname in the custom-IP
     * field would otherwise trigger a blocking, unfiltered DNS lookup
     * (and could be re-pointed by whoever controls that name), so an
     * invalid custom value falls back instead of being resolved.
     *
     * NAT64/DNS64 limitation: on an IPv6-only NAT64 network, IPv4
     * provider upstreams (AdGuard/Cloudflare/Quad9 IPv4 literals) may be
     * unreachable because there is no IPv4 route and no 464XLAT/CLAT
     * guarantee for a protect()ed socket. SYSTEM (which returns the
     * network's own, usually IPv6/DNS64, servers) and a custom IPv6 or
     * DoH upstream work there; DNS64-synthesised AAAA answers from the
     * system resolver are passed through unchanged.
     */
    fun servers(context: Context, store: SettingsStore): List<String> {
        val provider = DnsProviders.byId(store.dnsProviderId)
        return when (store.dnsProviderId) {
            DnsProviderId.SYSTEM -> systemDnsServers(context)
                .ifEmpty { listOf("1.1.1.1", "1.0.0.1") }
            DnsProviderId.CUSTOM -> listOfNotNull(
                store.customDnsIp.trim().takeIf { DnsPacket.isIpLiteral(it) },
            ).ifEmpty { listOf("1.1.1.1") }
            else -> listOf(provider.primary, provider.secondary)
                .filter { DnsPacket.isIpLiteral(it) }
        }
    }

    /** DoH endpoint to use instead of UDP, or null for plain UDP. */
    fun dohUrl(store: SettingsStore): String? =
        if (store.dnsProviderId == DnsProviderId.CUSTOM) {
            validDohUrl(store.customDohUrl)
        } else {
            null
        }

    /**
     * Normalised DoH URL, or null unless it is a plain https URL with a
     * host and no user-info/fragment. (A NextDNS-style config id in the
     * path is fine; credentials in user-info are not — they would be
     * sent to whatever host the URL names and logged in cleartext form
     * in settings backups.)
     */
    fun validDohUrl(raw: String): String? {
        val v = raw.trim()
        if (v.isEmpty() || v.length > 2048) return null
        if (v.any { it.isWhitespace() || it.isISOControl() }) return null
        return try {
            val uri = URI(v)
            if (uri.scheme?.lowercase() != "https") return null
            if (uri.host.isNullOrBlank()) return null
            if (uri.userInfo != null || uri.fragment != null) return null
            v
        } catch (e: Exception) {
            null
        }
    }

    fun systemDnsServers(context: Context): List<String> {
        return try {
            val cm = context.getSystemService(ConnectivityManager::class.java)
            val network = cm.activeNetwork ?: return emptyList()
            val props = cm.getLinkProperties(network) ?: return emptyList()
            props.dnsServers.mapNotNull { it.hostAddress }
                .filter {
                    !it.startsWith("10.8.0.") && !it.startsWith("fd00:8:") &&
                        DnsPacket.isIpLiteral(it)
                }
        } catch (e: Exception) {
            emptyList()
        }
    }
}

/** Sends one DNS message over DoH (RFC 8484 POST). Blocking; call off-main. */
object DohClient {
    /** Largest legal DNS message; anything bigger is not a DNS answer. */
    private const val MAX_DNS_BYTES = 65535

    fun query(dohUrl: String, dnsMessage: ByteArray, timeoutMs: Int = 5000): ByteArray? {
        val url = UpstreamResolver.validDohUrl(dohUrl) ?: return null
        if (dnsMessage.size !in 12..MAX_DNS_BYTES) return null
        var conn: HttpsURLConnection? = null
        return try {
            // HttpsURLConnection + default SSLSocketFactory/hostname
            // verifier: platform TLS validation, no custom trust manager.
            conn = (URL(url).openConnection() as HttpsURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                useCaches = false
                // Never follow a redirect: a 3xx could downgrade to
                // plain HTTP or re-POST the query to another host.
                instanceFollowRedirects = false
                setRequestProperty("Content-Type", "application/dns-message")
                setRequestProperty("Accept", "application/dns-message")
            }
            conn.outputStream.use { it.write(dnsMessage) }
            if (conn.responseCode != 200) return null
            val contentType = conn.contentType
            if (contentType != null &&
                !contentType.contains("application/dns-message", ignoreCase = true)
            ) {
                return null
            }
            if (conn.contentLengthLong > MAX_DNS_BYTES) return null
            val out = ByteArrayOutputStream()
            conn.inputStream.use { input ->
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (out.size() + n > MAX_DNS_BYTES) return null
                    out.write(buf, 0, n)
                }
            }
            out.toByteArray().takeIf { it.size >= 12 }
        } catch (e: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }
}

data class DnsTestResult(val ok: Boolean, val latencyMs: Long, val message: String)

/** Real "Test DNS": sends an actual query and times the answer. Blocking. */
object DnsTester {
    fun test(
        context: Context,
        provider: DnsProvider,
        customIp: String,
        customDohUrl: String,
    ): DnsTestResult {
        // SecureRandom ID + connected socket + source check: a stray or
        // spoofed datagram must not be able to fake a passing test.
        val id = SecureRandom().nextInt(0x10000)
        val query = DnsPacket.buildDnsQuery("example.com", id)
        val start = System.nanoTime()

        val doh = if (provider.id == DnsProviderId.CUSTOM) {
            UpstreamResolver.validDohUrl(customDohUrl)
        } else {
            null
        }
        if (doh != null) {
            val resp = DohClient.query(doh, query)
            val ms = (System.nanoTime() - start) / 1_000_000
            return if (resp != null && DnsPacket.isSuccessfulResponse(resp, resp.size, id)) {
                DnsTestResult(true, ms, "DoH OK via $doh (${ms} ms)")
            } else {
                DnsTestResult(false, ms, "No valid DoH response from $doh")
            }
        }
        if (provider.id == DnsProviderId.CUSTOM && customDohUrl.isNotBlank()) {
            // A DoH URL was entered but is invalid: say so instead of
            // silently testing plain UDP and reporting a misleading OK.
            return DnsTestResult(
                false, 0,
                "Custom DoH URL must be a valid https:// URL with a host.",
            )
        }

        val servers = when (provider.id) {
            DnsProviderId.SYSTEM -> UpstreamResolver.systemDnsServers(context)
                .ifEmpty { listOf("1.1.1.1") }
            DnsProviderId.CUSTOM -> listOfNotNull(
                customIp.trim().takeIf { DnsPacket.isIpLiteral(it) },
            )
            else -> listOf(provider.primary, provider.secondary)
                .filter { DnsPacket.isIpLiteral(it) }
        }
        if (servers.isEmpty()) {
            return DnsTestResult(
                false, 0,
                "Enter a custom DNS server IP literal (not a hostname) or a DoH URL first.",
            )
        }
        var lastError = "no response"
        for (server in servers) {
            try {
                val addr = InetAddress.getByName(server)
                DatagramSocket().use { socket ->
                    socket.connect(addr, 53)
                    socket.send(DatagramPacket(query, query.size, addr, 53))
                    val deadline = System.nanoTime() + 4_000_000_000L
                    val buf = ByteArray(16384)
                    while (true) {
                        val remainingMs =
                            ((deadline - System.nanoTime()) / 1_000_000).toInt()
                        if (remainingMs <= 0) throw SocketTimeoutException()
                        socket.soTimeout = remainingMs
                        val packet = DatagramPacket(buf, buf.size)
                        socket.receive(packet)
                        if (packet.address != addr || packet.port != 53) continue
                        val ms = (System.nanoTime() - start) / 1_000_000
                        if (DnsPacket.isSuccessfulResponse(buf, packet.length, id)) {
                            return DnsTestResult(
                                true, ms,
                                "${provider.label} OK via $server (${ms} ms)",
                            )
                        }
                        lastError = "invalid response from $server"
                        // Keep waiting until the deadline: the genuine
                        // answer may still be in flight behind a stray.
                    }
                }
            } catch (e: Exception) {
                lastError = "${e.javaClass.simpleName} from $server"
            }
        }
        val ms = (System.nanoTime() - start) / 1_000_000
        return DnsTestResult(false, ms, "DNS test failed: $lastError")
    }
}

data class FilterListSource(val name: String, val url: String, val description: String)

/** Downloads free public filter lists into the lists dir and hot-reloads. */
object FilterListUpdater {
    val sources: List<FilterListSource> = listOf(
        FilterListSource(
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
            "Primary ad-blocking list (adblock syntax).",
        ),
        FilterListSource(
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            "Tracker-blocking companion to EasyList.",
        ),
        FilterListSource(
            "AdGuard DNS filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            "DNS-optimised ad/tracker domains from AdGuard.",
        ),
        FilterListSource(
            "Peter Lowe's ad server list",
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            "Long-running hosts-format ad server list.",
        ),
        FilterListSource(
            "StevenBlack hosts",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            "Unified hosts file (ads + malware).",
        ),
    )

    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "filter-list-updater").apply { isDaemon = true }
    }
    private val updating = AtomicBoolean(false)
    private const val MAX_LIST_BYTES = 40L * 1024 * 1024
    private const val MAX_REDIRECTS = 5
    // Every configured source is orders of magnitude larger than this;
    // the floor exists to stop an HTML error/captive-portal page served
    // with HTTP 200 from replacing a good list.
    private const val MIN_LIST_BYTES = 4096L
    private const val MIN_LIST_LINES = 100L

    /**
     * Download every source, atomically replace the local copies, then
     * hot-reload the Rust engine. [onDone] is called on the main thread
     * with a human-readable result. A failed source keeps its previous
     * local copy, so a network hiccup never removes protection.
     * Single-flight: a second call while one is running is refused.
     */
    fun update(context: Context, onDone: (String) -> Unit) {
        val appContext = context.applicationContext
        if (!updating.compareAndSet(false, true)) {
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                onDone("A filter-list update is already in progress.")
            }
            return
        }
        executor.execute {
            try {
                val dir = NativeBlocker.listsDir(appContext)
                var ok = 0
                val failures = mutableListOf<String>()
                for (source in sources) {
                    try {
                        download(source.url, File(dir, fileNameFor(source)), dir)
                        ok++
                    } catch (e: Exception) {
                        failures.add(source.name)
                    }
                }
                val message = if (ok == 0) {
                    // Nothing changed on disk; do not reload the engine.
                    "Updated 0/${sources.size} lists" +
                        " (failed: ${failures.joinToString()}). " +
                        "Keeping the existing lists."
                } else {
                    NativeBlocker.ensureInit(appContext)
                    val reloaded = NativeBlocker.reloadLists()
                    val rules = NativeBlocker.ruleCount()
                    SettingsStore(appContext).lastListUpdate =
                        System.currentTimeMillis()
                    buildString {
                        append("Updated $ok/${sources.size} lists")
                        if (failures.isNotEmpty()) {
                            append(" (failed: ${failures.joinToString()})")
                        }
                        append(". ")
                        append(
                            if (reloaded) "$rules rules now active."
                            else "Engine reload failed; restart protection to apply.",
                        )
                    }
                }
                android.os.Handler(android.os.Looper.getMainLooper())
                    .post { onDone(message) }
            } finally {
                updating.set(false)
            }
        }
    }

    private fun fileNameFor(source: FilterListSource): String =
        source.name.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-') + ".txt"

    /**
     * HTTPS-only download with manual redirect handling: the platform
     * redirect follower would happily downgrade https -> http, exposing
     * the list to MITM replacement. Certificate validation is the
     * platform default (no pinning: these lists sit behind rotating
     * CDNs, and a stale pin would silently freeze protection).
     */
    private fun download(url: String, dest: File, dir: File) {
        // Destination must stay directly inside the lists dir even if a
        // future source name contains path separators.
        val canonicalDir = dir.canonicalFile
        val canonicalDest = dest.canonicalFile
        require(canonicalDest.parentFile == canonicalDir) { "list path escapes lists dir" }

        var current = url
        var redirects = 0
        while (true) {
            val parsed = URL(current)
            require(parsed.protocol == "https") { "filter list URL is not https" }
            var conn: HttpsURLConnection? = null
            try {
                conn = (parsed.openConnection() as HttpsURLConnection).apply {
                    connectTimeout = 15000
                    readTimeout = 30000
                    instanceFollowRedirects = false
                    useCaches = false
                    setRequestProperty("User-Agent", "FreeAdBlocker/1.0 (Android)")
                }
                when (val code = conn.responseCode) {
                    301, 302, 303, 307, 308 -> {
                        val location = conn.getHeaderField("Location")
                            ?: throw IllegalStateException("redirect without Location")
                        if (++redirects > MAX_REDIRECTS) {
                            throw IllegalStateException("too many redirects")
                        }
                        val next = URI(current).resolve(location)
                        require(next.scheme?.lowercase() == "https") {
                            "filter list redirect downgrades to ${next.scheme}"
                        }
                        current = next.toString()
                    }
                    HttpURLConnection.HTTP_OK -> {
                        writeList(conn, canonicalDest)
                        return
                    }
                    else -> throw IllegalStateException("HTTP $code")
                }
            } finally {
                conn?.disconnect()
            }
        }
    }

    private fun writeList(conn: HttpsURLConnection, dest: File) {
        val declared = conn.contentLengthLong
        if (declared > MAX_LIST_BYTES) throw IllegalStateException("list too large")
        val tmp = File(dest.parentFile, dest.name + ".tmp")
        try {
            var total = 0L
            var lines = 0L
            var sawFirstByte = false
            conn.inputStream.use { input ->
                tmp.outputStream().use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_LIST_BYTES) {
                            throw IllegalStateException("list too large")
                        }
                        for (i in 0 until n) {
                            val b = buf[i]
                            if (b == 0.toByte()) {
                                throw IllegalStateException("list contains NUL bytes")
                            }
                            if (b == '\n'.code.toByte()) lines++
                            if (!sawFirstByte && b > ' '.code.toByte()) {
                                sawFirstByte = true
                                if (b == '<'.code.toByte()) {
                                    throw IllegalStateException(
                                        "list looks like an HTML page, not a filter list",
                                    )
                                }
                            }
                        }
                        output.write(buf, 0, n)
                    }
                }
            }
            if (declared > 0 && total != declared) {
                throw IllegalStateException("truncated list download")
            }
            if (total < MIN_LIST_BYTES || lines < MIN_LIST_LINES) {
                throw IllegalStateException("list suspiciously small ($total bytes)")
            }
            if (!tmp.renameTo(dest)) {
                tmp.copyTo(dest, overwrite = true)
                tmp.delete()
            }
        } catch (e: Exception) {
            // Never leave a partial .tmp behind, and never touch the
            // previous good copy on failure.
            try {
                tmp.delete()
            } catch (ignored: Exception) {
                // Best effort.
            }
            throw e
        }
    }
}

/** Detects Android Private DNS (DNS-over-TLS), which can bypass local DNS. */
object PrivateDns {
    /** Human-readable status; contains "enabled" when on, "off" when off. */
    fun status(context: Context): String {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val cm = context.getSystemService(ConnectivityManager::class.java)
                val network = cm.activeNetwork
                val props = network?.let { cm.getLinkProperties(it) }
                if (props != null && props.isPrivateDnsActive) {
                    val host = props.privateDnsServerName
                    return "Private DNS is enabled" +
                        (if (host.isNullOrBlank()) "" else " ($host)") +
                        " — it can bypass this app's local DNS filtering. " +
                        "Turn it off in Android Settings > Network > Private DNS " +
                        "for full blocking."
                }
            }
            // Fallback / pre-P: read the global setting directly. Note
            // "hostname" (strict) is reported as enabled even if the
            // current network failed to validate it: in strict mode
            // Android then fails DNS rather than falling back to the
            // local resolver, so warning the user is still correct.
            val mode = Settings.Global.getString(
                context.contentResolver, "private_dns_mode",
            )
            when (mode) {
                "hostname" -> {
                    val host = Settings.Global.getString(
                        context.contentResolver, "private_dns_specifier",
                    )
                    "Private DNS is enabled" +
                        (if (host.isNullOrBlank()) "" else " ($host)") +
                        " — it can bypass this app's local DNS filtering."
                }
                "opportunistic" ->
                    "Private DNS is enabled (automatic/opportunistic) — " +
                        "it may bypass this app's local DNS filtering."
                else -> "Private DNS is off — local DNS filtering will see all queries."
            }
        } catch (e: Exception) {
            "Private DNS status unknown."
        }
    }
}

data class InstalledApp(val name: String, val packageName: String, val system: Boolean)

object InstalledApps {
    /** Launchable + user apps for the per-app bypass list. Call off-main. */
    fun load(context: Context): List<InstalledApp> {
        val pm = context.packageManager
        val own = context.packageName
        return try {
            pm.getInstalledApplications(0)
                .filter { it.packageName != own }
                .map { info ->
                    val label = try {
                        pm.getApplicationLabel(info).toString()
                    } catch (e: Exception) {
                        info.packageName
                    }
                    InstalledApp(
                        name = label.take(100).ifBlank { info.packageName },
                        packageName = info.packageName,
                        system = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                    )
                }
                .sortedWith(
                    compareBy<InstalledApp> { it.system }
                        .thenBy { it.name.lowercase() },
                )
        } catch (e: Exception) {
            emptyList()
        }
    }
}

object BatteryHelper {
    fun isIgnoring(context: Context): Boolean {
        return try {
            val pm = context.getSystemService(PowerManager::class.java)
            pm.isIgnoringBatteryOptimizations(context.packageName)
        } catch (e: Exception) {
            false
        }
    }

    fun requestIntent(context: Context): Intent =
        Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}"),
        )
}

/** Ensures the native engine is ready as early as possible. */
class BlockerApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        Thread({ NativeBlocker.ensureInit(this) }, "blocker-init").apply {
            isDaemon = true
            start()
        }
    }
}
