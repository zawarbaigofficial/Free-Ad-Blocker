package com.baig.freeadblocker

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class VpnStatus { DISCONNECTED, CONNECTING, PROTECTED, PAUSED, ERROR }

data class VpnUiState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val blockedSession: Long = 0,
    val allowedSession: Long = 0,
    val startedAtMillis: Long = 0,
    val activeDnsLabel: String = "",
    val message: String? = null,
)

/** Process-wide VPN state observed by the UI. */
object VpnController {
    private val _state = MutableStateFlow(VpnUiState())
    val state: StateFlow<VpnUiState> = _state

    internal fun update(transform: (VpnUiState) -> VpnUiState) {
        // CAS loop, not read-modify-write: workers, the reader thread and
        // the main thread all publish state concurrently.
        _state.update(transform)
    }
}

object BlockerVpnServiceActions {
    fun start(context: Context) {
        val intent = Intent(context, BlockerVpnService::class.java)
            .setAction(BlockerVpnService.ACTION_START)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(intent)
        } else {
            context.startService(intent)
        }
    }

    // stop/pause/resume use plain startService: while protection is on
    // the foreground service makes the app "foreground" for background-
    // start purposes, and from the UI the app is foreground anyway. The
    // try/catch covers the race where the service died first — crashing
    // the caller (UI or notification action) would be strictly worse.
    fun stop(context: Context) = send(context, BlockerVpnService.ACTION_STOP)

    fun pause(context: Context) = send(context, BlockerVpnService.ACTION_PAUSE)

    fun resume(context: Context) = send(context, BlockerVpnService.ACTION_RESUME)

    private fun send(context: Context, action: String) {
        try {
            context.startService(
                Intent(context, BlockerVpnService::class.java).setAction(action),
            )
        } catch (e: IllegalStateException) {
            // Background-start restriction hit because the service is no
            // longer running; there is nothing to stop/pause/resume.
        }
    }
}

/**
 * Local (on-device) VPN that captures ONLY DNS traffic.
 *
 * The TUN interface advertises virtual DNS servers 10.8.0.1 and
 * fd00:8::1 and routes just those two addresses into the tunnel, so
 * normal app traffic (HTTPS, media, games) never enters the VPN and
 * there is no speed/battery cost beyond DNS lookups. Each query is
 * checked against blocker-core (Brave adblock-rust): blocked domains
 * get an immediate 0.0.0.0 / :: / NXDOMAIN answer; allowed queries are
 * forwarded over a protect()ed socket to the chosen free upstream DNS
 * (or over DoH for a custom provider) and the answer is written back.
 *
 * Pause = stop answering from the blocklist and forward everything
 * (tunnel stays up, so resuming is instant). Disconnect tears the
 * tunnel down completely.
 *
 * NAT64/DNS64 limitation: on an IPv6-only NAT64 network there may be
 * no route to the IPv4 provider upstreams and no CLAT translation for
 * protect()ed sockets, so AdGuard/Cloudflare/Quad9 (IPv4 literals) can
 * time out there. System Default (the network's own DNS64 servers), a
 * custom IPv6 upstream, or custom DoH are the working options on such
 * networks; synthesised AAAA answers are passed through unchanged.
 */
class BlockerVpnService : VpnService() {

    @Volatile private var tun: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    @Volatile private var workers: ExecutorService? = null
    private val running = AtomicBoolean(false)
    private val paused = AtomicBoolean(false)

    /**
     * Bumped on every start and stop. The reader thread and queued
     * worker tasks capture their generation and drop work if it no
     * longer matches, so a task from a previous session can never write
     * into a freshly established TUN whose fd reused the old number
     * (closing a TUN fd does not reliably unblock a pending read).
     */
    private val sessionGeneration = AtomicLong(0)

    private val blockedSession = AtomicLong(0)
    private val allowedSession = AtomicLong(0)

    @Volatile private var upstreamServers: List<String> = listOf("1.1.1.1")
    @Volatile private var upstreamDohUrl: String? = null
    /** Plain-UDP fallback after a DoH failure is only allowed to an
     * explicitly configured custom IP — never silently downgrade a
     * DoH user's queries to cleartext DNS to a default provider. */
    @Volatile private var dohUdpFallbackAllowed: Boolean = false
    @Volatile private var activeDnsLabel: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn(userInitiated = true)
                stopSelf()
            }
            ACTION_PAUSE -> {
                // Pausing a disconnected VPN must not flip the UI to
                // PAUSED (and latch `paused` for the next start).
                if (running.get()) {
                    paused.set(true)
                    VpnController.update { it.copy(status = VpnStatus.PAUSED) }
                    updateNotification()
                }
            }
            ACTION_RESUME -> {
                if (running.get()) {
                    paused.set(false)
                    VpnController.update { it.copy(status = VpnStatus.PROTECTED) }
                    updateNotification()
                } else {
                    startVpn()
                }
            }
            else -> startVpn() // ACTION_START or system restart
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN took over, or the user revoked permission.
        stopVpn(userInitiated = false)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn(userInitiated = false)
        super.onDestroy()
    }

    @Synchronized
    private fun startVpn() {
        if (running.get()) {
            // Already up (e.g. Connect tapped while paused): unpause and
            // refresh the notification title, which still says "paused".
            // Note: upstream/bypass settings changed mid-session apply
            // on the next disconnect/connect, not live.
            paused.set(false)
            VpnController.update { it.copy(status = VpnStatus.PROTECTED) }
            updateNotification()
            return
        }
        VpnController.update {
            it.copy(status = VpnStatus.CONNECTING, message = null)
        }
        // Promote to foreground immediately: startForegroundService()
        // requires startForeground() within a few seconds, and engine
        // initialisation below can take longer with large filter lists.
        try {
            startForeground(NOTIFICATION_ID, buildNotification())
        } catch (e: Exception) {
            // If foreground promotion is refused (background-start
            // restrictions), continue; establish() below is the real
            // gate. Risk: if this start came via startForegroundService
            // and promotion was refused, the system may still kill the
            // service for missing the FGS deadline — that surfaces as a
            // disconnect, not a silent unprotected state, because the
            // tunnel dies with the service.
        }
        val store = SettingsStore(this)
        // Capture system DNS before the tunnel exists (see UpstreamResolver).
        upstreamServers = UpstreamResolver.servers(this, store)
        upstreamDohUrl = UpstreamResolver.dohUrl(store)
        dohUdpFallbackAllowed = DnsPacket.isIpLiteral(store.customDnsIp.trim())
        val provider = DnsProviders.byId(store.dnsProviderId)
        activeDnsLabel = when {
            upstreamDohUrl != null -> "Custom DoH"
            store.dnsProviderId == DnsProviderId.CUSTOM ->
                "Custom (${upstreamServers.firstOrNull() ?: "—"})"
            else -> "${provider.label} (${upstreamServers.firstOrNull() ?: "—"})"
        }

        if (!NativeBlocker.ensureInit(this)) {
            VpnController.update {
                it.copy(
                    status = VpnStatus.ERROR,
                    message = "Native blocker library failed to load. " +
                        "Rebuild with build-rust.sh so libblocker_core.so is packaged.",
                )
            }
            stopSelf()
            return
        }

        try {
            val builder = Builder()
                .setSession("Free Ad Blocker")
                .setMtu(1500)
                .addAddress(VPN_ADDRESS_V4, 32)
                .addDnsServer(VIRTUAL_DNS_V4)
                .addRoute(VIRTUAL_DNS_V4, 32)
                .addAddress(VPN_ADDRESS_V6, 128)
                .addDnsServer(VIRTUAL_DNS_V6)
                .addRoute(VIRTUAL_DNS_V6, 128)
                .setBlocking(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            // Our own traffic (list downloads, DoH) must not loop into the TUN.
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: PackageManager.NameNotFoundException) {
                // Cannot happen for our own package.
            }
            // Per-app bypass (split tunnelling).
            for (pkg in store.bypassPackages()) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (e: PackageManager.NameNotFoundException) {
                    // App was uninstalled; ignore.
                }
            }
            val fd = builder.establish()
                ?: throw IllegalStateException(
                    "VPN permission not granted. Tap Connect and allow the VPN request.",
                )
            tun = fd
        } catch (e: Exception) {
            VpnController.update {
                it.copy(status = VpnStatus.ERROR, message = e.message)
            }
            stopSelf()
            return
        }

        blockedSession.set(0)
        allowedSession.set(0)
        synchronized(counterLock) {
            lastPersistedBlocked = 0
            lastPersistedAllowed = 0
        }
        lastPublishAtMs = 0
        lastNotifiedBlocked = 0
        paused.set(false)
        store.wasConnected = true
        // Bounded queue: a query flood must drop packets (resolvers
        // retry) instead of growing an unbounded queue of packet copies
        // until the process is OOM-killed, taking protection with it.
        workers = ThreadPoolExecutor(
            4, 4, 0L, TimeUnit.MILLISECONDS,
            ArrayBlockingQueue(MAX_QUEUED_PACKETS),
        ) { r -> Thread(r, "dns-worker").apply { isDaemon = true } }
        val generation = sessionGeneration.incrementAndGet()
        running.set(true)
        updateNotification()
        VpnController.update {
            VpnUiState(
                status = VpnStatus.PROTECTED,
                blockedSession = 0,
                allowedSession = 0,
                startedAtMillis = System.currentTimeMillis(),
                activeDnsLabel = activeDnsLabel,
                message = null,
            )
        }
        val fd = tun!!
        readerThread = Thread({ readLoop(fd, generation) }, "dns-reader").apply {
            isDaemon = true
            start()
        }
    }

    @Synchronized
    private fun stopVpn(userInitiated: Boolean) {
        // Invalidate queued/in-flight work from this session first.
        sessionGeneration.incrementAndGet()
        val wasRunning = running.getAndSet(false)
        if (wasRunning) {
            flushCounters()
            QueryLogStore.flush(this)
        }
        paused.set(false)
        try {
            tun?.close()
        } catch (e: Exception) {
            // Already closed.
        }
        tun = null
        workers?.shutdownNow()
        workers = null
        // Not joined: a TUN read may stay blocked despite the fd close,
        // and stopVpn runs on the main thread. The generation check
        // makes the old reader drop anything it eventually reads.
        readerThread = null
        if (userInitiated) {
            SettingsStore(this).wasConnected = false
        }
        if (wasRunning || userInitiated) {
            VpnController.update {
                it.copy(
                    status = VpnStatus.DISCONNECTED,
                    startedAtMillis = 0,
                    // Final exact counts (publishStats is throttled).
                    blockedSession = blockedSession.get(),
                    allowedSession = allowedSession.get(),
                )
            }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun readLoop(fd: ParcelFileDescriptor, generation: Long) {
        // Streams wrap the TUN fd and are deliberately not closed here:
        // closing one would close the fd number, which a subsequent
        // session may already have reused. ParcelFileDescriptor.close()
        // in stopVpn owns the fd lifecycle.
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buffer = ByteArray(32767)
        while (running.get() && sessionGeneration.get() == generation) {
            val length = try {
                input.read(buffer)
            } catch (e: Exception) {
                break // TUN closed (stop/revoke)
            }
            if (length <= 0) {
                if (length < 0) break
                continue
            }
            if (sessionGeneration.get() != generation) break // stale session
            val packet = buffer.copyOf(length)
            val pool = workers ?: break
            try {
                pool.execute { handlePacket(packet, length, output, generation) }
            } catch (e: RejectedExecutionException) {
                // Queue full (flood) or pool shutting down. Drop this
                // packet and keep reading unless the session ended.
                if (!running.get() || sessionGeneration.get() != generation) break
            } catch (e: Exception) {
                break
            }
        }
    }

    private fun handlePacket(
        packet: ByteArray,
        length: Int,
        output: FileOutputStream,
        generation: Long,
    ) {
        try {
            handlePacketInner(packet, length, output, generation)
        } catch (e: Exception) {
            // A single malformed packet / native hiccup must not kill
            // the worker thread or the session.
        } catch (e: UnsatisfiedLinkError) {
            // Native engine vanished mid-session; drop the query.
        }
    }

    private fun handlePacketInner(
        packet: ByteArray,
        length: Int,
        output: FileOutputStream,
        generation: Long,
    ) {
        val parsed = DnsPacket.parse(packet, length)
        if (parsed == null) {
            // TCP/53 (truncation fallback) enters the TUN because routing
            // is by IP; RST it so clients fail fast instead of hanging.
            DnsPacket.buildTcpRst(packet, length)?.let { rst ->
                if (sessionGeneration.get() != generation) return
                synchronized(output) {
                    try {
                        output.write(rst)
                    } catch (e: Exception) {
                        // TUN closed mid-write.
                    }
                }
            }
            return
        }
        val blocked = !paused.get() &&
            NativeBlocker.shouldBlockDomain(parsed.domain)
        var effectiveBlocked = blocked
        val dnsResponse: ByteArray? = if (blocked) {
            DnsPacket.buildBlockedDnsResponse(parsed.dns, parsed.qtype)
        } else {
            val upstream = forward(parsed.dns)
            // CNAME cloaking: a first-party name aliasing to a blocked
            // tracker is sinkholed too.
            if (upstream != null && !paused.get() &&
                DnsPacket.cnameTargets(upstream).any {
                    NativeBlocker.shouldBlockDomain(it)
                }
            ) {
                effectiveBlocked = true
                DnsPacket.buildBlockedDnsResponse(parsed.dns, parsed.qtype)
            } else {
                upstream
            }
        }
        // Session ended while this query was in flight: do not count,
        // log, or write into whatever TUN now owns the fd.
        if (sessionGeneration.get() != generation) return
        if (effectiveBlocked) {
            blockedSession.incrementAndGet()
            persistCounter(blocked = true)
        } else {
            allowedSession.incrementAndGet()
            persistCounter(blocked = false)
        }
        QueryLogStore.add(
            this,
            QueryEntry(
                timestamp = System.currentTimeMillis(),
                domain = parsed.domain,
                blocked = effectiveBlocked,
                appName = null, // source app is not reliably resolvable from a TUN packet
            ),
        )
        publishStats()
        if (dnsResponse == null) return // upstream failed; resolver will retry
        val responsePacket = DnsPacket.buildResponsePacket(parsed, dnsResponse)
        if (sessionGeneration.get() != generation) return
        synchronized(output) {
            try {
                output.write(responsePacket)
            } catch (e: Exception) {
                // TUN closed mid-write; nothing useful to do.
            }
        }
    }

    /**
     * Forward an allowed query to the upstream; null on total failure.
     *
     * Anti-spoofing: the query ID is rewritten to a SecureRandom value
     * (client IDs are often predictable or zero), the UDP socket is
     * connect()ed to the upstream so the kernel filters other senders,
     * the source address/port are checked anyway, and the answer must
     * echo the exact question (see DnsPacket.responseMatches). Stray or
     * spoofed datagrams are ignored until the deadline instead of
     * aborting the attempt. The client's original ID is restored in
     * the validated answer.
     */
    private fun forward(dnsQuery: ByteArray): ByteArray? {
        if (dnsQuery.size < 12) return null
        val originalId = DnsPacket.u16(dnsQuery, 0)
        val wireQuery = dnsQuery.copyOf()
        val wireId = secureRandom.nextInt(0x10000)
        wireQuery[0] = (wireId ushr 8).toByte()
        wireQuery[1] = wireId.toByte()

        upstreamDohUrl?.let { doh ->
            DohClient.query(doh, wireQuery, UPSTREAM_TIMEOUT_MS)
                ?.takeIf { DnsPacket.responseMatches(wireQuery, it) }
                ?.let { return restoreId(it, originalId) }
            if (!dohUdpFallbackAllowed) {
                // Privacy: do not silently downgrade DoH to cleartext
                // UDP. Failing the query lets the resolver retry; the
                // user can configure an explicit custom IP if they want
                // a UDP fallback.
                return null
            }
            // Fall through to the explicitly configured custom IP only.
        }
        for (server in upstreamServers) {
            try {
                val address = InetAddress.getByName(server)
                DatagramSocket().use { socket ->
                    // Keep upstream traffic out of our own tunnel. If
                    // protect() fails the socket could loop into the
                    // TUN, so abort this attempt rather than send.
                    if (!protect(socket)) return@use
                    socket.connect(address, 53)
                    socket.send(
                        DatagramPacket(wireQuery, wireQuery.size, address, 53),
                    )
                    val deadline = System.nanoTime() +
                        UPSTREAM_TIMEOUT_MS * 1_000_000L
                    val buf = ByteArray(16384)
                    while (true) {
                        val remainingMs =
                            ((deadline - System.nanoTime()) / 1_000_000).toInt()
                        if (remainingMs <= 0) break
                        socket.soTimeout = remainingMs
                        val response = DatagramPacket(buf, buf.size)
                        try {
                            socket.receive(response)
                        } catch (e: SocketTimeoutException) {
                            break
                        }
                        if (response.address != address || response.port != 53) {
                            continue
                        }
                        if (response.length >= 12) {
                            val answer = buf.copyOf(response.length)
                            if (DnsPacket.responseMatches(wireQuery, answer)) {
                                return restoreId(answer, originalId)
                            }
                            // Mismatched/spoofed reply: keep waiting for
                            // the genuine one until the deadline.
                        }
                    }
                }
            } catch (e: Exception) {
                // Try the next upstream server.
            }
        }
        return null
    }

    private fun restoreId(answer: ByteArray, originalId: Int): ByteArray {
        answer[0] = (originalId ushr 8).toByte()
        answer[1] = originalId.toByte()
        return answer
    }

    private val secureRandom = SecureRandom()
    private val counterLock = Any()
    private var lastPersistedBlocked = 0L
    private var lastPersistedAllowed = 0L

    /** Persist lifetime counters in batches to avoid hammering flash. */
    private fun persistCounter(blocked: Boolean) {
        synchronized(counterLock) {
            val b = blockedSession.get()
            val a = allowedSession.get()
            if (b - lastPersistedBlocked >= 25 || a - lastPersistedAllowed >= 25) {
                SettingsStore(this).addTotals(
                    b - lastPersistedBlocked,
                    a - lastPersistedAllowed,
                )
                lastPersistedBlocked = b
                lastPersistedAllowed = a
            }
        }
    }

    private fun flushCounters() {
        synchronized(counterLock) {
            val b = blockedSession.get()
            val a = allowedSession.get()
            if (b > lastPersistedBlocked || a > lastPersistedAllowed) {
                SettingsStore(this).addTotals(
                    b - lastPersistedBlocked,
                    a - lastPersistedAllowed,
                    commit = true,
                )
                lastPersistedBlocked = b
                lastPersistedAllowed = a
            }
        }
    }

    @Volatile private var lastPublishAtMs = 0L
    @Volatile private var lastNotifiedBlocked = 0L

    private fun publishStats() {
        // Throttle UI state churn: publishing on every query recomposes
        // the UI per DNS lookup during a flood.
        val now = System.currentTimeMillis()
        if (now - lastPublishAtMs < 250) return
        lastPublishAtMs = now
        val b = blockedSession.get()
        val a = allowedSession.get()
        VpnController.update {
            it.copy(blockedSession = b, allowedSession = a)
        }
        // Notify only when the blocked count crosses a new multiple of
        // 10 (previously every query while b % 10 == 0 re-posted it).
        if (b / 10 > lastNotifiedBlocked / 10) {
            lastNotifiedBlocked = b
            updateNotification()
        }
    }

    private fun buildNotification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "Ad blocking protection",
                    NotificationManager.IMPORTANCE_LOW,
                ).apply { description = "Shows while Free Ad Blocker protection is on" },
            )
        }
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val pauseResumeAction = if (paused.get()) {
            NotificationCompat.Action(
                android.R.drawable.ic_media_play, "Resume",
                servicePendingIntent(ACTION_RESUME, 1),
            )
        } else {
            NotificationCompat.Action(
                android.R.drawable.ic_media_pause, "Pause",
                servicePendingIntent(ACTION_PAUSE, 2),
            )
        }
        val title = if (paused.get()) {
            "Free Ad Blocker paused"
        } else {
            "Free Ad Blocker is protecting you"
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(title)
            .setContentText(
                "${blockedSession.get()} ads/trackers blocked this session • $activeDnsLabel",
            )
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(pauseResumeAction)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel, "Disconnect",
                servicePendingIntent(ACTION_STOP, 3),
            )
            .build()
    }

    private fun servicePendingIntent(action: String, requestCode: Int): PendingIntent =
        PendingIntent.getService(
            this, requestCode,
            Intent(this, BlockerVpnService::class.java).setAction(action),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

    private fun updateNotification() {
        if (!running.get()) return
        try {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification())
        } catch (e: Exception) {
            // Notification updates are best-effort.
        }
    }

    companion object {
        const val ACTION_START = "com.baig.freeadblocker.START"
        const val ACTION_STOP = "com.baig.freeadblocker.STOP"
        const val ACTION_PAUSE = "com.baig.freeadblocker.PAUSE"
        const val ACTION_RESUME = "com.baig.freeadblocker.RESUME"

        private const val CHANNEL_ID = "protection"
        private const val NOTIFICATION_ID = 1001
        private const val UPSTREAM_TIMEOUT_MS = 3000
        private const val MAX_QUEUED_PACKETS = 256

        // Virtual addresses inside the tunnel. Only the DNS server
        // addresses are routed in; everything else bypasses the VPN.
        private const val VPN_ADDRESS_V4 = "10.8.0.2"
        private const val VIRTUAL_DNS_V4 = "10.8.0.1"
        private const val VPN_ADDRESS_V6 = "fd00:8::2"
        private const val VIRTUAL_DNS_V6 = "fd00:8::1"
    }
}
