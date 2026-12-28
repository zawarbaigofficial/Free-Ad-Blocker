package com.baig.freeadblocker

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import java.io.File

data class QueryEntry(
    val timestamp: Long,
    val domain: String,
    val blocked: Boolean,
    val appName: String?,
)

/**
 * Bounded, persisted DNS query log (newest first, max [MAX_ENTRIES]).
 * Stored as TSV in filesDir/query_log.tsv; exposed as a StateFlow so the
 * Logs tab updates live while the VPN service appends entries.
 *
 * Privacy / retention: a DNS log is a browsing history. Entries older
 * than [MAX_AGE_MS] (7 days) are pruned on load and on add, domains are
 * sanitised before they reach disk (no tab/newline TSV injection even
 * if a caller bypasses DnsPacket's label validation), and the file
 * lives in private app storage, and the manifest sets
 * allowBackup=false so it cannot leave the device in an app backup.
 *
 * Write behaviour: rewriting 500 lines on every DNS query serialised
 * all VPN workers on this lock and hammered flash, so persists are
 * throttled (every [PERSIST_EVERY] adds or [PERSIST_INTERVAL_MS]) with
 * an explicit [flush] on VPN stop. A hard process kill can therefore
 * lose the most recent few entries — acceptable for a log, and the
 * in-memory StateFlow is always exact while the process lives.
 */
object QueryLogStore {
    private const val MAX_ENTRIES = 500
    private const val FILE_NAME = "query_log.tsv"
    private const val MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000
    private const val PERSIST_EVERY = 25
    private const val PERSIST_INTERVAL_MS = 10_000L

    private val _entries = MutableStateFlow<List<QueryEntry>>(emptyList())
    @Volatile private var loaded = false
    private var addsSincePersist = 0
    private var lastPersistAtMs = 0L

    fun entries(context: Context): StateFlow<List<QueryEntry>> {
        ensureLoaded(context)
        return _entries
    }

    @Synchronized
    fun add(context: Context, entry: QueryEntry) {
        ensureLoaded(context)
        val clean = entry.copy(
            domain = sanitize(entry.domain).take(253),
            appName = entry.appName?.let { sanitize(it).take(100) },
        )
        if (clean.domain.isEmpty()) return
        val cutoff = System.currentTimeMillis() - MAX_AGE_MS
        val updated = (listOf(clean) + _entries.value)
            .filter { it.timestamp >= cutoff }
            .take(MAX_ENTRIES)
        _entries.value = updated
        addsSincePersist++
        val now = System.currentTimeMillis()
        if (addsSincePersist >= PERSIST_EVERY ||
            now - lastPersistAtMs >= PERSIST_INTERVAL_MS
        ) {
            persist(context, updated)
            addsSincePersist = 0
            lastPersistAtMs = now
        }
    }

    /** Force any throttled entries to disk (call on VPN stop). */
    @Synchronized
    fun flush(context: Context) {
        if (!loaded || addsSincePersist == 0) return
        persist(context, _entries.value)
        addsSincePersist = 0
        lastPersistAtMs = System.currentTimeMillis()
    }

    @Synchronized
    fun clear(context: Context) {
        _entries.value = emptyList()
        loaded = true
        addsSincePersist = 0
        try {
            File(context.filesDir, FILE_NAME).delete()
            File(context.filesDir, "$FILE_NAME.tmp").delete()
        } catch (e: Exception) {
            // Non-fatal: in-memory log is already cleared.
        }
    }

    @Synchronized
    private fun ensureLoaded(context: Context) {
        if (loaded) return
        loaded = true
        val f = File(context.filesDir, FILE_NAME)
        if (!f.exists()) return
        val now = System.currentTimeMillis()
        val cutoff = now - MAX_AGE_MS
        try {
            // Bounded read: the file is ours and capped at MAX_ENTRIES
            // lines, but never trust on-disk size blindly.
            if (f.length() > 1024 * 1024) {
                _entries.value = emptyList()
                return
            }
            _entries.value = f.readLines().mapNotNull { line ->
                val p = line.split("\t")
                if (p.size < 3) return@mapNotNull null
                val ts = p[0].toLongOrNull() ?: return@mapNotNull null
                // Drop expired and implausible (future-dated) entries.
                if (ts < cutoff || ts > now + 60_000) return@mapNotNull null
                val domain = sanitize(p[1]).take(253)
                if (domain.isEmpty()) return@mapNotNull null
                QueryEntry(
                    timestamp = ts,
                    domain = domain,
                    blocked = p[2] == "1",
                    appName = p.getOrNull(3)
                        ?.let { sanitize(it).take(100) }
                        ?.takeIf { it.isNotEmpty() },
                )
            }.take(MAX_ENTRIES)
        } catch (e: Exception) {
            _entries.value = emptyList()
        }
    }

    private fun sanitize(value: String): String =
        value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ')
            .filter { !it.isISOControl() }
            .trim()

    private fun persist(context: Context, entries: List<QueryEntry>) {
        try {
            val tmp = File(context.filesDir, "$FILE_NAME.tmp")
            tmp.writeText(entries.joinToString("\n") { e ->
                val domain = sanitize(e.domain)
                val app = sanitize(e.appName ?: "")
                "${e.timestamp}\t$domain\t${if (e.blocked) 1 else 0}\t$app"
            })
            val dest = File(context.filesDir, FILE_NAME)
            if (!tmp.renameTo(dest)) {
                tmp.copyTo(dest, overwrite = true)
                tmp.delete()
            }
        } catch (e: Exception) {
            // Logging must never break DNS.
        }
    }
}
