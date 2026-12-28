package com.baig.freeadblocker.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.baig.freeadblocker.BatteryHelper
import com.baig.freeadblocker.BlockerVpnServiceActions
import com.baig.freeadblocker.DnsProviderId
import com.baig.freeadblocker.DnsProviders
import com.baig.freeadblocker.DnsTester
import com.baig.freeadblocker.FilterListUpdater
import com.baig.freeadblocker.InstalledApp
import com.baig.freeadblocker.InstalledApps
import com.baig.freeadblocker.NativeBlocker
import com.baig.freeadblocker.PrivateDns
import com.baig.freeadblocker.QueryLogStore
import com.baig.freeadblocker.SettingsStore
import com.baig.freeadblocker.ThemeMode
import com.baig.freeadblocker.VpnController
import com.baig.freeadblocker.VpnStatus
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Obsidian = Color(0xFF0B0F17)
private val SurfaceCard = Color(0xFF141B29)
private val Emerald = Color(0xFF10B981)
private val Crimson = Color(0xFFEF4444)
private val Amber = Color(0xFFF59E0B)

private enum class Tab(val label: String) {
    HOME("Home"), LOGS("Logs"), DNS("DNS & Rules"), SETTINGS("Settings")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FreeAdBlockerApp(onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val context = LocalContext.current
    val store = remember { SettingsStore(context) }
    var themeMode by remember { mutableStateOf(store.themeMode) }
    val dark = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val colors = if (dark) {
        darkColorScheme(
            primary = Emerald, background = Obsidian, surface = SurfaceCard,
            onBackground = Color(0xFFE6EDF3), onSurface = Color(0xFFE6EDF3),
            error = Crimson,
        )
    } else {
        lightColorScheme(primary = Color(0xFF047857), error = Crimson)
    }
    var tab by remember { mutableStateOf(Tab.HOME) }

    MaterialTheme(colorScheme = colors) {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Scaffold(
                topBar = { TopAppBar(title = { Text("Free Ad Blocker", fontWeight = FontWeight.Bold) }) },
                bottomBar = {
                    NavigationBar {
                        NavigationBarItem(
                            selected = tab == Tab.HOME, onClick = { tab = Tab.HOME },
                            icon = { Icon(Icons.Filled.Home, contentDescription = "Home") },
                            label = { Text(Tab.HOME.label) },
                        )
                        NavigationBarItem(
                            selected = tab == Tab.LOGS, onClick = { tab = Tab.LOGS },
                            icon = { Icon(Icons.Filled.List, contentDescription = "Logs") },
                            label = { Text(Tab.LOGS.label) },
                        )
                        NavigationBarItem(
                            selected = tab == Tab.DNS, onClick = { tab = Tab.DNS },
                            icon = { Icon(Icons.Filled.Shield, contentDescription = "DNS and rules") },
                            label = { Text(Tab.DNS.label) },
                        )
                        NavigationBarItem(
                            selected = tab == Tab.SETTINGS, onClick = { tab = Tab.SETTINGS },
                            icon = { Icon(Icons.Filled.Settings, contentDescription = "Settings") },
                            label = { Text(Tab.SETTINGS.label) },
                        )
                    }
                },
            ) { padding ->
                Box(modifier = Modifier.padding(padding).fillMaxSize()) {
                    when (tab) {
                        Tab.HOME -> HomeScreen(store, onConnect, onDisconnect)
                        Tab.LOGS -> LogsScreen()
                        Tab.DNS -> DnsRulesScreen(store)
                        Tab.SETTINGS -> SettingsScreen(store, themeMode) { mode ->
                            themeMode = mode
                            store.themeMode = mode
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeScreen(store: SettingsStore, onConnect: () -> Unit, onDisconnect: () -> Unit) {
    val context = LocalContext.current
    val haptics = LocalHapticFeedback.current
    val state by VpnController.state.collectAsState()
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(state.status) {
        while (state.status == VpnStatus.PROTECTED || state.status == VpnStatus.PAUSED) {
            now = System.currentTimeMillis()
            delay(1000)
        }
    }
    val protected = state.status == VpnStatus.PROTECTED
    val connecting = state.status == VpnStatus.CONNECTING
    val accent = when (state.status) {
        VpnStatus.PROTECTED -> Emerald
        VpnStatus.CONNECTING, VpnStatus.PAUSED -> Amber
        VpnStatus.ERROR -> Crimson
        VpnStatus.DISCONNECTED -> Color(0xFF64748B)
    }
    val pulse = if (protected) {
        val transition = rememberInfiniteTransition(label = "pulse")
        transition.animateFloat(
            initialValue = 1f, targetValue = 1.06f,
            animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
            label = "pulseScale",
        ).value
    } else {
        1f
    }
    val providerLabel = state.activeDnsLabel.ifBlank {
        DnsProviders.byId(store.dnsProviderId).label
    }
    val uptimeMs = if (state.startedAtMillis > 0 && state.status != VpnStatus.DISCONNECTED) {
        (now - state.startedAtMillis).coerceAtLeast(0)
    } else {
        0L
    }
    // Rough estimate only: a blocked ad/tracker request typically saves a
    // few tens of KB of payload. Labelled as an estimate in the UI.
    val estSavedKb = state.blockedSession * 40

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Spacer(Modifier.height(12.dp))
            Box(
                modifier = Modifier.size(190.dp).scale(pulse).clip(CircleShape)
                    .background(accent.copy(alpha = 0.16f))
                    .clickable(enabled = !connecting) {
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                        if (protected || state.status == VpnStatus.PAUSED) onDisconnect() else onConnect()
                    },
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier.size(150.dp).clip(CircleShape).background(accent),
                    contentAlignment = Alignment.Center,
                ) {
                    if (connecting) {
                        CircularProgressIndicator(color = Color.White)
                    } else {
                        Icon(
                            Icons.Filled.Shield, contentDescription = "Toggle protection",
                            tint = Color.White, modifier = Modifier.size(72.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                when (state.status) {
                    VpnStatus.PROTECTED -> "Protected"
                    VpnStatus.CONNECTING -> "Connecting…"
                    VpnStatus.PAUSED -> "Paused"
                    VpnStatus.ERROR -> "Needs attention"
                    VpnStatus.DISCONNECTED -> "Disconnected"
                },
                fontSize = 28.sp, fontWeight = FontWeight.Bold, color = accent,
            )
            Text(
                if (protected) "Tap the shield to disconnect" else "Tap the shield to connect",
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
            )
            state.message?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = Crimson)
            }
            if (!NativeBlocker.isLibraryLoaded()) {
                Spacer(Modifier.height(8.dp))
                Text(
                    "Rust blocker-core library is not bundled in this build yet. " +
                        "Run ./build-rust.sh, then rebuild the app.",
                    color = Amber,
                )
            }
            Spacer(Modifier.height(12.dp))
            Surface(shape = RoundedCornerShape(50), color = accent.copy(alpha = 0.15f)) {
                Text(
                    "DNS: $providerLabel",
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                    color = accent, fontWeight = FontWeight.SemiBold,
                )
            }
            if (protected || state.status == VpnStatus.PAUSED) {
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (protected) {
                        OutlinedButton(onClick = { BlockerVpnServiceActions.pause(context) }) {
                            Icon(Icons.Filled.Pause, contentDescription = null)
                            Spacer(Modifier.width(6.dp)); Text("Pause")
                        }
                    } else {
                        OutlinedButton(onClick = { BlockerVpnServiceActions.resume(context) }) {
                            Icon(Icons.Filled.PlayArrow, contentDescription = null)
                            Spacer(Modifier.width(6.dp)); Text("Resume")
                        }
                    }
                    Button(onClick = onDisconnect) { Text("Disconnect") }
                }
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                StatCard("Blocked (session)", "${state.blockedSession}", Modifier.weight(1f))
                StatCard("Allowed (session)", "${state.allowedSession}", Modifier.weight(1f))
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                StatCard("Uptime", formatDuration(uptimeMs), Modifier.weight(1f))
                StatCard(
                    "Est. data saved",
                    if (estSavedKb >= 1024) "%.1f MB".format(estSavedKb / 1024.0) else "$estSavedKb KB",
                    Modifier.weight(1f),
                )
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                StatCard("Blocked (lifetime)", "${store.totalBlocked}", Modifier.weight(1f))
                StatCard("Requests saved", "${state.blockedSession}", Modifier.weight(1f))
            }
        }
        item {
            val privateDns = remember { PrivateDns.status(context) }
            if (privateDns.contains("enabled", ignoreCase = true)) {
                WarningCard(privateDns)
            }
            Text(
                "Blocking happens locally with Brave's adblock-rust engine; clean " +
                    "queries go to your selected free DNS provider. Ads served from " +
                    "the same domain as content (first-party ads) cannot be separated " +
                    "by DNS on an unrooted phone and may still appear.",
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                fontSize = 13.sp,
            )
        }
    }
}

@Composable
private fun StatCard(label: String, value: String, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(value, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Text(
                label, fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
        }
    }
}

@Composable
private fun WarningCard(text: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Amber.copy(alpha = 0.14f)),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
    ) {
        Row(modifier = Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
            Icon(Icons.Filled.Warning, contentDescription = null, tint = Amber)
            Spacer(Modifier.width(10.dp))
            Text(text, fontSize = 13.sp)
        }
    }
}

@Composable
private fun LogsScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val entries by QueryLogStore.entries(context).collectAsState()
    var query by remember { mutableStateOf("") }
    var notice by remember { mutableStateOf<String?>(null) }
    val filtered = entries.filter {
        query.isBlank() || it.domain.contains(query.trim(), ignoreCase = true)
    }
    val timeFormat = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = query, onValueChange = { query = it },
                label = { Text("Search domains") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true, modifier = Modifier.weight(1f),
            )
            IconButton(onClick = { QueryLogStore.clear(context); notice = "Log cleared." }) {
                Icon(Icons.Filled.Delete, contentDescription = "Clear log")
            }
        }
        notice?.let { Text(it, color = Emerald, modifier = Modifier.padding(top = 8.dp)) }
        Spacer(Modifier.height(8.dp))
        if (filtered.isEmpty()) {
            Text(
                "No DNS queries yet. Connect protection on Home, then browse — " +
                    "blocked and allowed domains will appear here live.",
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
        }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(filtered, key = { it.timestamp.toString() + it.domain }) { entry ->
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                    ),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(entry.domain, fontWeight = FontWeight.SemiBold)
                            Text(
                                timeFormat.format(Date(entry.timestamp)) +
                                    (entry.appName?.let { " · $it" } ?: ""),
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = (if (entry.blocked) Crimson else Emerald).copy(alpha = 0.16f),
                        ) {
                            Text(
                                if (entry.blocked) "Blocked" else "Allowed",
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                color = if (entry.blocked) Crimson else Emerald,
                                fontSize = 12.sp, fontWeight = FontWeight.Bold,
                            )
                        }
                        TextButton(onClick = {
                            scope.launch(Dispatchers.IO) {
                                NativeBlocker.ensureInit(context)
                                val ok = if (entry.blocked) {
                                    NativeBlocker.addAllowlist(entry.domain)
                                } else {
                                    NativeBlocker.addDenylist(entry.domain)
                                }
                                withContext(Dispatchers.Main) {
                                    notice = if (ok) {
                                        if (entry.blocked) {
                                            "${entry.domain} allowlisted."
                                        } else {
                                            "${entry.domain} denylisted."
                                        }
                                    } else {
                                        "Could not update rules (native engine unavailable)."
                                    }
                                }
                            }
                        }) {
                            Text(if (entry.blocked) "Allow" else "Block")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DnsRulesScreen(store: SettingsStore) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var providerId by remember { mutableStateOf(store.dnsProviderId) }
    var customIp by remember { mutableStateOf(store.customDnsIp) }
    var customDoh by remember { mutableStateOf(store.customDohUrl) }
    var testResult by remember { mutableStateOf<String?>(null) }
    var testing by remember { mutableStateOf(false) }
    var updateResult by remember { mutableStateOf<String?>(null) }
    var updating by remember { mutableStateOf(false) }
    var rulesVersion by remember { mutableStateOf(0) }
    var newDomain by remember { mutableStateOf("") }
    var ruleNotice by remember { mutableStateOf<String?>(null) }
    val allowlist = remember(rulesVersion) { NativeBlocker.allowlist(context) }
    val denylist = remember(rulesVersion) { NativeBlocker.denylist(context) }
    val lastUpdate = remember(rulesVersion) { store.lastListUpdate }

    fun changeRule(domain: String, allow: Boolean, add: Boolean) {
        val clean = domain.trim().lowercase().removePrefix("*.").trimEnd('.')
        if (!isValidDomain(clean)) {
            ruleNotice = "Enter a valid domain, e.g. ads.example.com"
            return
        }
        scope.launch(Dispatchers.IO) {
            NativeBlocker.ensureInit(context)
            val ok = when {
                allow && add -> NativeBlocker.addAllowlist(clean)
                allow && !add -> NativeBlocker.removeAllowlist(clean)
                !allow && add -> NativeBlocker.addDenylist(clean)
                else -> NativeBlocker.removeDenylist(clean)
            }
            withContext(Dispatchers.Main) {
                if (ok) {
                    rulesVersion++
                    newDomain = ""
                    ruleNotice = "Rule updated for $clean."
                } else {
                    ruleNotice = "Could not update rule (native engine unavailable)."
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { SectionTitle("Free DNS provider") }
        items(DnsProviders.all, key = { it.id.name }) { provider ->
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier.fillMaxWidth().clickable {
                    providerId = provider.id
                    store.dnsProviderId = provider.id
                },
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = providerId == provider.id,
                        onClick = {
                            providerId = provider.id
                            store.dnsProviderId = provider.id
                        },
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(provider.label, fontWeight = FontWeight.Bold)
                        Text(
                            provider.description, fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                        )
                        if (provider.primary.isNotBlank()) {
                            Text(
                                "${provider.primary} · ${provider.secondary}",
                                fontSize = 12.sp, color = Emerald,
                            )
                        }
                    }
                }
            }
        }
        if (providerId == DnsProviderId.CUSTOM) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = customIp,
                        onValueChange = { customIp = it; store.customDnsIp = it },
                        label = { Text("Custom DNS IP (e.g. NextDNS IPv4)") },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = customDoh,
                        onValueChange = { customDoh = it; store.customDohUrl = it },
                        label = { Text("DNS-over-HTTPS URL (optional)") },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        item {
            Text(
                "Provider changes apply the next time protection connects. " +
                    "Blocking itself is local (adblock-rust); the provider only " +
                    "answers queries that are allowed.",
                fontSize = 13.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
            Spacer(Modifier.height(10.dp))
            Button(
                enabled = !testing,
                onClick = {
                    testing = true
                    testResult = null
                    scope.launch(Dispatchers.IO) {
                        val result = DnsTester.test(
                            context, DnsProviders.byId(providerId), customIp, customDoh,
                        )
                        withContext(Dispatchers.Main) {
                            testing = false
                            testResult = result.message
                        }
                    }
                },
            ) {
                if (testing) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Text("Test DNS")
            }
            testResult?.let { Text(it, modifier = Modifier.padding(top = 8.dp)) }
        }
        item {
            SectionTitle("Filter lists")
            Text(
                if (lastUpdate > 0) {
                    "Last updated: " +
                        SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
                            .format(Date(lastUpdate))
                } else {
                    "Using the bundled starter list. Update to download EasyList, " +
                        "EasyPrivacy, AdGuard DNS, Peter Lowe and StevenBlack (free)."
                },
                fontSize = 13.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
            Spacer(Modifier.height(10.dp))
            Button(
                enabled = !updating,
                onClick = {
                    updating = true
                    updateResult = null
                    FilterListUpdater.update(context) { message ->
                        updating = false
                        updateResult = message
                        rulesVersion++
                    }
                },
            ) {
                Icon(Icons.Filled.Refresh, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (updating) "Updating…" else "Update filter lists")
            }
            updateResult?.let { Text(it, modifier = Modifier.padding(top = 8.dp)) }
        }
        item {
            SectionTitle("Allowlist / denylist")
            OutlinedTextField(
                value = newDomain, onValueChange = { newDomain = it },
                label = { Text("Domain, e.g. ads.example.com") },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(onClick = { changeRule(newDomain, allow = true, add = true) }) {
                    Icon(Icons.Filled.CheckCircle, contentDescription = null)
                    Spacer(Modifier.width(6.dp)); Text("Allow")
                }
                OutlinedButton(onClick = { changeRule(newDomain, allow = false, add = true) }) {
                    Icon(Icons.Filled.Block, contentDescription = null)
                    Spacer(Modifier.width(6.dp)); Text("Block")
                }
            }
            ruleNotice?.let { Text(it, modifier = Modifier.padding(top = 8.dp)) }
        }
        item { SectionTitle("Allowlisted (${allowlist.size})") }
        if (allowlist.isEmpty()) {
            item { EmptyText("Nothing allowlisted yet.") }
        }
        items(allowlist, key = { "allow-$it" }) { domain ->
            RuleRow(domain, Emerald) { changeRule(domain, allow = true, add = false) }
        }
        item { SectionTitle("Denylisted (${denylist.size})") }
        if (denylist.isEmpty()) {
            item { EmptyText("Nothing denylisted yet.") }
        }
        items(denylist, key = { "deny-$it" }) { domain ->
            RuleRow(domain, Crimson) { changeRule(domain, allow = false, add = false) }
        }
    }
}

@Composable
private fun RuleRow(domain: String, color: Color, onRemove: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier.size(10.dp).clip(CircleShape).background(color),
            )
            Spacer(Modifier.width(10.dp))
            Text(domain, modifier = Modifier.weight(1f))
            IconButton(onClick = onRemove) {
                Icon(Icons.Filled.Delete, contentDescription = "Remove $domain")
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    store: SettingsStore,
    themeMode: ThemeMode,
    onThemeChange: (ThemeMode) -> Unit,
) {
    val context = LocalContext.current
    var autoStart by remember { mutableStateOf(store.autoStart) }
    var appQuery by remember { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<InstalledApp>?>(null) }
    var bypass by remember { mutableStateOf(store.bypassPackages()) }
    var showSystem by remember { mutableStateOf(false) }
    val privateDns = remember { PrivateDns.status(context) }
    val batteryOk = remember { BatteryHelper.isIgnoring(context) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) { InstalledApps.load(context) }
    }
    val visibleApps = (apps ?: emptyList()).filter {
        (showSystem || !it.system) &&
            (appQuery.isBlank() ||
                it.name.contains(appQuery.trim(), ignoreCase = true) ||
                it.packageName.contains(appQuery.trim(), ignoreCase = true))
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { SectionTitle("Protection") }
        item {
            SwitchRow(
                title = "Auto-start on boot",
                subtitle = "Restart protection after reboot if it was on and VPN " +
                    "permission is still granted.",
                checked = autoStart,
            ) {
                autoStart = it
                store.autoStart = it
            }
        }
        item {
            if (privateDns.contains("enabled", ignoreCase = true)) {
                WarningCard(privateDns)
            } else {
                InfoCard(privateDns)
            }
            InfoCard(
                if (batteryOk) {
                    "Battery optimisation is already disabled for this app, so " +
                        "Android should not kill protection in the background."
                } else {
                    "Battery optimisation may stop protection in the background. " +
                        "Tap below to exempt Free Ad Blocker."
                },
            )
            if (!batteryOk) {
                Button(onClick = {
                    try {
                        context.startActivity(BatteryHelper.requestIntent(context))
                    } catch (e: Exception) {
                        // Some OEM builds hide this settings screen; nothing
                        // else the app can do, and protection still works.
                    }
                }) { Text("Disable battery optimisation") }
            }
        }
        item { SectionTitle("Theme") }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ThemeMode.values().forEach { mode ->
                    if (mode == themeMode) {
                        Button(onClick = { onThemeChange(mode) }) {
                            Text(mode.name.lowercase().replaceFirstChar { it.uppercase() })
                        }
                    } else {
                        OutlinedButton(onClick = { onThemeChange(mode) }) {
                            Text(mode.name.lowercase().replaceFirstChar { it.uppercase() })
                        }
                    }
                }
            }
        }
        item {
            SectionTitle("Per-app bypass")
            Text(
                "Bypassed apps skip the DNS filter entirely (banking apps, games, " +
                    "other VPNs). Changes apply the next time protection connects.",
                fontSize = 13.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
            )
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = appQuery, onValueChange = { appQuery = it },
                label = { Text("Search apps") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true, modifier = Modifier.fillMaxWidth(),
            )
            SwitchRow(
                title = "Show system apps",
                subtitle = "Include pre-installed system apps in the list.",
                checked = showSystem,
            ) { showSystem = it }
            if (apps == null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Loading installed apps…")
                }
            }
        }
        items(visibleApps, key = { it.packageName }) { app ->
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                ),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(app.name, fontWeight = FontWeight.SemiBold)
                        Text(
                            app.packageName, fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                        )
                    }
                    Switch(
                        checked = app.packageName in bypass,
                        onCheckedChange = { checked ->
                            store.setBypass(app.packageName, checked)
                            bypass = store.bypassPackages()
                        },
                    )
                }
            }
        }
        item {
            SectionTitle("About")
            InfoCard(
                "Free Ad Blocker 1.0.0 — local DNS ad/tracker blocking with " +
                    "Brave's open-source adblock-rust engine (MPL-2.0) and free " +
                    "DNS providers. No account, no paid API, no analytics, no " +
                    "tracking. Only DNS traffic enters the local VPN tunnel; " +
                    "your normal app traffic is never routed through it.",
            )
            InfoCard(
                "Honest limit: ads served from the same domain as the content " +
                    "(first-party ads) and apps using their own encrypted DNS " +
                    "cannot be blocked at the DNS layer on an unrooted phone.",
            )
        }
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, fontSize = 18.sp, fontWeight = FontWeight.Bold)
}

@Composable
private fun EmptyText(text: String) {
    Text(
        text, fontSize = 13.sp,
        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
    )
}

@Composable
private fun InfoCard(text: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
    ) {
        Text(text, modifier = Modifier.padding(14.dp), fontSize = 13.sp)
    }
}

@Composable
private fun SwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, fontWeight = FontWeight.SemiBold)
                Text(
                    subtitle, fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f),
                )
            }
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
    }
}

private fun isValidDomain(domain: String): Boolean {
    if (domain.isBlank() || domain.length > 253 || !domain.contains('.')) return false
    return domain.split('.').all { label ->
        label.isNotEmpty() && label.length <= 63 &&
            !label.startsWith('-') && !label.endsWith('-') &&
            label.all { it.isLetterOrDigit() || it == '-' }
    }
}

private fun formatDuration(ms: Long): String {
    val totalSeconds = ms / 1000
    val hours = totalSeconds / 3600
    val minutes = (totalSeconds % 3600) / 60
    val seconds = totalSeconds % 60
    return if (hours > 0) {
        "%d:%02d:%02d".format(hours, minutes, seconds)
    } else {
        "%02d:%02d".format(minutes, seconds)
    }
}
