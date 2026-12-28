package com.baig.freeadblocker

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * Restarts protection after reboot when the user enabled auto-start and
 * protection was on before shutdown. If VPN consent was revoked in the
 * meantime, VpnService.prepare() returns an intent and we cannot start
 * silently — the user must open the app and tap Connect once.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED &&
            intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        val store = SettingsStore(context)
        if (!store.autoStart || !store.wasConnected) return
        // Consent revoked (or another VPN is now the authorised one):
        // prepare() hands back a consent intent we cannot show from a
        // receiver, so stay off until the user opens the app.
        val consentNeeded = try {
            VpnService.prepare(context) != null
        } catch (e: Exception) {
            true
        }
        if (consentNeeded) return
        try {
            BlockerVpnServiceActions.start(context)
        } catch (e: IllegalStateException) {
            // Android 12+ foreground-service background-start
            // restrictions can refuse an FGS start from BOOT_COMPLETED
            // (ForegroundServiceStartNotAllowedException). Crashing the
            // receiver helps nobody; protection stays off and the user
            // can start it from the app (wasConnected remains set).
        } catch (e: SecurityException) {
            // Same reasoning: never crash on boot.
        }
    }
}
