package com.baig.freeadblocker

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import com.baig.freeadblocker.ui.FreeAdBlockerApp

class MainActivity : ComponentActivity() {

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                startProtection()
            } else {
                VpnController.update {
                    it.copy(
                        status = VpnStatus.ERROR,
                        message = "VPN permission was not granted, so protection cannot start.",
                    )
                }
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // Protection works without notifications; the foreground
            // notification is simply hidden if the user declines.
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Thread({ NativeBlocker.ensureInit(this) }, "blocker-init").apply {
            isDaemon = true
            start()
        }
        // Ask once per process creation from a fresh launch, not on
        // every rotation/recreate after the user has declined.
        if (savedInstanceState == null &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            FreeAdBlockerApp(
                onConnect = { connect() },
                onDisconnect = { BlockerVpnServiceActions.stop(this) },
            )
        }
    }

    private fun connect() {
        val consentIntent = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            reportStartFailure(e)
            return
        }
        if (consentIntent != null) {
            try {
                vpnConsentLauncher.launch(consentIntent)
            } catch (e: Exception) {
                // OEM builds have been seen to throw here when the
                // system VPN consent activity is unavailable.
                reportStartFailure(e)
            }
        } else {
            startProtection()
        }
    }

    private fun startProtection() {
        try {
            BlockerVpnServiceActions.start(this)
        } catch (e: Exception) {
            reportStartFailure(e)
        }
    }

    private fun reportStartFailure(e: Exception) {
        VpnController.update {
            it.copy(
                status = VpnStatus.ERROR,
                message = "Could not start protection: ${e.message ?: e.javaClass.simpleName}",
            )
        }
    }
}
