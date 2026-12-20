package com.projectghostshield.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * Restarts blocking after reboot — but only if the user left it on
 * (Store.wasBlocking) and VPN consent is still granted. If consent
 * was revoked, prepare() returns an intent we cannot launch from the
 * background, so we leave blocking off and record why; the user
 * re-enables it in the app. Android's Always-on VPN setting (Settings
 * → Network → VPN → GhostShield → Always-on) is the stronger option
 * and is explained in-app.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        // BOOT_COMPLETED: restart after reboot. MY_PACKAGE_REPLACED:
        // an app update kills the VPN service; without this, blocking
        // would silently stay off until the user next opens the app.
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED &&
            intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }
        val store = Store(context)
        if (!store.wasBlocking) return
        // Automated recovery: safe mode (crash loop) stays off
        // across reboots until the user re-enables in the app.
        if (store.safeMode && store.automatedRecoveryEnabled) return
        if (VpnService.prepare(context) != null) {
            store.wasBlocking = false
            store.lastStatusNote =
                "Blocking did not restart after reboot because VPN " +
                    "permission needs to be granted again in the app."
            return
        }
        GhostShieldVpnService.start(context)
    }
}
