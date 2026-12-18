package com.ansuman.deviceguard.monitor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

/** Restarts live protection after the phone reboots or the app is updated. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (GuardService.isEnabled(ctx)) {
            runCatching { ContextCompat.startForegroundService(ctx, Intent(ctx, GuardService::class.java)) }
        }
    }
}
