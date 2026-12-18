package com.ansuman.deviceguard.monitor

import android.content.Context
import android.provider.Settings

/**
 * Makes background checks nearly free: Android keeps a sequence number of package changes,
 * so we ask "has anything been installed, updated or removed since last time?" and only run
 * the full scan when the answer is yes, after a reboot, or once a day (to catch setting changes).
 */
class ChangeTracker(ctx: Context) {
    private val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val pm = ctx.packageManager
    private val cr = ctx.contentResolver

    private fun bootCount() = Settings.Global.getInt(cr, Settings.Global.BOOT_COUNT, -1)

    fun shouldScan(): Boolean {
        if (System.currentTimeMillis() - prefs.getLong(K_LAST_FULL, 0) > DAY_MS) return true
        if (bootCount() != prefs.getInt(K_BOOT, Int.MIN_VALUE)) return true
        val changed = pm.getChangedPackages(prefs.getInt(K_SEQ, 0)) ?: return false
        return changed.packageNames.isNotEmpty()
    }

    fun markScanned() {
        val seq = pm.getChangedPackages(0)?.sequenceNumber ?: prefs.getInt(K_SEQ, 0)
        prefs.edit()
            .putLong(K_LAST_FULL, System.currentTimeMillis())
            .putInt(K_BOOT, bootCount())
            .putInt(K_SEQ, seq)
            .apply()
    }

    companion object {
        const val PREFS = "monitor"
        private const val K_LAST_FULL = "last_full"
        private const val K_BOOT = "boot_count"
        private const val K_SEQ = "pkg_seq"
        private const val DAY_MS = 24L * 60 * 60 * 1000
    }
}
