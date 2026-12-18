package com.ansuman.deviceguard.monitor

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import com.ansuman.deviceguard.MainActivity
import com.ansuman.deviceguard.scan.ScanResult
import com.ansuman.deviceguard.scan.Severity
import com.ansuman.deviceguard.store.AcceptedRisks

/** Alerts only on HIGH findings that weren't there last time. Content is hidden on the lock screen. */
object Notifier {
    private const val CHANNEL = "security_alerts"
    private const val K_SEEN = "seen_high"

    /** Record what the user has already seen in the app, so the background job doesn't repeat it. */
    fun remember(ctx: Context, result: ScanResult) {
        val keys = result.findings.filter { it.severity == Severity.HIGH }.map { it.key }.toSet()
        ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE).edit().putStringSet(K_SEEN, keys).apply()
    }

    fun notifyNew(ctx: Context, result: ScanResult) {
        val prefs = ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE)
        val seen = prefs.getStringSet(K_SEEN, emptySet()).orEmpty()
        val accepted = AcceptedRisks.load(ctx)
        val fresh = result.findings.filter { it.severity == Severity.HIGH && it.key !in seen && it.key !in accepted }
        remember(ctx, result)
        if (fresh.isEmpty()) return
        if (Build.VERSION.SDK_INT >= 33 &&
            ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return

        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Security alerts", NotificationManager.IMPORTANCE_HIGH))
        val open = PendingIntent.getActivity(
            ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val text = if (fresh.size == 1) fresh[0].title + (fresh[0].appLabel?.let { " — $it" } ?: "")
        else "${fresh.size} new high-risk findings"
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Device Guard alert")
            .setContentText(text)
            .setContentIntent(open)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(
                NotificationCompat.Builder(ctx, CHANNEL)
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setContentTitle("Device Guard: new security alert").build()
            )
            .build()
        nm.notify(1, n)
    }
}
