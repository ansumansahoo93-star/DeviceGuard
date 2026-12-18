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

/** Instant, high-priority alerts with a one-tap action. Text is hidden on the lock screen. */
object Alerts {
    const val CHANNEL_ALERTS = "live_alerts"
    const val CHANNEL_STATUS = "live_status"

    fun ensureChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(CHANNEL_ALERTS, "Live threat alerts", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CHANNEL_STATUS, "Live protection status", NotificationManager.IMPORTANCE_MIN))
    }

    fun canNotify(ctx: Context) = Build.VERSION.SDK_INT < 33 ||
        ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun alert(ctx: Context, id: Int, title: String, text: String, actionLabel: String? = null, action: Intent? = null) {
        if (!canNotify(ctx)) return
        ensureChannels(ctx)
        val open = PendingIntent.getActivity(
            ctx, id, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val b = NotificationCompat.Builder(ctx, CHANNEL_ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(open)
            .setAutoCancel(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(
                NotificationCompat.Builder(ctx, CHANNEL_ALERTS)
                    .setSmallIcon(android.R.drawable.stat_sys_warning)
                    .setContentTitle("Device Guard: security alert").build()
            )
        if (actionLabel != null && action != null) {
            val pi = PendingIntent.getActivity(
                ctx, id + 1, action.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            b.addAction(0, actionLabel, pi)
        }
        ctx.getSystemService(NotificationManager::class.java)?.notify(id, b.build())
    }
}
