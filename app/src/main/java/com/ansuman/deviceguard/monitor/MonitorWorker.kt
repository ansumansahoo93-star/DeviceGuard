package com.ansuman.deviceguard.monitor

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.ansuman.deviceguard.scan.Scanner
import com.ansuman.deviceguard.store.SecureStore
import java.util.concurrent.TimeUnit

/** Background check every 6 hours; does real work only when something changed. Runs fully offline. */
class MonitorWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {

    override suspend fun doWork(): Result {
        val tracker = ChangeTracker(applicationContext)
        if (!tracker.shouldScan()) return Result.success()
        return try {
            val result = Scanner.run(applicationContext, SecureStore(applicationContext))
            tracker.markScanned()
            Notifier.notifyNew(applicationContext, result)
            Result.success()
        } catch (e: Exception) {
            Result.retry()
        }
    }

    companion object {
        private const val NAME = "device_guard_monitor"
        private const val K_ENABLED = "monitor_enabled"

        fun isEnabled(ctx: Context) =
            ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE).getBoolean(K_ENABLED, false)

        fun setEnabled(ctx: Context, on: Boolean) {
            ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE).edit().putBoolean(K_ENABLED, on).apply()
            val wm = WorkManager.getInstance(ctx)
            if (on) {
                val req = PeriodicWorkRequestBuilder<MonitorWorker>(6, TimeUnit.HOURS)
                    .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build())
                    .build()
                wm.enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.KEEP, req)
            } else {
                wm.cancelUniqueWork(NAME)
            }
        }
    }
}
