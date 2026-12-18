package com.ansuman.deviceguard.monitor

import android.app.Service
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.security.KeyChain
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.ansuman.deviceguard.Fixes
import com.ansuman.deviceguard.scan.*
import com.ansuman.deviceguard.store.BlocklistStore
import com.ansuman.deviceguard.store.Baseline
import com.ansuman.deviceguard.store.SecureStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.security.KeyStore

/**
 * Live protection: reacts within seconds to the moments an attack actually happens —
 *  - an app is installed or replaced  → checked instantly; risky ones get an "Uninstall" alert
 *  - an app is given accessibility or notification access (how banking trojans steal OTPs)
 *  - USB debugging is switched on
 *  - a certificate is added that could intercept HTTPS
 *
 * Android does not let a normal app *block* another app, so the defence is: catch it at once,
 * before it has been opened or given permissions, and remove it in one tap.
 */
class GuardService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val handler = Handler(Looper.getMainLooper())
    private var knownAccessibility = emptySet<String>()
    private var knownListeners = emptySet<String>()
    private var knownUserCAs = 0

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val pkg = i.data?.schemeSpecificPart ?: return
            if (pkg == packageName) return
            checkNewPackage(pkg, replaced = i.action == Intent.ACTION_PACKAGE_REPLACED)
        }
    }
    private val trustReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) { scope.launch { checkCertificates() } }
    }
    private val accessibilityObserver = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) { scope.launch { checkAccessibility() } }
    }
    private val listenerObserver = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) { scope.launch { checkListeners() } }
    }
    private val adbObserver = object : ContentObserver(handler) {
        override fun onChange(selfChange: Boolean) {
            if (Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1) {
                Alerts.alert(this@GuardService, 4100, "USB debugging was just turned on",
                    "If you didn't do this, turn it off now: a connected computer could install apps or copy data.",
                    "Turn off", Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        Alerts.ensureChannels(this)
        val status = NotificationCompat.Builder(this, Alerts.CHANNEL_STATUS)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Live protection is on")
            .setContentText("Watching for new apps, accessibility grants and certificate changes.")
            .setOngoing(true)
            .build()
        ServiceCompat.startForeground(
            this, 4000, status,
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0,
        )

        knownAccessibility = accessibilityPackages()
        knownListeners = NotificationManagerCompat.getEnabledListenerPackages(this).toSet()
        knownUserCAs = userCaCount()

        ContextCompat.registerReceiver(this, packageReceiver, IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }, ContextCompat.RECEIVER_EXPORTED)
        ContextCompat.registerReceiver(this, trustReceiver, IntentFilter(KeyChain.ACTION_TRUST_STORE_CHANGED), ContextCompat.RECEIVER_EXPORTED)
        contentResolver.registerContentObserver(Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES), false, accessibilityObserver)
        contentResolver.registerContentObserver(Settings.Secure.getUriFor("enabled_notification_listeners"), false, listenerObserver)
        contentResolver.registerContentObserver(Settings.Global.getUriFor(Settings.Global.ADB_ENABLED), false, adbObserver)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int = START_STICKY

    override fun onDestroy() {
        runCatching { unregisterReceiver(packageReceiver) }
        runCatching { unregisterReceiver(trustReceiver) }
        contentResolver.unregisterContentObserver(accessibilityObserver)
        contentResolver.unregisterContentObserver(listenerObserver)
        contentResolver.unregisterContentObserver(adbObserver)
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    // --- Checks -----------------------------------------------------------------------------

    private fun checkNewPackage(pkg: String, replaced: Boolean) = scope.launch {
        val apps = AppInventory.load(this@GuardService)
        val a = apps.firstOrNull { it.pkg == pkg } ?: return@launch
        if (a.isSystem) return@launch

        val perm = PermissionScanner.scan(this@GuardService, apps)
        val sideloaded = a.installer !in InstallScanner.TRUSTED_STORES
        val signals = AppSignals(a.pkg, a.label, sideloaded, recent = true, hasLauncher = a.hasLauncher,
            granted = a.grantedDangerous, access = perm.access[a.pkg].orEmpty())
        val findings = ThreatRules.evaluateOne(signals) +
            ApkHashScanner.scan(this@GuardService, listOf(a), BlocklistStore.load(this@GuardService))
                .filter { it.severity == Severity.HIGH }

        // A replaced app signed by a different key than the one you trusted = swapped for a fake.
        val keySwapped = replaced && runCatching {
            SecureStore(this@GuardService).load()?.let(Baseline::fromJson)?.apps?.get(pkg)?.certs
        }.getOrNull()?.let { it.isNotEmpty() && it != a.certSha256 } == true

        val id = 4200 + (pkg.hashCode() and 0x7FF) * 2
        when {
            keySwapped -> Alerts.alert(this@GuardService, id, "${a.label} was replaced by a different developer",
                "Same name, different signing key from the one you trusted. Uninstall it and reinstall from the Play Store.",
                "Uninstall", Fixes.uninstall(pkg))
            findings.any { it.severity == Severity.HIGH } -> Alerts.alert(this@GuardService, id, "Dangerous app installed: ${a.label}",
                findings.first { it.severity == Severity.HIGH }.let { "${it.title}. ${it.detail}" },
                "Uninstall", Fixes.uninstall(pkg))
            sideloaded && !replaced -> Alerts.alert(this@GuardService, id, "App installed outside the Play Store: ${a.label}",
                "Source: ${InstallScanner.describeSource(a.installer)}. Don't open it or give it any permission unless you know exactly where it came from.",
                "Uninstall", Fixes.uninstall(pkg))
        }
    }

    private fun accessibilityPackages(): Set<String> =
        Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
            .split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()

    private fun labelOf(pkg: String) = runCatching {
        packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
    }.getOrDefault(pkg)

    private fun isSystem(pkg: String) = runCatching {
        (packageManager.getApplicationInfo(pkg, 0).flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
    }.getOrDefault(false)

    private fun checkAccessibility() {
        val now = accessibilityPackages()
        (now - knownAccessibility).filterNot(::isSystem).forEach { pkg ->
            Alerts.alert(this, 4300 + (pkg.hashCode() and 0x7FF), "${labelOf(pkg)} just got control of your screen",
                "It can now read everything on screen, see what you type and tap buttons. This is the #1 trick of banking malware. " +
                    "If you didn't just turn this on yourself for a reason you trust, turn it off now.",
                "Turn off", Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        knownAccessibility = now
    }

    private fun checkListeners() {
        val now = NotificationManagerCompat.getEnabledListenerPackages(this).toSet()
        (now - knownListeners).filterNot(::isSystem).forEach { pkg ->
            Alerts.alert(this, 5300 + (pkg.hashCode() and 0x7FF), "${labelOf(pkg)} can now read your notifications",
                "That includes bank OTPs. If you didn't mean to allow this, turn it off now.",
                "Turn off", Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }
        knownListeners = now
    }

    private fun userCaCount(): Int = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        ks.aliases().toList().count { it.startsWith("user:") }
    }.getOrDefault(0)

    private fun checkCertificates() {
        val now = userCaCount()
        if (now > knownUserCAs) {
            Alerts.alert(this, 6100, "A security certificate was just added",
                "Whoever controls it may be able to read your HTTPS traffic. If you didn't add it for work, remove it.",
                "Review", Intent(Settings.ACTION_SECURITY_SETTINGS))
        }
        knownUserCAs = now
    }

    companion object {
        private const val K_ON = "live_guard_on"

        fun isEnabled(ctx: Context) = ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE).getBoolean(K_ON, false)

        fun setEnabled(ctx: Context, on: Boolean) {
            ctx.getSharedPreferences(ChangeTracker.PREFS, Context.MODE_PRIVATE).edit().putBoolean(K_ON, on).apply()
            val i = Intent(ctx, GuardService::class.java)
            if (on) ContextCompat.startForegroundService(ctx, i) else ctx.stopService(i)
        }
    }
}
