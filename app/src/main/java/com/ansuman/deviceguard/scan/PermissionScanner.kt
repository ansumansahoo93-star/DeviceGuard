package com.ansuman.deviceguard.scan

import android.Manifest
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.provider.Telephony
import androidx.core.app.NotificationManagerCompat

/**
 * Flags user-installed apps holding sensitive runtime permissions, and — more importantly —
 * the "special access" grants that banking trojans actually abuse: accessibility services,
 * device admin, notification listeners, screen overlays and the ability to install other apps.
 */
data class PermissionReport(val findings: List<Finding>, val access: Map<String, Set<Access>>)

object PermissionScanner {

    private val SMS = mapOf(
        Manifest.permission.READ_SMS to "read SMS",
        Manifest.permission.RECEIVE_SMS to "receive SMS",
        Manifest.permission.SEND_SMS to "send SMS",
        Manifest.permission.RECEIVE_MMS to "receive MMS",
    )
    private val CALLS = mapOf(
        Manifest.permission.READ_CALL_LOG to "call log",
        Manifest.permission.CALL_PHONE to "place calls",
        Manifest.permission.ANSWER_PHONE_CALLS to "answer calls",
        "android.permission.PROCESS_OUTGOING_CALLS" to "redirect outgoing calls",
    )
    private val SURVEILLANCE = mapOf(
        Manifest.permission.RECORD_AUDIO to "microphone",
        Manifest.permission.CAMERA to "camera",
        Manifest.permission.ACCESS_FINE_LOCATION to "precise location",
        Manifest.permission.ACCESS_BACKGROUND_LOCATION to "background location",
        Manifest.permission.READ_CONTACTS to "contacts",
        Manifest.permission.BODY_SENSORS to "body sensors",
        "android.permission.READ_MEDIA_IMAGES" to "photos",
        "android.permission.READ_MEDIA_VIDEO" to "videos",
        "android.permission.READ_EXTERNAL_STORAGE" to "storage",
    )

    private const val OP_OVERLAY = "android:system_alert_window"
    private const val OP_INSTALL = "android:request_install_packages"
    private const val OP_ALL_FILES = "android:manage_external_storage"

    fun scan(ctx: Context, apps: List<AppInfo>): PermissionReport {
        val out = mutableListOf<Finding>()
        val access = HashMap<String, MutableSet<Access>>()
        fun grant(a: AppInfo, x: Access) { access.getOrPut(a.pkg) { HashSet() } += x }
        val byPkg = apps.associateBy { it.pkg }
        val user = apps.filter { !it.isSystem && it.pkg != ctx.packageName }
        val defaultSms = runCatching { Telephony.Sms.getDefaultSmsPackage(ctx) }.getOrNull()

        fun add(sev: Severity, a: AppInfo, title: String, detail: String) =
            out.add(Finding(Category.PERMISSIONS, sev, title, detail, a.pkg, a.label))

        // 1. Runtime permissions
        for (a in user) {
            val g = a.grantedDangerous
            val sms = SMS.filterKeys { it in g }.values
            val calls = CALLS.filterKeys { it in g }.values
            val surv = SURVEILLANCE.filterKeys { it in g }.values
            val all = sms + calls + surv
            if (all.isEmpty()) continue
            val sev = when {
                sms.isNotEmpty() && a.pkg != defaultSms -> Severity.HIGH
                calls.isNotEmpty() && surv.isNotEmpty() -> Severity.MEDIUM
                surv.size >= 3 -> Severity.MEDIUM
                else -> Severity.LOW
            }
            val why = if (sev == Severity.HIGH)
                " SMS access lets an app read one-time passwords; only your default SMS app should have it." else ""
            add(sev, a, "Sensitive permissions granted", "Granted: ${all.joinToString()}.$why")
        }

        // 2. Accessibility services — the #1 abuse vector for Android banking malware
        val acc = Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).orEmpty()
        acc.split(':').mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()
            .mapNotNull { byPkg[it] }.filter { !it.isSystem }
            .forEach {
                grant(it, Access.ACCESSIBILITY)
                add(Severity.HIGH, it, "Accessibility service enabled",
                    "Can read everything on screen, capture what you type and tap buttons for you. " +
                        "Keep this only for apps you fully trust (e.g. a password manager or screen reader).")
            }

        // 3. Device administrators — can lock/wipe the phone and resist uninstall
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        dpm?.activeAdmins.orEmpty().mapNotNull { byPkg[it.packageName] }.filter { !it.isSystem }
            .forEach {
                grant(it, Access.DEVICE_ADMIN)
                add(Severity.HIGH, it, "Device administrator",
                    "Can lock or wipe the phone and blocks normal uninstall. Remove under Settings → Security → Device admin apps.")
            }

        // 4. Notification listeners — can read OTPs that arrive as notifications
        NotificationManagerCompat.getEnabledListenerPackages(ctx).mapNotNull { byPkg[it] }.filter { !it.isSystem }
            .forEach {
                grant(it, Access.NOTIFICATION_LISTENER)
                add(Severity.MEDIUM, it, "Reads all notifications",
                    "Sees every notification, including bank OTPs and message previews.")
            }

        // 5. Overlay + install-other-apps (checked via AppOps; silently skipped where the OEM blocks it)
        for (a in user) {
            if (Manifest.permission.SYSTEM_ALERT_WINDOW in a.requested && opAllowed(ctx, OP_OVERLAY, a)) {
                grant(a, Access.OVERLAY)
                add(Severity.MEDIUM, a, "Can draw over other apps",
                    "Overlays are used to put fake login screens on top of real banking apps.")
            }
            if (Manifest.permission.REQUEST_INSTALL_PACKAGES in a.requested && opAllowed(ctx, OP_INSTALL, a)) {
                grant(a, Access.INSTALL_PACKAGES)
                add(Severity.MEDIUM, a, "Allowed to install other apps",
                    "This is how 'dropper' malware pulls in a second, more dangerous app. Revoke unless it's a file manager or store you trust.")
            }
            if ("android.permission.MANAGE_EXTERNAL_STORAGE" in a.requested && opAllowed(ctx, OP_ALL_FILES, a)) {
                grant(a, Access.ALL_FILES)
                add(Severity.MEDIUM, a, "Can read all your files",
                    "\"All files access\": every photo, video, document and download on the phone. Only file managers and backup apps should have this.")
            }
        }
        return PermissionReport(out, access)
    }

    private fun opAllowed(ctx: Context, op: String, a: AppInfo): Boolean {
        val aom = ctx.getSystemService(AppOpsManager::class.java) ?: return false
        return try {
            val mode = if (Build.VERSION.SDK_INT >= 29) aom.unsafeCheckOpNoThrow(op, a.uid, a.pkg)
            else @Suppress("DEPRECATION") aom.checkOpNoThrow(op, a.uid, a.pkg)
            mode == AppOpsManager.MODE_ALLOWED
        } catch (e: Exception) {
            false
        }
    }
}
