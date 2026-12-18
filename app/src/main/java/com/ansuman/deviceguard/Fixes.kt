package com.ansuman.deviceguard

import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.ansuman.deviceguard.scan.Category
import com.ansuman.deviceguard.scan.Finding
import com.ansuman.deviceguard.scan.Severity

/** One-tap remedies: each finding maps to the exact system screen (or uninstall dialog) that fixes it. */
object Fixes {
    fun uninstall(pkg: String) = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))

    fun forFinding(f: Finding): Pair<String, Intent>? {
        val pkg = f.packageName
        return when {
            f.title == "Allowed to install other apps" && pkg != null ->
                "Revoke" to Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$pkg"))
            f.title == "Can draw over other apps" && pkg != null ->
                "Revoke" to Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$pkg"))
            f.title == "Can read all your files" && pkg != null && android.os.Build.VERSION.SDK_INT >= 30 ->
                "Revoke" to Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$pkg"))
            f.title == "Accessibility service enabled" -> "Turn off" to Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
            f.title == "Reads all notifications" -> "Turn off" to Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
            f.title == "Device administrator" -> "Remove" to Intent(Settings.ACTION_SECURITY_SETTINGS)
            f.title == "USB debugging is on" || f.title == "Developer options enabled" ->
                "Turn off" to Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
            f.title == "No secure screen lock" -> "Set lock" to Intent(DevicePolicyManager.ACTION_SET_NEW_PASSWORD)
            f.title.startsWith("User-installed CA certificate") -> "Review" to Intent(Settings.ACTION_SECURITY_SETTINGS)
            f.title.startsWith("Phishing-site blocking") -> "Fix DNS" to Intent(Settings.ACTION_WIRELESS_SETTINGS)
            pkg != null && f.severity <= Severity.MEDIUM &&
                (f.category == Category.THREATS || f.category == Category.INSTALLS) -> "Uninstall" to uninstall(pkg)
            else -> null
        }
    }
}
