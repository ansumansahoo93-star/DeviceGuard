package com.ansuman.deviceguard.scan

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import java.io.File
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Device-level tamper and hardening checks: root, unlocked bootloader, hooking frameworks,
 * USB debugging, screen lock, encryption and patch age.
 *
 * Honest limit: a well-hidden root (Magisk DenyList, Shamiko, KernelSU) can defeat every
 * on-device check. Only hardware-backed attestation verified on a server can prove a clean
 * device. The AttestationScanner adds a hardware cross-check that catches many hiding tools.
 */
object TamperScanner {

    private val SU_PATHS = listOf(
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/sbin/su", "/vendor/bin/su", "/data/local/su", "/data/local/bin/su",
        "/data/local/xbin/su", "/system/app/Superuser.apk", "/data/adb/magisk",
    )
    private val ROOT_PKGS = setOf(
        "com.topjohnwu.magisk", "io.github.huskydg.magisk", "me.weishu.kernelsu",
        "eu.chainfire.supersu", "com.koushikdutta.superuser", "com.noshufou.android.su",
        "com.kingroot.kinguser", "com.kingo.root",
    )
    private val HOOK_PKGS = setOf(
        "de.robv.android.xposed.installer", "org.lsposed.manager", "io.va.exposed",
        "org.meowcat.edxposed.manager", "com.saurik.substrate",
    )

    fun scan(ctx: Context, apps: List<AppInfo>, props: Map<String, String>): List<Finding> {
        fun prop(key: String) = props[key].orEmpty()
        val out = mutableListOf<Finding>()
        fun add(sev: Severity, title: String, detail: String) =
            out.add(Finding(Category.TAMPER, sev, title, detail))
        val installed = apps.map { it.pkg }.toSet()

        // --- Root ---
        val suHits = SU_PATHS.filter { runCatching { File(it).exists() }.getOrDefault(false) }
        if (suHits.isNotEmpty()) add(Severity.HIGH, "Root files present", suHits.joinToString())
        val rootApps = ROOT_PKGS intersect installed
        if (rootApps.isNotEmpty()) add(Severity.HIGH, "Root manager installed", rootApps.joinToString())
        if (Build.TAGS?.contains("test-keys") == true) {
            add(Severity.HIGH, "Firmware signed with test keys", "This is a custom or unofficial system image.")
        }

        // --- Boot chain ---
        val boot = prop("ro.boot.verifiedbootstate")
        when (boot) {
            "orange" -> add(Severity.HIGH, "Bootloader unlocked",
                "Verified boot is off. Anyone with the phone in hand can flash a modified system.")
            "yellow" -> add(Severity.MEDIUM, "Custom verified-boot key", "Booting with a user-installed key.")
            "red" -> add(Severity.HIGH, "Verified boot failed", "The system image did not pass verification.")
        }
        if (boot != "orange" && prop("ro.boot.flash.locked") == "0") {
            add(Severity.HIGH, "Bootloader unlocked", "ro.boot.flash.locked=0")
        }
        if (prop("ro.debuggable") == "1") add(Severity.HIGH, "System image is debuggable", "ro.debuggable=1 (engineering/userdebug build).")
        if (prop("ro.secure") == "0") add(Severity.HIGH, "System runs ADB as root", "ro.secure=0")

        // --- Hooking / instrumentation ---
        val hookApps = HOOK_PKGS intersect installed
        if (hookApps.isNotEmpty()) add(Severity.HIGH, "Hooking framework installed", hookApps.joinToString())
        val xposedLoaded = runCatching { Class.forName("de.robv.android.xposed.XposedBridge"); true }.getOrDefault(false)
        if (xposedLoaded) add(Severity.HIGH, "Xposed hooks active in this app", "Another module may be altering what this app sees.")
        val maps = runCatching { File("/proc/self/maps").readText() }.getOrDefault("")
        if (maps.contains("frida", ignoreCase = true) || maps.contains("gadget", ignoreCase = true)) {
            add(Severity.HIGH, "Instrumentation injected into this app", "Frida-style library found in process memory.")
        }

        // --- Developer settings ---
        val cr = ctx.contentResolver
        if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1) {
            add(Severity.MEDIUM, "USB debugging is on",
                "With your phone unlocked, a connected computer can install or pull apps. Turn off when not developing.")
        }
        if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1) {
            add(Severity.LOW, "Developer options enabled", "Not dangerous by itself, but widens the attack surface.")
        }

        // --- Lock & encryption ---
        val km = ctx.getSystemService(KeyguardManager::class.java)
        if (km != null && !km.isDeviceSecure) {
            add(Severity.HIGH, "No secure screen lock", "Set a PIN, password or pattern. Without it, storage encryption protects nothing.")
        }
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        when (dpm?.storageEncryptionStatus) {
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER, null -> Unit
            DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY ->
                add(Severity.MEDIUM, "Encrypted with default key", "Storage is encrypted but not tied to your lock-screen secret.")
            else -> add(Severity.HIGH, "Storage not encrypted", "Data can be read directly off the chip.")
        }

        // --- Patch level ---
        runCatching {
            val days = ChronoUnit.DAYS.between(LocalDate.parse(Build.VERSION.SECURITY_PATCH), LocalDate.now())
            when {
                days > 180 -> add(Severity.HIGH, "Security patch is $days days old", "Patch ${Build.VERSION.SECURITY_PATCH}. Check for a system update; if none, the phone may be out of support.")
                days > 90 -> add(Severity.MEDIUM, "Security patch is $days days old", "Patch ${Build.VERSION.SECURITY_PATCH}. Check for a system update.")
            }
        }
        return out
    }
}
