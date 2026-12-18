package com.ansuman.deviceguard.scan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.provider.Settings
import com.ansuman.deviceguard.store.Baseline

/**
 * Compares the phone against a trusted baseline you approved earlier, checks this app's own
 * signature, and flags apps whose private data can be copied out through USB backup.
 */
object IntegrityScanner {

    fun scan(ctx: Context, apps: List<AppInfo>, baseline: Baseline?, baselineCorrupt: Boolean): List<Finding> {
        val out = mutableListOf<Finding>()
        fun add(sev: Severity, title: String, detail: String, a: AppInfo? = null, pkg: String? = a?.pkg, label: String? = a?.label) =
            out.add(Finding(Category.INTEGRITY, sev, title, detail, pkg, label))

        if (baselineCorrupt) {
            add(Severity.HIGH, "Stored baseline failed its integrity check",
                "The encrypted baseline file was modified or its key was lost. Restore from your backup or set a new baseline.")
        }

        val user = apps.filter { !it.isSystem }.associateBy { it.pkg }
        val self = apps.firstOrNull { it.pkg == ctx.packageName }

        if (baseline == null) {
            if (!baselineCorrupt) add(Severity.INFO, "No baseline yet",
                "Review the findings, then tap \"Trust current state\". Later scans will flag anything that changes.")
        } else {
            // Self-integrity: was Device Guard itself re-signed (repackaged)?
            if (self != null && baseline.selfCert.isNotEmpty() && self.certSha256 != baseline.selfCert) {
                add(Severity.HIGH, "Device Guard itself was re-signed",
                    "This copy is signed with a different key than the one you trusted. Reinstall from your own build.")
            }

            for ((pkg, rec) in baseline.apps) {
                if (pkg == ctx.packageName) continue
                val now = user[pkg]
                if (now == null) {
                    add(Severity.INFO, "Removed since baseline", "Was installed when you set the baseline.", pkg = pkg, label = rec.label)
                    continue
                }
                if (rec.certs.isNotEmpty() && now.certSha256.isNotEmpty() && rec.certs != now.certSha256) {
                    add(Severity.HIGH, "Signing key changed",
                        "Same app name, different developer key. This is how a real app gets swapped for a lookalike. " +
                            "Unless the developer announced a key rotation, uninstall and reinstall from the Play Store.", now)
                }
                if (rec.installer != now.installer) {
                    add(Severity.MEDIUM, "Install source changed",
                        "${InstallScanner.describeSource(rec.installer)} → ${InstallScanner.describeSource(now.installer)}", now)
                }
                val newGrants = now.grantedDangerous - rec.granted
                if (newGrants.isNotEmpty()) {
                    add(Severity.MEDIUM, "New permissions since baseline",
                        newGrants.joinToString { it.substringAfterLast('.') }, now)
                }
            }
            for (pkg in user.keys - baseline.apps.keys) {
                if (pkg == ctx.packageName) continue
                val a = user.getValue(pkg)
                val sideloaded = a.installer !in InstallScanner.TRUSTED_STORES
                add(if (sideloaded) Severity.MEDIUM else Severity.LOW, "New app since baseline",
                    "Source: ${InstallScanner.describeSource(a.installer)}.", a)
            }
        }

        // USB-backup exposure: allowBackup=true + targetSdk < 31 means `adb backup` can still copy private data.
        val adbOn = Settings.Global.getInt(ctx.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        for (a in user.values) {
            if (a.pkg == ctx.packageName) continue
            val allowBackup = (a.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
            if (allowBackup && a.targetSdk in 1..30 && a.grantedDangerous.isNotEmpty()) {
                add(if (adbOn) Severity.MEDIUM else Severity.LOW, "Private data extractable over USB",
                    "Allows backup and targets an older Android, so 'adb backup' can copy its data" +
                        if (adbOn) " — and USB debugging is on right now." else " if USB debugging is turned on.", a)
            }
        }
        return out
    }
}
