package com.ansuman.deviceguard.scan

import android.content.Context
import android.content.pm.ApplicationInfo

/** Flags apps by where they came from and how they were built. */
object InstallScanner {

    val TRUSTED_STORES = setOf(
        "com.android.vending",            // Google Play
        "com.google.android.feedback",    // older Play installs
        "com.amazon.venezia",             // Amazon Appstore
        "com.sec.android.app.samsungapps",// Galaxy Store
        "com.huawei.appmarket",
        "com.xiaomi.market", "com.xiaomi.mipicks",
        "com.heytap.market", "com.oppo.market",
        "com.bbk.appstore",               // vivo
    )

    private const val WEEK_MS = 7L * 24 * 60 * 60 * 1000

    fun describeSource(installer: String?): String = when (installer) {
        null -> "unknown (ADB or pre-loaded)"
        "com.google.android.packageinstaller", "com.android.packageinstaller" -> "APK file opened directly"
        else -> installer
    }

    fun scan(ctx: Context, apps: List<AppInfo>, riskyPackages: Set<String>): List<Finding> {
        val out = mutableListOf<Finding>()
        val now = System.currentTimeMillis()
        fun add(sev: Severity, a: AppInfo, title: String, detail: String) =
            out.add(Finding(Category.INSTALLS, sev, title, detail, a.pkg, a.label))

        for (a in apps) {
            if (a.isSystem || a.pkg == ctx.packageName) continue
            val sideloaded = a.installer !in TRUSTED_STORES
            val recent = now - a.firstInstallTime < WEEK_MS
            val risky = a.pkg in riskyPackages

            if (sideloaded) {
                val sev = when {
                    risky -> Severity.HIGH
                    recent -> Severity.MEDIUM
                    else -> Severity.LOW
                }
                val extra = buildString {
                    if (recent) append(" Installed in the last 7 days.")
                    if (risky) append(" It also holds sensitive permissions or special access — review it first.")
                }
                add(sev, a, "Installed outside a trusted store", "Source: ${describeSource(a.installer)}.$extra")
            }

            if ((a.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                add(Severity.MEDIUM, a, "Debuggable build",
                    "Store apps are never debuggable. A debug build lets anyone with USB access read and change its data.")
            }

            if (!a.hasLauncher && a.grantedDangerous.isNotEmpty()) {
                add(Severity.MEDIUM, a, "No app icon, but has permissions",
                    "Hidden apps that still hold permissions are a classic stalkerware/malware pattern.")
            }

            if (a.targetSdk in 1..22) {
                add(Severity.MEDIUM, a, "Very old target SDK (${a.targetSdk})",
                    "Built for Android 5 or older, so it skips modern runtime permission prompts.")
            }
        }
        return out
    }
}
