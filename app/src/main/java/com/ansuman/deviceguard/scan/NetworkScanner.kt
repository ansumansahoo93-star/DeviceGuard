package com.ansuman.deviceguard.scan

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.provider.Settings
import java.security.KeyStore
import java.security.cert.X509Certificate

/** Things that let someone read or redirect your traffic: user CA certificates, VPNs, plain DNS. */
object NetworkScanner {

    fun scan(ctx: Context, apps: List<AppInfo>): List<Finding> {
        val out = mutableListOf<Finding>()
        fun add(sev: Severity, title: String, detail: String, a: AppInfo? = null) =
            out.add(Finding(Category.NETWORK, sev, title, detail, a?.pkg, a?.label))
        val byPkg = apps.associateBy { it.pkg }

        // 1. User-installed CA certificates — the standard way to intercept HTTPS.
        runCatching {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            val names = ks.aliases().toList().filter { it.startsWith("user:") }
                .mapNotNull { (ks.getCertificate(it) as? X509Certificate)?.subjectX500Principal?.name }
            if (names.isNotEmpty()) {
                add(Severity.MEDIUM, "User-installed CA certificate (${names.size})",
                    "${names.joinToString("; ").take(240)}. Whoever controls this certificate can read your HTTPS traffic in browsers and some apps. " +
                        "Unless your employer installed it, remove it under Settings → Security → Encryption & credentials → User credentials.")
            }
        }

        // 2. Private DNS (Android 9+). Hidden setting on some ROMs: skipped silently if unreadable.
        val dns = runCatching { Settings.Global.getString(ctx.contentResolver, "private_dns_mode") }.getOrNull()
        if (dns == "off") {
            add(Severity.LOW, "Private DNS is off",
                "On public Wi-Fi, anyone on the network can see and tamper with which sites you look up. Set Private DNS to Automatic, or a provider such as dns.google.")
        }

        // 3. VPN apps and whether a VPN is carrying traffic right now.
        val vpnProviders = runCatching {
            ctx.packageManager.queryIntentServices(Intent("android.net.VpnService"), 0)
                .mapNotNull { byPkg[it.serviceInfo.packageName] }.filter { !it.isSystem }.distinctBy { it.pkg }
        }.getOrDefault(emptyList())
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val vpnActive = runCatching {
            cm?.getNetworkCapabilities(cm.activeNetwork)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        }.getOrDefault(false)
        if (vpnActive) {
            add(Severity.LOW, "A VPN is active",
                "All your traffic goes through it. Installed VPN apps: ${vpnProviders.joinToString { it.label }.ifEmpty { "none found (may be a work profile)" }}. Use only one you chose and trust.")
        }
        for (a in vpnProviders) {
            if (a.installer !in InstallScanner.TRUSTED_STORES) {
                add(Severity.MEDIUM, "VPN app installed outside a store",
                    "A VPN sees all your traffic. Free VPN APKs are a common way to harvest data.", a)
            }
        }
        return out
    }
}
