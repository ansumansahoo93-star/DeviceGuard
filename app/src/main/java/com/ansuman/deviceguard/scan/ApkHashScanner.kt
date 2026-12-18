package com.ansuman.deviceguard.scan

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.io.File
import java.security.MessageDigest

/**
 * Hashes each user app's APK and matches it against the offline threat list.
 * Fast after the first run: hashes are cached per (package, last update, file size),
 * so only new or updated apps are re-read. Nothing is hashed until a list is loaded.
 */
object ApkHashScanner {

    private const val PREFS = "apk_hash_cache"
    private const val MAX_BYTES = 400L * 1024 * 1024 // skip huge games; malware APKs are small

    suspend fun scan(ctx: Context, apps: List<AppInfo>, blocklist: Set<String>): List<Finding> = coroutineScope {
        if (blocklist.isEmpty()) {
            return@coroutineScope listOf(Finding(Category.THREATS, Severity.INFO, "No offline threat list loaded",
                "Tap \"Import threat list\" to load SHA-256 hashes of known malware (for example a MalwareBazaar export). " +
                    "Matching then runs entirely on the phone."))
        }
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val targets = apps.filter { !it.isSystem && it.apkPath != null && it.pkg != ctx.packageName }

        val hashed: List<Pair<AppInfo, String?>> = targets
            .chunked((targets.size / 4).coerceAtLeast(1))
            .map { part ->
                async(Dispatchers.IO) {
                    part.map { a ->
                        val f = File(a.apkPath!!)
                        val stamp = "${a.lastUpdateTime}|${f.length()}"
                        val cached = prefs.getString(a.pkg, null)
                        val hash = if (cached != null && cached.startsWith("$stamp|")) cached.substringAfterLast('|')
                        else sha256(f)?.also { prefs.edit().putString(a.pkg, "$stamp|$it").apply() }
                        a to hash
                    }
                }
            }.awaitAll().flatten()

        val out = mutableListOf<Finding>()
        for ((a, h) in hashed) {
            if (h != null && h in blocklist) {
                out += Finding(Category.THREATS, Severity.HIGH, "Known malware (threat-list match)",
                    "This app's APK (SHA-256 ${h.take(16)}…) is on your threat list. Uninstall it now, then change passwords you used on this phone.",
                    a.pkg, a.label)
            }
        }
        out += Finding(Category.THREATS, Severity.INFO, "Threat list checked",
            "${blocklist.size} known-malware hashes compared against ${hashed.count { it.second != null }} apps.")
        out
    }

    private fun sha256(f: File): String? = try {
        if (!f.canRead() || f.length() > MAX_BYTES) null
        else {
            val md = MessageDigest.getInstance("SHA-256")
            f.inputStream().buffered(1 shl 20).use { input ->
                val buf = ByteArray(1 shl 16)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    md.update(buf, 0, n)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        }
    } catch (e: Exception) {
        null
    }
}
