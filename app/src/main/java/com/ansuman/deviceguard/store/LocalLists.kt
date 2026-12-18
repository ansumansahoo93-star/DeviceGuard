package com.ansuman.deviceguard.store

import android.content.Context
import java.io.File

/** Risks the user has reviewed and accepted. Hidden from the score and from alerts, never deleted. */
object AcceptedRisks {
    private const val PREFS = "accepted_risks"
    private const val KEY = "keys"

    fun load(ctx: Context): Set<String> =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet(KEY, emptySet()).orEmpty().toSet()

    fun set(ctx: Context, key: String, accepted: Boolean): Set<String> {
        val next = load(ctx).let { if (accepted) it + key else it - key }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putStringSet(KEY, next).apply()
        return next
    }
}

/** The offline threat list, kept in a no-backup folder on the phone. */
object BlocklistStore {
    private fun file(ctx: Context) = File(ctx.noBackupFilesDir, "threat_hashes.txt")

    fun load(ctx: Context): Set<String> =
        runCatching { file(ctx).readLines().filter { it.length == 64 }.toSet() }.getOrDefault(emptySet())

    fun save(ctx: Context, hashes: Set<String>) {
        file(ctx).writeText(hashes.joinToString("\n"))
    }
}
