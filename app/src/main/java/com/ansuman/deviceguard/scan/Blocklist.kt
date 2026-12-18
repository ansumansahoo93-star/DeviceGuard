package com.ansuman.deviceguard.scan

/**
 * Offline threat list: SHA-256 hashes of known-malicious APKs.
 * Accepts any text containing hashes — a plain list, or a CSV export from a threat-intel feed
 * such as MalwareBazaar — and pulls out every 64-character hex token.
 */
object Blocklist {
    private val SHA256 = Regex("""(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])""")

    fun parse(text: String): Set<String> =
        SHA256.findAll(text).map { it.value.lowercase() }.toSet()
}
