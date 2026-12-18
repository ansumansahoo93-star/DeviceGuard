package com.ansuman.deviceguard.store

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Passphrase-protected, tamper-evident export of the baseline, so it survives a factory reset
 * or a new phone (the Keystore key does not).
 *
 * Format: "DGBK1" | salt(16) | iv(12) | AES-256-GCM ciphertext+tag, with the header bound as AAD.
 * Key = PBKDF2-HMAC-SHA256(passphrase, salt, 210 000 iterations).
 *
 * On quantum risk: AES-256 keeps ~128-bit strength even against Grover's algorithm, so this
 * symmetric, passphrase-based file needs no post-quantum change. PQC only matters once a key
 * has to be exchanged over a network — see README, track 3.
 */
object BackupCodec {

    private val MAGIC = "DGBK1".toByteArray(Charsets.US_ASCII)
    private const val SALT_LEN = 16
    private const val IV_LEN = 12
    private const val ITERATIONS = 210_000

    fun encrypt(plain: String, pass: CharArray): ByteArray {
        val rnd = SecureRandom()
        val salt = ByteArray(SALT_LEN).also(rnd::nextBytes)
        val iv = ByteArray(IV_LEN).also(rnd::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, derive(pass, salt), GCMParameterSpec(128, iv))
        c.updateAAD(MAGIC)
        return MAGIC + salt + iv + c.doFinal(plain.toByteArray(Charsets.UTF_8))
    }

    /** Throws javax.crypto.AEADBadTagException on wrong passphrase or any modification. */
    fun decrypt(blob: ByteArray, pass: CharArray): String {
        val header = MAGIC.size
        require(blob.size > header + SALT_LEN + IV_LEN + 16 && blob.copyOfRange(0, header).contentEquals(MAGIC)) {
            "Not a Device Guard backup file"
        }
        val salt = blob.copyOfRange(header, header + SALT_LEN)
        val iv = blob.copyOfRange(header + SALT_LEN, header + SALT_LEN + IV_LEN)
        val ct = blob.copyOfRange(header + SALT_LEN + IV_LEN, blob.size)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, derive(pass, salt), GCMParameterSpec(128, iv))
        c.updateAAD(MAGIC)
        return String(c.doFinal(ct), Charsets.UTF_8)
    }

    private fun derive(pass: CharArray, salt: ByteArray): SecretKey {
        val spec = PBEKeySpec(pass, salt, ITERATIONS, 256)
        try {
            val raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            return SecretKeySpec(raw, "AES")
        } finally {
            spec.clearPassword()
        }
    }
}
