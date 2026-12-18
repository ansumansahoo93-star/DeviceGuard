package com.ansuman.deviceguard.store

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the baseline encrypted with AES-256-GCM under a key that lives in the Android
 * Keystore (hardware-backed on most phones) and can never be exported. GCM's auth tag means
 * any edit to the file is detected on load (AEADBadTagException).
 *
 * The file sits in noBackupFilesDir, so it is never included in cloud or device-transfer backups.
 */
class SecureStore(ctx: Context) {

    private val file = File(ctx.noBackupFilesDir, "baseline.bin")

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    fun save(plain: String) {
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.ENCRYPT_MODE, key())
        val blob = c.iv + c.doFinal(plain.toByteArray(Charsets.UTF_8))
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(blob)
        if (!tmp.renameTo(file)) error("Could not write baseline")
    }

    /** Returns null if no baseline exists; throws if it exists but fails authentication. */
    fun load(): String? {
        if (!file.exists()) return null
        val all = file.readBytes()
        require(all.size > IV_LEN + 16) { "Baseline file truncated" }
        val c = Cipher.getInstance(TRANSFORM)
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, all.copyOfRange(0, IV_LEN)))
        return String(c.doFinal(all.copyOfRange(IV_LEN, all.size)), Charsets.UTF_8)
    }

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"
        private const val ALIAS = "device_guard_baseline_v1"
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val IV_LEN = 12
    }
}
