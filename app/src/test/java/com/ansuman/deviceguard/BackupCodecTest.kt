package com.ansuman.deviceguard

import com.ansuman.deviceguard.store.BackupCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.AEADBadTagException

class BackupCodecTest {
    private val json = """{"v":1,"apps":[]}"""

    @Test fun roundTrip() {
        val blob = BackupCodec.encrypt(json, "correct horse battery".toCharArray())
        assertEquals(json, BackupCodec.decrypt(blob, "correct horse battery".toCharArray()))
    }

    @Test fun wrongPassphraseIsRejected() {
        val blob = BackupCodec.encrypt(json, "correct horse battery".toCharArray())
        assertThrows(AEADBadTagException::class.java) { BackupCodec.decrypt(blob, "wrong passphrase!".toCharArray()) }
    }

    @Test fun anySingleFlippedByteIsDetected() {
        val pass = "correct horse battery"
        val blob = BackupCodec.encrypt(json, pass.toCharArray())
        // Every byte after the 5-byte header: salt, IV, ciphertext and tag.
        for (i in 5 until blob.size) {
            val bad = blob.copyOf().also { it[i] = (it[i].toInt() xor 0x01).toByte() }
            assertThrows("byte $i", AEADBadTagException::class.java) { BackupCodec.decrypt(bad, pass.toCharArray()) }
        }
    }

    @Test fun nonBackupFileIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            BackupCodec.decrypt("not a backup at all, just text padding".toByteArray(), "x".toCharArray())
        }
    }

    @Test fun samePlaintextEncryptsDifferentlyEachTime() {
        val a = BackupCodec.encrypt(json, "pass phrase 1".toCharArray())
        val b = BackupCodec.encrypt(json, "pass phrase 1".toCharArray())
        assert(!a.contentEquals(b))
    }
}
