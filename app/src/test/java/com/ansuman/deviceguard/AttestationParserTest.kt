package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.attest.AttestationParser
import com.ansuman.deviceguard.scan.attest.RootOfTrust
import org.junit.Assert.*
import org.junit.Test
import java.math.BigInteger

/** Builds a realistic KeyDescription in DER and checks the parser reads it back exactly. */
class AttestationParserTest {

    private object Enc {
        fun len(n: Int): ByteArray = when {
            n < 0x80 -> byteArrayOf(n.toByte())
            n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
            else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
        }
        fun tlv(tag: Int, v: ByteArray) = byteArrayOf(tag.toByte()) + len(v.size) + v
        fun seq(vararg x: ByteArray) = tlv(0x30, x.fold(ByteArray(0)) { a, b -> a + b })
        fun int(n: Long) = tlv(0x02, BigInteger.valueOf(n).toByteArray())
        fun enum(n: Int) = tlv(0x0A, BigInteger.valueOf(n.toLong()).toByteArray())
        fun oct(b: ByteArray) = tlv(0x04, b)
        fun bool(v: Boolean) = tlv(0x01, byteArrayOf(if (v) 0xFF.toByte() else 0))
        fun explicit(tag: Int, inner: ByteArray): ByteArray {
            val t = if (tag < 31) byteArrayOf((0xA0 or tag).toByte()) else {
                val parts = mutableListOf<Int>()
                var x = tag
                parts.add(x and 0x7F); x = x shr 7
                while (x > 0) { parts.add((x and 0x7F) or 0x80); x = x shr 7 }
                byteArrayOf(0xBF.toByte()) + parts.reversed().map { it.toByte() }.toByteArray()
            }
            return t + len(inner.size) + inner
        }
    }

    private fun keyDescription(challenge: ByteArray, locked: Boolean, bootState: Int, secLevel: Int = 1, patch: Long = 202611): ByteArray =
        Enc.oct( // getExtensionValue() wraps the value in an OCTET STRING
            Enc.seq(
                Enc.int(4), Enc.enum(secLevel), Enc.int(41), Enc.enum(secLevel),
                Enc.oct(challenge), Enc.oct(ByteArray(0)),
                Enc.seq(Enc.explicit(1, Enc.seq(Enc.int(2)))), // softwareEnforced: purpose
                Enc.seq(                                         // hardwareEnforced
                    Enc.explicit(2, Enc.int(3)),                 // algorithm EC
                    Enc.explicit(704, Enc.seq(Enc.oct(ByteArray(32) { 7 }), Enc.bool(locked), Enc.enum(bootState), Enc.oct(ByteArray(32)))),
                    Enc.explicit(705, Enc.int(150000)),
                    Enc.explicit(706, Enc.int(patch)),
                ),
            )
        )

    @Test fun parsesLockedVerifiedDevice() {
        val ch = ByteArray(16) { it.toByte() }
        val a = AttestationParser.parse(keyDescription(ch, locked = true, bootState = RootOfTrust.VERIFIED))
        assertEquals(4, a.attestationVersion)
        assertEquals(1, a.securityLevel)
        assertArrayEquals(ch, a.challenge)
        assertTrue(a.rootOfTrust!!.isVerifiedAndLocked)
        assertEquals(202611, a.osPatchLevel)
    }

    @Test fun parsesUnlockedBootloader() {
        val a = AttestationParser.parse(keyDescription(ByteArray(16), locked = false, bootState = RootOfTrust.UNVERIFIED, secLevel = 2))
        assertEquals(2, a.securityLevel)
        assertFalse(a.rootOfTrust!!.deviceLocked)
        assertEquals(RootOfTrust.UNVERIFIED, a.rootOfTrust!!.verifiedBootState)
        assertFalse(a.rootOfTrust!!.isVerifiedAndLocked)
    }

    @Test fun rejectsGarbage() {
        assertThrows(IllegalArgumentException::class.java) { AttestationParser.parse(byteArrayOf(0x30, 0x05, 0x02)) }
        assertThrows(IllegalArgumentException::class.java) { AttestationParser.parse(Enc.seq(Enc.int(1))) }
    }
}
