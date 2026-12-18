package com.ansuman.deviceguard.scan.attest

import java.math.BigInteger

/** Minimal DER reader: enough for the Android key-attestation extension (handles high tag numbers like [704]). */
object Der {

    const val UNIVERSAL = 0
    const val CONTEXT = 2

    class Tlv(val cls: Int, val constructed: Boolean, val tag: Int, val value: ByteArray) {
        fun children(): List<Tlv> = parseAll(value)
        fun asLong(): Long = if (value.isEmpty()) 0 else BigInteger(value).toLong()
        fun asInt(): Int = asLong().toInt()
        fun asBool(): Boolean = value.isNotEmpty() && value[0] != 0.toByte()
        /** For EXPLICIT context tags: the single wrapped element. */
        fun inner(): Tlv = parseOne(value, 0).first
    }

    fun parseOne(b: ByteArray, start: Int): Pair<Tlv, Int> {
        var p = start
        require(p < b.size) { "DER: unexpected end" }
        val first = b[p++].toInt() and 0xFF
        val cls = first ushr 6
        val constructed = first and 0x20 != 0
        var tag = first and 0x1F
        if (tag == 0x1F) {
            tag = 0
            var more: Boolean
            do {
                require(p < b.size) { "DER: truncated tag" }
                val x = b[p++].toInt() and 0xFF
                tag = (tag shl 7) or (x and 0x7F)
                more = x and 0x80 != 0
            } while (more)
        }
        require(p < b.size) { "DER: truncated length" }
        var len = b[p++].toInt() and 0xFF
        if (len and 0x80 != 0) {
            val n = len and 0x7F
            require(n in 1..4) { "DER: unsupported length" }
            len = 0
            repeat(n) {
                require(p < b.size) { "DER: truncated length" }
                len = (len shl 8) or (b[p++].toInt() and 0xFF)
            }
        }
        require(len >= 0 && p + len <= b.size) { "DER: length out of range" }
        return Tlv(cls, constructed, tag, b.copyOfRange(p, p + len)) to (p + len)
    }

    fun parseAll(b: ByteArray): List<Tlv> {
        val out = mutableListOf<Tlv>()
        var p = 0
        while (p < b.size) {
            val (t, next) = parseOne(b, p)
            out += t
            p = next
        }
        return out
    }
}
