package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.*
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BlocklistScoringTest {
    private val h1 = "a".repeat(64)
    private val h2 = "0123456789ABCDEF".repeat(4)

    @Test fun extractsHashesFromPlainListAndCsv() {
        val text = """
            # my list
            $h1
            "2026-12-01","$h2","trojan.apk","android/banker"
            not-a-hash ${"b".repeat(63)} ${"c".repeat(65)}
        """.trimIndent()
        assertEquals(setOf(h1, h2.lowercase()), Blocklist.parse(text))
    }

    @Test fun duplicateFindingKeysCollapseCorrectly() {
        val f = Finding(Category.THREATS, Severity.HIGH, "T", "d", "p")
        assertEquals(f.key, f.copy(detail = "other").key)
    }

    @Test fun acceptedRisksDontCountAgainstScore() {
        val high = Finding(Category.THREATS, Severity.HIGH, "A", "", "p1")
        val med = Finding(Category.INSTALLS, Severity.MEDIUM, "B", "", "p2")
        val info = Finding(Category.TAMPER, Severity.INFO, "C", "")
        assertEquals(75, Scoring.score(listOf(high, med, info)))
        assertEquals(95, Scoring.score(listOf(high, med, info), setOf(high.key)))
        assertEquals(0, Scoring.score(List(6) { high.copy(packageName = "p$it") }))
        assertTrue(Scoring.score(emptyList()) == 100)
    }
}
