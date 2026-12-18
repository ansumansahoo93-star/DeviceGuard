package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.CallRules
import com.ansuman.deviceguard.scan.CallRules.Action
import com.ansuman.deviceguard.scan.LinkChecker
import org.junit.Assert.assertEquals
import org.junit.Test

class CallRulesTest {
    private val s = CallRules.Settings()

    @Test fun normalisesIndianFormats() {
        assertEquals("+919876543210", CallRules.normalise("98765 43210"))
        assertEquals("+919876543210", CallRules.normalise("09876543210"))
        assertEquals("+919876543210", CallRules.normalise("+91-98765-43210"))
        assertEquals("+923001234567", CallRules.normalise("00923001234567"))
    }

    @Test fun indianMobileIsAllowed() = assertEquals(Action.ALLOW, CallRules.decide("9876543210", false, s).action)
    @Test fun internationalIsBlockedByDefault() = assertEquals(Action.BLOCK, CallRules.decide("+92 300 1234567", false, s).action)
    @Test fun internationalOnlyWarnsWhenSwitchedOff() =
        assertEquals(Action.WARN, CallRules.decide("+447700900123", false, s.copy(blockInternational = false)).action)
    @Test fun spoofedCallerIdIsBlocked() = assertEquals(Action.BLOCK, CallRules.decide("9876543210", true, s).action)
    @Test fun promotionalSeriesWarnsThenBlocks() {
        assertEquals(Action.WARN, CallRules.decide("1401234567", false, s).action)
        assertEquals(Action.BLOCK, CallRules.decide("1401234567", false, s.copy(blockPromotional = true)).action)
    }
    @Test fun userBlockListMatchesAnyFormat() =
        assertEquals(Action.BLOCK, CallRules.decide("+91 98765 43210", false, s.copy(blocked = setOf("09876543210"))).action)
    @Test fun hiddenNumberWarns() = assertEquals(Action.WARN, CallRules.decide(null, false, s).action)

    @Test fun hindiAndOdiaScamWordsAreCaught() {
        assertEquals(LinkChecker.Verdict.DANGEROUS, LinkChecker.check("आपका ओटीपी बताइए वरना खाता बंद हो जाएगा").verdict)
        assertEquals(LinkChecker.Verdict.DANGEROUS, LinkChecker.check("ଆପଣଙ୍କ ଓଟିପି କୁହନ୍ତୁ").verdict)
        assertEquals(LinkChecker.Verdict.SUSPICIOUS, LinkChecker.check("ଆପଣଙ୍କ ଖାତା ବନ୍ଦ ହେବ").verdict)
    }
}
