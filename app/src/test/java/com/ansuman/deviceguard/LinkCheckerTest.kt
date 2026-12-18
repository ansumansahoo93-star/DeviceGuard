package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.LinkChecker
import com.ansuman.deviceguard.scan.LinkChecker.Verdict
import org.junit.Assert.*
import org.junit.Test

class LinkCheckerTest {
    private fun v(t: String) = LinkChecker.check(t).verdict

    @Test fun fakeKycWithLookalikeDomainIsDangerous() {
        val r = LinkChecker.check("Dear customer your SBI account will be blocked today. Update KYC: http://sbi-kyc-update.xyz/login")
        assertEquals(Verdict.DANGEROUS, r.verdict)
        assertTrue(r.reasons.any { it.contains("isn't an official SBI") })
    }

    @Test fun officialBankDomainIsNotFlaggedAsLookalike() {
        val r = LinkChecker.check("Login at https://www.onlinesbi.sbi/ or https://bankofbaroda.in/personal-banking")
        assertEquals(Verdict.NO_SIGNS, r.verdict)
    }

    @Test fun apkLinkIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("Install the new rewards app: https://example.com/files/BOB_Rewards.apk"))
    }

    @Test fun anydeskRequestIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("Sir please install AnyDesk and tell me the 9 digit code to complete verification"))
    }

    @Test fun upiPinToReceiveIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("You have received Rs 5000 cashback. Enter UPI PIN to receive."))
    }

    @Test fun shortenedLinkIsSuspicious() {
        assertEquals(Verdict.SUSPICIOUS, v("Your parcel is held. Pay here bit.ly/3xYz"))
    }

    @Test fun ipAddressLinkIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("Verify now http://103.21.44.9/bank"))
    }

    @Test fun ordinaryMessageHasNoSigns() {
        assertEquals(Verdict.NO_SIGNS, v("Meeting moved to 4 pm, see you at the branch. Rs.500 for lunch."))
    }

    @Test fun digitalArrestIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("This is CBI. You are under digital arrest, stay on video call."))
    }
}
