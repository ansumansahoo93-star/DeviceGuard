package com.ansuman.deviceguard

import com.ansuman.deviceguard.scan.Access
import com.ansuman.deviceguard.scan.AppSignals
import com.ansuman.deviceguard.scan.Severity
import com.ansuman.deviceguard.scan.ThreatRules
import org.junit.Assert.*
import org.junit.Test

class ThreatRulesTest {
    private fun app(
        pkg: String = "com.example.app", label: String = "Example", sideloaded: Boolean = false, recent: Boolean = false,
        launcher: Boolean = true, granted: Set<String> = emptySet(), access: Set<Access> = emptySet(),
    ) = AppSignals(pkg, label, sideloaded, recent, launcher, granted, access)

    private fun titles(a: AppSignals) = ThreatRules.evaluateOne(a).map { it.title }

    @Test fun benignStoreAppRaisesNothing() {
        assertTrue(ThreatRules.evaluateOne(app(granted = setOf("android.permission.CAMERA"))).isEmpty())
    }

    @Test fun genuineBankAppIsNotFlaggedAsFake() {
        assertTrue(titles(app(pkg = "com.bankofbaroda.mconnect", label = "bob World")).isEmpty())
    }

    @Test fun accessibilityPlusOverlayIsBankingTrojan() {
        val f = ThreatRules.evaluateOne(app(sideloaded = true, access = setOf(Access.ACCESSIBILITY, Access.OVERLAY)))
        assertTrue(f.any { it.title == "Banking-trojan pattern" && it.severity == Severity.HIGH })
    }

    @Test fun accessibilityAloneIsNotATrojanPattern() {
        assertFalse(titles(app(access = setOf(Access.ACCESSIBILITY))).contains("Banking-trojan pattern"))
    }

    @Test fun hiddenSpyAppIsStalkerware() {
        val t = titles(app(launcher = false, granted = setOf("android.permission.RECORD_AUDIO"), access = setOf(Access.NOTIFICATION_LISTENER)))
        assertTrue(t.contains("Stalkerware pattern"))
    }

    @Test fun recentSideloadThatInstallsAppsIsDropper() {
        assertTrue(titles(app(sideloaded = true, recent = true, access = setOf(Access.INSTALL_PACKAGES))).contains("Dropper pattern"))
        assertFalse(titles(app(sideloaded = false, recent = true, access = setOf(Access.INSTALL_PACKAGES))).contains("Dropper pattern"))
    }

    @Test fun lookalikeBankNameIsHigh() {
        val f = ThreatRules.evaluateOne(app(pkg = "com.bob.kyc.update", label = "Bob World"))
        assertTrue(f.any { it.title == "Possible fake of an official app" && it.severity == Severity.HIGH })
    }

    @Test fun sideloadedWhatsAppModIsFlagged() {
        assertTrue(titles(app(pkg = "com.gbwhatsapp", label = "GBWhatsApp", sideloaded = true)).contains("Modified or unofficial copy of a known app"))
    }

    @Test fun scamApkNameWithSmsIsHigh() {
        val f = ThreatRules.evaluateOne(app(label = "RTO e-Challan", sideloaded = true, granted = setOf("android.permission.READ_SMS")))
        assertTrue(f.any { it.title == "Matches common APK-scam naming" && it.severity == Severity.HIGH })
    }

    @Test fun scamWordsIgnoredForStoreApps() {
        assertFalse(titles(app(label = "KYC Helper", sideloaded = false)).contains("Matches common APK-scam naming"))
    }

    @Test fun remoteControlAppIsHighEvenFromStore() {
        val f = ThreatRules.evaluateOne(app(pkg = "com.anydesk.anydeskandroid", label = "AnyDesk"))
        assertTrue(f.any { it.title.startsWith("Remote-control app installed") && it.severity == Severity.HIGH })
    }

    @Test fun sideloadedAppReadingPhotosIsTheftRisk() {
        assertTrue(titles(app(sideloaded = true, granted = setOf("android.permission.READ_MEDIA_IMAGES"))).contains("Photo & file theft risk"))
        assertTrue(titles(app(sideloaded = true, access = setOf(Access.ALL_FILES))).contains("Photo & file theft risk"))
        assertFalse(titles(app(sideloaded = false, granted = setOf("android.permission.READ_MEDIA_IMAGES"))).contains("Photo & file theft risk"))
    }
}
