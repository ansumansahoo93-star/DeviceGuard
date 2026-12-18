package com.ansuman.deviceguard.scan.attest

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.ansuman.deviceguard.scan.Category
import com.ansuman.deviceguard.scan.Finding
import com.ansuman.deviceguard.scan.Severity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate

sealed class AttestOutcome {
    class Ok(val att: Attestation, val challengeOk: Boolean, val chainValid: Boolean, val rootPinned: Boolean?) : AttestOutcome()
    class Failed(val reason: String) : AttestOutcome()
}

/**
 * Asks the phone's secure hardware (TEE or StrongBox) to sign a statement about the boot state,
 * bound to a fresh random challenge. Root tools can rewrite what Android *says* (getprop), but
 * they can't make the secure chip sign a false statement — so a disagreement between the two
 * is strong evidence of root hiding.
 *
 * Fully offline. Limits: a leaked OEM attestation key ("keybox", used by TrickyStore-type
 * tools) can forge this too; only a server checking Google's revocation list catches that.
 */
object AttestationScanner {

    private const val ALIAS = "device_guard_attest_probe"
    private const val KEYSTORE = "AndroidKeyStore"

    /**
     * SHA-256 of the SubjectPublicKeyInfo of Google's hardware-attestation root(s).
     * Copy the current values from developer.android.com → "Verify hardware-backed key pairs
     * with key attestation". While empty, the chain is checked for internal consistency only.
     */
    val GOOGLE_ROOT_KEY_SHA256: Set<String> = emptySet()

    fun attest(): AttestOutcome {
        val ks = try { KeyStore.getInstance(KEYSTORE).apply { load(null) } } catch (e: Exception) {
            return AttestOutcome.Failed("Keystore unavailable: ${e.message}")
        }
        return try {
            val challenge = ByteArray(16).also(SecureRandom()::nextBytes)
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
            kpg.initialize(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build()
            )
            kpg.generateKeyPair()
            val chain = ks.getCertificateChain(ALIAS)?.map { it as X509Certificate }
            if (chain.isNullOrEmpty()) return AttestOutcome.Failed("No certificate chain returned")
            val ext = chain[0].getExtensionValue(AttestationParser.OID)
                ?: return AttestOutcome.Failed("No attestation data (software-only keystore)")
            val att = AttestationParser.parse(ext)
            val rootKey = sha256Hex(chain.last().publicKey.encoded)
            AttestOutcome.Ok(
                att = att,
                challengeOk = att.challenge.contentEquals(challenge),
                chainValid = verifyChain(chain),
                rootPinned = if (GOOGLE_ROOT_KEY_SHA256.isEmpty()) null else rootKey in GOOGLE_ROOT_KEY_SHA256,
            )
        } catch (e: Exception) {
            AttestOutcome.Failed("${e.javaClass.simpleName}: ${e.message}")
        } finally {
            runCatching { ks.deleteEntry(ALIAS) }
        }
    }

    private fun verifyChain(chain: List<X509Certificate>): Boolean = runCatching {
        for (i in 0 until chain.size - 1) chain[i].verify(chain[i + 1].publicKey)
        chain.last().verify(chain.last().publicKey) // root is self-signed
        true
    }.getOrDefault(false)

    private fun sha256Hex(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }

    /** Turns the attestation result into findings, cross-checked against what Android reports. */
    fun findings(outcome: AttestOutcome, props: Map<String, String>): List<Finding> {
        val out = mutableListOf<Finding>()
        fun add(sev: Severity, title: String, detail: String) = out.add(Finding(Category.TAMPER, sev, title, detail))

        when (outcome) {
            is AttestOutcome.Failed -> add(Severity.MEDIUM, "Hardware attestation unavailable",
                "${outcome.reason}. Common on emulators and very old phones; on a modern phone it can mean the keystore is being intercepted.")
            is AttestOutcome.Ok -> {
                val a = outcome.att
                if (!outcome.challengeOk) add(Severity.HIGH, "Attestation answer didn't match our challenge",
                    "The signed statement was not made for this request. Something is replaying or faking attestation.")
                if (!outcome.chainValid) add(Severity.HIGH, "Attestation certificate chain is broken",
                    "The signatures from the secure chip up to the root don't verify.")
                if (outcome.rootPinned == false) add(Severity.HIGH, "Attestation not rooted in Google's key",
                    "The chain ends in an unknown root: a custom ROM, or forged attestation.")
                if (a.securityLevel == 0) add(Severity.MEDIUM, "Keys are software-only",
                    "This phone isn't using a hardware security chip for keys, so attestation is weak.")

                val rot = a.rootOfTrust
                if (rot == null) {
                    add(Severity.LOW, "Secure hardware didn't report boot state", "Attestation version ${a.attestationVersion}.")
                } else if (!rot.isVerifiedAndLocked) {
                    val androidSaysLocked = props["ro.boot.verifiedbootstate"] == "green" && props["ro.boot.flash.locked"] != "0"
                    if (androidSaysLocked) {
                        add(Severity.HIGH, "Root hiding detected",
                            "Android reports a locked, verified bootloader, but the secure chip signs that it is " +
                                "${if (!rot.deviceLocked) "UNLOCKED" else "locked but not verified (state ${rot.verifiedBootState})"}. " +
                                "Something is lying to apps — typical of hidden root.")
                    } else {
                        add(Severity.HIGH, "Secure hardware confirms an unlocked or unverified bootloader",
                            "deviceLocked=${rot.deviceLocked}, verifiedBootState=${rot.verifiedBootState}.")
                    }
                } else if (a.securityLevel >= 1) {
                    add(Severity.INFO, "Secure hardware confirms locked, verified boot",
                        "Signed by the ${if (a.securityLevel == 2) "StrongBox chip" else "TEE"}, bound to a fresh challenge.")
                }

                val hwPatch = a.osPatchLevel
                val swPatch = Build.VERSION.SECURITY_PATCH.take(7).replace("-", "").toIntOrNull()
                if (hwPatch != null && swPatch != null && hwPatch != swPatch) {
                    add(Severity.MEDIUM, "Reported patch level doesn't match secure hardware",
                        "Android says ${Build.VERSION.SECURITY_PATCH.take(7)}, secure hardware says ${hwPatch / 100}-${"%02d".format(hwPatch % 100)}. " +
                            "The displayed patch level may be spoofed.")
                }
            }
        }
        return out
    }
}
