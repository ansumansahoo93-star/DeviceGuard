package com.ansuman.deviceguard.scan.attest

/** Boot state as signed by the phone's secure hardware (TEE / StrongBox), not by Android. */
data class RootOfTrust(val deviceLocked: Boolean, val verifiedBootState: Int) {
    val isVerifiedAndLocked: Boolean get() = deviceLocked && verifiedBootState == VERIFIED

    companion object {
        const val VERIFIED = 0
        const val SELF_SIGNED = 1
        const val UNVERIFIED = 2
        const val FAILED = 3
    }
}

class Attestation(
    val attestationVersion: Int,
    /** 0 = software, 1 = TEE, 2 = StrongBox */
    val securityLevel: Int,
    val challenge: ByteArray,
    val rootOfTrust: RootOfTrust?,
    /** YYYYMM, e.g. 202611 */
    val osPatchLevel: Int?,
)

/**
 * Parses the KeyDescription in X.509 extension 1.3.6.1.4.1.11129.2.1.17:
 *
 *   KeyDescription ::= SEQUENCE {
 *     attestationVersion, attestationSecurityLevel, keymasterVersion, keymasterSecurityLevel,
 *     attestationChallenge OCTET STRING, uniqueId OCTET STRING,
 *     softwareEnforced AuthorizationList, hardwareEnforced AuthorizationList }
 *
 *   rootOfTrust [704] EXPLICIT SEQUENCE { verifiedBootKey, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }
 *   osPatchLevel [706] EXPLICIT INTEGER
 */
object AttestationParser {
    const val OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_PATCH = 706

    /** Accepts the raw extension value or the OCTET STRING wrapper returned by X509Certificate.getExtensionValue. */
    fun parse(ext: ByteArray): Attestation {
        var data = ext
        val outer = Der.parseOne(data, 0).first
        if (outer.cls == Der.UNIVERSAL && outer.tag == 4 && !outer.constructed) data = outer.value

        val seq = Der.parseOne(data, 0).first
        require(seq.cls == Der.UNIVERSAL && seq.tag == 16 && seq.constructed) { "KeyDescription is not a SEQUENCE" }
        val f = seq.children()
        require(f.size >= 8) { "KeyDescription has ${f.size} fields, expected 8" }

        val sw = f[6].children()
        val hw = f[7].children()
        fun find(tag: Int) = hw.firstOrNull { it.cls == Der.CONTEXT && it.tag == tag }
            ?: sw.firstOrNull { it.cls == Der.CONTEXT && it.tag == tag }

        val rot = find(TAG_ROOT_OF_TRUST)?.let { tagged ->
            val r = tagged.inner().children()
            require(r.size >= 3) { "RootOfTrust too short" }
            RootOfTrust(deviceLocked = r[1].asBool(), verifiedBootState = r[2].asInt())
        }
        val patch = find(TAG_OS_PATCH)?.inner()?.asInt()

        return Attestation(
            attestationVersion = f[0].asInt(),
            securityLevel = f[1].asInt(),
            challenge = f[4].value,
            rootOfTrust = rot,
            osPatchLevel = patch,
        )
    }
}
