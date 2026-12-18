package com.ansuman.deviceguard.scan

/** Special-access grants that matter far more than ordinary permissions. */
enum class Access { ACCESSIBILITY, DEVICE_ADMIN, NOTIFICATION_LISTENER, OVERLAY, INSTALL_PACKAGES, ALL_FILES }

/** Everything the correlation rules need about one user-installed app. Pure data, no Android types. */
data class AppSignals(
    val pkg: String,
    val label: String,
    val sideloaded: Boolean,
    val recent: Boolean,
    val hasLauncher: Boolean,
    val granted: Set<String>,
    val access: Set<Access>,
)

/**
 * Correlates single signals into known attack patterns. One permission alone is rarely proof;
 * the combination is what malware needs. Pure Kotlin so it is unit-tested on the JVM.
 */
object ThreatRules {

    private const val READ_SMS = "android.permission.READ_SMS"
    private const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    private const val MIC = "android.permission.RECORD_AUDIO"
    private const val BG_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"

    /** Normalised app name → official package(s). A different package using the same name is a lookalike. */
    private val OFFICIAL: Map<String, Set<String>> = mapOf(
        "bobworld" to setOf("com.bankofbaroda.mconnect"),
        "yonosbi" to setOf("com.sbi.lotusintouch"),
        "phonepe" to setOf("com.phonepe.app"),
        "googlepay" to setOf("com.google.android.apps.nbu.paisa.user"),
        "gpay" to setOf("com.google.android.apps.nbu.paisa.user"),
        "paytm" to setOf("net.one97.paytm"),
        "bhim" to setOf("in.org.npci.upiapp"),
        "whatsapp" to setOf("com.whatsapp"),
        "hdfcbank" to setOf("com.snapwork.hdfc"),
        "imobilepay" to setOf("com.csam.icici.bank.imobile"),
    )

    /** Names used by APKs that are commonly forwarded on WhatsApp/SMS in Indian fraud campaigns. */
    private val SCAM_WORDS = listOf(
        "kyc", "challan", "echallan", "reward", "aadhaar", "aadhar", "pmkisan", "kisan",
        "electricitybill", "bijli", "bankupdate", "customercare", "customersupport",
        "instantloan", "quickloan", "refund", "apk",
    )

    /** Screen-sharing / remote-control apps scammers ask victims to install ("bank KYC", "customer care"). */
    val REMOTE_ACCESS: Map<String, String> = mapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk",
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer",
        "com.teamviewer.host.market" to "TeamViewer Host",
        "com.carriez.flutter_hbb" to "RustDesk",
        "com.sand.airdroid" to "AirDroid",
        "com.sand.airdroidbiz" to "AirDroid Business",
        "com.sand.airmirror" to "AirMirror",
        "com.splashtop.streamer.addon.knox" to "Splashtop",
    )

    private val MEDIA = setOf(
        "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_EXTERNAL_STORAGE",
    )

    fun normalise(s: String): String = s.lowercase().filter { it.isLetterOrDigit() }

    fun evaluate(apps: List<AppSignals>): List<Finding> = apps.flatMap(::evaluateOne)

    fun evaluateOne(a: AppSignals): List<Finding> {
        val out = mutableListOf<Finding>()
        fun flag(sev: Severity, title: String, detail: String) =
            out.add(Finding(Category.THREATS, sev, title, detail, a.pkg, a.label))

        val sms = READ_SMS in a.granted || RECEIVE_SMS in a.granted
        val acc = Access.ACCESSIBILITY in a.access
        val source = if (a.sideloaded) " It was installed from outside a trusted store." else ""

        // 1. Banking trojan: watch the screen + overlay a fake login or intercept the OTP.
        if (acc && (Access.OVERLAY in a.access || Access.NOTIFICATION_LISTENER in a.access || sms)) {
            val parts = buildList {
                add("accessibility control")
                if (Access.OVERLAY in a.access) add("screen overlay")
                if (Access.NOTIFICATION_LISTENER in a.access) add("notification reading")
                if (sms) add("SMS access")
            }
            flag(Severity.HIGH, "Banking-trojan pattern",
                "Holds ${parts.joinToString(" + ")}: exactly what's needed to steal logins and OTPs.$source " +
                    "Unless you know precisely why this app needs all of that, uninstall it.")
        }

        // 2. Stalkerware: hidden, listening or tracking, with a way to read or control the phone.
        val spying = MIC in a.granted || BG_LOCATION in a.granted || sms
        val control = acc || Access.NOTIFICATION_LISTENER in a.access || Access.DEVICE_ADMIN in a.access
        if (!a.hasLauncher && spying && control) {
            flag(Severity.HIGH, "Stalkerware pattern",
                "No app icon, yet it can listen, track or read messages and has elevated access. Someone may have installed it to monitor you.")
        }

        // 3. Dropper: freshly sideloaded and allowed to install more apps.
        if (a.sideloaded && a.recent && Access.INSTALL_PACKAGES in a.access) {
            flag(Severity.HIGH, "Dropper pattern",
                "Installed outside a store in the last 7 days and allowed to install other apps. Droppers use this to pull in the real malware.")
        }

        // 4. Remote-control apps: the tool behind most "customer care / KYC" frauds.
        REMOTE_ACCESS[a.pkg]?.let { name ->
            flag(Severity.HIGH, "Remote-control app installed ($name)",
                "Scammers posing as bank, KYC, courier or customer-care staff ask you to install this so they can watch your screen " +
                    "while you type your OTP and PIN. No bank ever asks for this. Uninstall it unless you use it yourself for work, " +
                    "and never give anyone its code.")
        }

        // 5. Photos, videos and files readable by an app from outside the store.
        val media = MEDIA.any { it in a.granted }
        if (a.sideloaded && (Access.ALL_FILES in a.access || media)) {
            flag(Severity.HIGH, "Photo & file theft risk",
                "Installed outside a store and can read your ${if (Access.ALL_FILES in a.access) "entire storage" else "photos and videos"}. " +
                    "Revoke it unless you fully trust this app.")
        }

        // 6. Lookalike of a bank/UPI app.
        val name = normalise(a.label)
        for ((official, pkgs) in OFFICIAL) {
            if (a.pkg in pkgs) continue
            if (name == official) {
                flag(Severity.HIGH, "Possible fake of an official app",
                    "Named \"${a.label}\", but the genuine app's package is ${pkgs.first()}.$source")
                break
            }
            if (a.sideloaded && name.contains(official)) {
                flag(Severity.MEDIUM, "Modified or unofficial copy of a known app",
                    "Name contains \"${a.label}\" but isn't the official package and didn't come from a store.")
                break
            }
        }

        // 7. Scam-style APK names.
        if (a.sideloaded) {
            val hit = SCAM_WORDS.firstOrNull { name.contains(it) }
            if (hit != null) {
                val sensitive = a.access.isNotEmpty() || sms
                flag(if (sensitive) Severity.HIGH else Severity.MEDIUM, "Matches common APK-scam naming",
                    "Sideloaded app named \"${a.label}\". Fake KYC, e-challan, reward and loan APKs spread this way. " +
                        "Banks and government departments never ask you to install an APK.")
            }
        }
        return out
    }
}
