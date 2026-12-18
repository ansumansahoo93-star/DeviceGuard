package com.ansuman.deviceguard.scan

/**
 * Offline check of a suspicious SMS, WhatsApp message or link the user pastes or shares in.
 * Never says "safe" — only "no known warning signs" — because a clean result proves nothing.
 */
object LinkChecker {

    enum class Verdict(val label: String) {
        DANGEROUS("Dangerous — very likely a scam"),
        SUSPICIOUS("Suspicious — don't click or reply"),
        NO_SIGNS("No known warning signs (that doesn't prove it's safe)"),
    }

    data class Result(val verdict: Verdict, val reasons: List<String>, val urls: List<String>)

    private val URL = Regex("""(?i)\b((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s<>"']*)?)""")
    private val IP_URL = Regex("""(?i)\bhttps?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s<>"']*)?""")
    private val IP_HOST = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "t.ly", "rb.gy", "shorturl.at", "tiny.cc",
        "ow.ly", "rebrand.ly", "s.id", "t.co", "goo.su", "v.gd", "shorte.st", "bitly.cx",
    )
    private val RISKY_TLDS = setOf(
        "xyz", "top", "club", "online", "site", "shop", "icu", "buzz", "click", "live", "cfd",
        "sbs", "rest", "monster", "quest", "cyou", "lol", "zip", "mov", "work", "support",
    )

    /** Brand word in the address → the domains that genuinely belong to it. */
    private val BRANDS: Map<String, List<String>> = mapOf(
        "sbi" to listOf("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"),
        "bankofbaroda" to listOf("bankofbaroda.in", "bankofbaroda.com", "bankofbaroda.bank.in"),
        "bob" to listOf("bankofbaroda.in", "bankofbaroda.com", "bobcard.co.in", "bankofbaroda.bank.in"),
        "hdfc" to listOf("hdfcbank.com", "hdfc.com", "hdfcbank.bank.in"),
        "icici" to listOf("icicibank.com", "icici.bank.in"),
        "axis" to listOf("axisbank.com", "axis.bank.in"),
        "paytm" to listOf("paytm.com", "paytm.in"),
        "phonepe" to listOf("phonepe.com"),
        "npci" to listOf("npci.org.in"),
        "incometax" to listOf("incometax.gov.in"),
        "epf" to listOf("epfindia.gov.in"),
        "uidai" to listOf("uidai.gov.in"),
        "aadhaar" to listOf("uidai.gov.in"),
        "parivahan" to listOf("parivahan.gov.in"),
        "echallan" to listOf("parivahan.gov.in"),
        "indiapost" to listOf("indiapost.gov.in"),
        "tnebnet" to listOf("tnebnet.org"),
        "tpcentralodisha" to listOf("tpcentralodisha.com"),
    )

    private val PHRASES_HIGH = listOf(
        "upi pin" to "Asks for your UPI PIN. You never need a PIN to RECEIVE money — only to send it.",
        "ओटीपी" to "Asks about an OTP. No bank, courier or official ever needs your OTP.",
        "ଓଟିପି" to "Asks about an OTP. No bank, courier or official ever needs your OTP.",
        "share otp" to "Asks you to share an OTP. No bank, courier or official ever needs your OTP.",
        "otp share" to "Asks you to share an OTP. No bank, courier or official ever needs your OTP.",
        "anydesk" to "Mentions AnyDesk: scammers use screen-sharing apps to watch you enter your PIN.",
        "teamviewer" to "Mentions TeamViewer: scammers use screen-sharing apps to watch you enter your PIN.",
        "rustdesk" to "Mentions RustDesk: scammers use screen-sharing apps to watch you enter your PIN.",
        "screen share" to "Asks you to share your screen — a classic way to steal OTPs and PINs.",
        "digital arrest" to "\"Digital arrest\" does not exist in Indian law. This is a known extortion scam.",
        ".apk" to "Links to an APK file. Installing APKs from messages is how most banking malware arrives.",
    )
    private val PHRASES_MEDIUM = listOf(
        "kyc" to "Mentions KYC — fake \"KYC update\" messages are the most common bank scam.",
        "account will be blocked" to "Threatens to block your account — pressure to act without thinking.",
        "account blocked" to "Threatens to block your account — pressure to act without thinking.",
        "suspended" to "Says something is suspended — pressure to act without thinking.",
        "electricity" to "Electricity disconnection messages are a common scam; your provider won't ask you to call a mobile number.",
        "disconnected" to "Threatens disconnection — pressure to act without thinking.",
        "within 24 hours" to "Gives a short deadline — scammers rush you so you don't check.",
        "today itself" to "Gives a short deadline — scammers rush you so you don't check.",
        "refund" to "Offers a refund — fake refunds are used to get you to approve a payment.",
        "cashback" to "Offers cashback — often a disguised UPI collect request.",
        "reward" to "Offers a reward — reward points scams lead to fake bank sites.",
        "lottery" to "Lottery or prize — you can't win something you never entered.",
        "you have won" to "Prize claim — you can't win something you never entered.",
        "customs" to "Customs/parcel fee demand — a common courier scam.",
        "parcel" to "Parcel problem message — a common courier scam.",
        "courier" to "Courier problem message — often leads to fake payment pages.",
        "work from home" to "Work-from-home offer — task/job scams end with you paying to \"withdraw\".",
        "like videos" to "Paid tasks for liking videos — a known task scam.",
        "part time job" to "Part-time job offer — task scams end with you paying to \"withdraw\".",
        "guaranteed return" to "Guaranteed returns — real investments never guarantee them.",
        "double your money" to "Promises to double money — always a scam.",
        "pan card" to "PAN update messages are a common way to reach fake bank pages.",
        "band ho jayega" to "Threatens your account will be closed — pressure tactic.",
        "turant" to "Says \"immediately\" — pressure to act without thinking.",
        // Hindi
        "केवाईसी" to "Mentions KYC — fake \"KYC update\" messages are the most common bank scam.",
        "खाता बंद" to "Threatens to close your account — pressure tactic.",
        "इनाम" to "Offers a prize — you can't win something you never entered.",
        "लॉटरी" to "Lottery or prize — you can't win something you never entered.",
        "बिजली" to "Electricity disconnection messages are a common scam.",
        // Odia
        "କେୱାଇସି" to "Mentions KYC — fake \"KYC update\" messages are the most common bank scam.",
        "ଖାତା ବନ୍ଦ" to "Threatens to close your account — pressure tactic.",
        "ପୁରସ୍କାର" to "Offers a prize — you can't win something you never entered.",
        "ବିଦ୍ୟୁତ" to "Electricity disconnection messages are a common scam.",
    )

    fun check(text: String): Result {
        val lower = text.lowercase()
        val high = mutableListOf<String>()
        val medium = mutableListOf<String>()

        val urls = (IP_URL.findAll(text) + URL.findAll(text)).map { it.value.trimEnd('.', ',', ')', '!') }.distinct().toList()

        for (u in urls) {
            val noScheme = u.substringAfter("://")
            val host = noScheme.substringBefore('/').substringBefore(':').lowercase().removePrefix("www.")
            val path = noScheme.substringAfter('/', "").lowercase()
            val tld = host.substringAfterLast('.')

            if (host in SHORTENERS) medium += "$host is a link shortener: it hides where the link really goes."
            if (IP_HOST.matches(host)) high += "$host is a bare IP address. Real banks and government sites never use these."
            if (host.contains("xn--")) high += "$host uses look-alike letters (punycode) to imitate another site."
            if (tld in RISKY_TLDS) medium += "$host uses a .$tld address, common in scam sites."
            if (u.startsWith("http://", ignoreCase = true)) medium += "$host isn't encrypted (http, not https)."
            if (path.endsWith(".apk") || host.endsWith(".apk")) high += "This link downloads an app (APK). Never install apps from messages."

            val hostWord = host.replace("-", "").replace(".", "")
            for ((brand, official) in BRANDS) {
                if (!hostWord.contains(brand)) continue
                val genuine = official.any { host == it || host.endsWith(".$it") }
                if (!genuine) {
                    high += "$host uses the name \"$brand\" but isn't an official ${brand.uppercase()} address (${official.first()})."
                    break
                }
            }
        }
        for ((p, why) in PHRASES_HIGH) if (lower.contains(p)) high += why
        for ((p, why) in PHRASES_MEDIUM) if (lower.contains(p)) medium += why
        if (Regex("""\b(collect request|approve.{0,20}request)\b""").containsMatchIn(lower)) {
            high += "Asks you to approve a request. Approving a UPI collect request SENDS your money; it never receives it."
        }

        val reasons = (high + medium).distinct()
        val verdict = when {
            high.isNotEmpty() -> Verdict.DANGEROUS
            medium.size >= 2 || (medium.isNotEmpty() && urls.isNotEmpty()) -> Verdict.SUSPICIOUS
            medium.isNotEmpty() -> Verdict.SUSPICIOUS
            else -> Verdict.NO_SIGNS
        }
        return Result(verdict, reasons, urls)
    }
}
