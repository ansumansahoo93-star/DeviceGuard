package com.ansuman.deviceguard.scan

/** Decides what to do with an incoming call from a number that is NOT in your contacts. Pure logic, unit-tested. */
object CallRules {

    data class Settings(
        val blockInternational: Boolean = true,
        val blockSpoofed: Boolean = true,
        val blockPromotional: Boolean = false,
        val blocked: Set<String> = emptySet(),
    )

    enum class Action { ALLOW, WARN, BLOCK }
    data class Decision(val action: Action, val reason: String)

    /** Keeps digits and a leading +, and normalises Indian numbers to +91XXXXXXXXXX. */
    fun normalise(raw: String): String {
        val plus = raw.trim().startsWith("+")
        var d = raw.filter { it.isDigit() }
        if (plus) return "+$d"
        if (d.startsWith("00")) return "+" + d.drop(2)
        if (d.length == 11 && d.startsWith("0")) d = d.drop(1)
        if (d.length == 12 && d.startsWith("91")) return "+$d"
        return if (d.length == 10) "+91$d" else d
    }

    fun decide(raw: String?, verificationFailed: Boolean, s: Settings): Decision {
        if (raw.isNullOrBlank()) return Decision(Action.WARN, "Hidden number")
        val n = normalise(raw)
        if (n in s.blocked.map(::normalise)) return Decision(Action.BLOCK, "On your block list")
        if (verificationFailed && s.blockSpoofed) {
            return Decision(Action.BLOCK, "The network reports this caller ID is faked")
        }
        if (n.startsWith("+") && !n.startsWith("+91")) {
            return if (s.blockInternational) Decision(Action.BLOCK, "International number (${n.take(4)}…) not in your contacts")
            else Decision(Action.WARN, "International number — banks and government offices in India never call from abroad")
        }
        val local = n.removePrefix("+91")
        // TRAI: promotional calls must come from the 140 series.
        if (local.startsWith("140")) {
            return if (s.blockPromotional) Decision(Action.BLOCK, "Telemarketing (140 series)")
            else Decision(Action.WARN, "Telemarketing (140 series)")
        }
        return Decision(Action.ALLOW, "")
    }
}
