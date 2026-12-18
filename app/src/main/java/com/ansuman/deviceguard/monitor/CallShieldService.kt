package com.ansuman.deviceguard.monitor

import android.content.Context
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection
import com.ansuman.deviceguard.scan.CallRules

/**
 * Call shield: Android passes every incoming call from a number that is NOT in your contacts here
 * first. International scam calls, spoofed caller IDs and your blocked numbers are rejected before
 * the phone rings. Your contacts are never screened. Nothing is sent anywhere.
 */
class CallShieldService : CallScreeningService() {

    override fun onScreenCall(details: Call.Details) {
        val incoming = Build.VERSION.SDK_INT < 29 || details.callDirection == Call.Details.DIRECTION_INCOMING
        if (!incoming) { respondToCall(details, CallResponse.Builder().build()); return }

        val number = details.handle?.schemeSpecificPart
        val spoofed = Build.VERSION.SDK_INT >= 30 &&
            details.callerNumberVerificationStatus == Connection.VERIFICATION_STATUS_FAILED
        val d = CallRules.decide(number, spoofed, settings(this))

        val response = CallResponse.Builder()
        if (d.action == CallRules.Action.BLOCK) {
            response.setDisallowCall(true).setRejectCall(true).setSkipNotification(false).setSkipCallLog(false)
            Alerts.alert(this, 7100, "Call blocked", "${number ?: "Hidden number"}: ${d.reason}.")
        } else if (d.action == CallRules.Action.WARN) {
            Alerts.alert(this, 7200, "Caution: ${number ?: "hidden number"}",
                "${d.reason}. Never share an OTP, PIN or card number on a call, and never install an app a caller asks for.")
        }
        respondToCall(details, response.build())
    }

    companion object {
        private const val PREFS = "call_shield"

        fun settings(ctx: Context): CallRules.Settings {
            val p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            return CallRules.Settings(
                blockInternational = p.getBoolean("intl", true),
                blockSpoofed = p.getBoolean("spoofed", true),
                blockPromotional = p.getBoolean("promo", false),
                blocked = p.getStringSet("blocked", emptySet()).orEmpty(),
            )
        }

        fun save(ctx: Context, s: CallRules.Settings) {
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean("intl", s.blockInternational).putBoolean("spoofed", s.blockSpoofed)
                .putBoolean("promo", s.blockPromotional).putStringSet("blocked", s.blocked).apply()
        }
    }
}
