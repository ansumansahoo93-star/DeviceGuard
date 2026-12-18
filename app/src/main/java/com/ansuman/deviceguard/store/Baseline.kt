package com.ansuman.deviceguard.store

import com.ansuman.deviceguard.scan.AppInfo
import org.json.JSONArray
import org.json.JSONObject

data class AppRecord(
    val pkg: String,
    val label: String,
    val certs: Set<String>,
    val installer: String?,
    val granted: Set<String>,
    val versionCode: Long,
)

/** A trusted snapshot of the phone's user-installed apps. Never leaves the device unencrypted. */
data class Baseline(
    val createdAt: Long,
    val selfCert: Set<String>,
    val apps: Map<String, AppRecord>,
) {
    fun toJson(): String = JSONObject().apply {
        put("v", 1)
        put("createdAt", createdAt)
        put("selfCert", JSONArray(selfCert.toList()))
        put("apps", JSONArray().apply {
            apps.values.forEach { r ->
                put(JSONObject().apply {
                    put("pkg", r.pkg)
                    put("label", r.label)
                    put("certs", JSONArray(r.certs.toList()))
                    put("installer", r.installer ?: JSONObject.NULL)
                    put("granted", JSONArray(r.granted.toList()))
                    put("versionCode", r.versionCode)
                })
            }
        })
    }.toString()

    companion object {
        fun from(apps: List<AppInfo>, selfPkg: String): Baseline = Baseline(
            createdAt = System.currentTimeMillis(),
            selfCert = apps.firstOrNull { it.pkg == selfPkg }?.certSha256.orEmpty(),
            apps = apps.filter { !it.isSystem }.associate {
                it.pkg to AppRecord(it.pkg, it.label, it.certSha256, it.installer, it.grantedDangerous, it.versionCode)
            },
        )

        fun fromJson(s: String): Baseline {
            val o = JSONObject(s)
            require(o.optInt("v") == 1) { "Unsupported baseline version" }
            val arr = o.getJSONArray("apps")
            val apps = (0 until arr.length()).map { i ->
                val a = arr.getJSONObject(i)
                AppRecord(
                    pkg = a.getString("pkg"),
                    label = a.optString("label", a.getString("pkg")),
                    certs = a.getJSONArray("certs").strings(),
                    installer = if (a.isNull("installer")) null else a.getString("installer"),
                    granted = a.getJSONArray("granted").strings(),
                    versionCode = a.optLong("versionCode"),
                )
            }.associateBy { it.pkg }
            return Baseline(o.getLong("createdAt"), o.getJSONArray("selfCert").strings(), apps)
        }

        private fun JSONArray.strings(): Set<String> = (0 until length()).map { getString(it) }.toSet()
    }
}
