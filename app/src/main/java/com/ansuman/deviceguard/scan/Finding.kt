package com.ansuman.deviceguard.scan

/** Ordered most to least serious, so `severity <= Severity.MEDIUM` means "MEDIUM or worse". */
enum class Severity { HIGH, MEDIUM, LOW, INFO }

enum class Category(val label: String) {
    THREATS("Threat patterns (correlated)"),
    PERMISSIONS("Dangerous permissions & special access"),
    INSTALLS("Suspicious installs"),
    TAMPER("Tamper signals & hardware attestation"),
    NETWORK("Network & certificates"),
    INTEGRITY("Baseline & backup integrity"),
}

data class Finding(
    val category: Category,
    val severity: Severity,
    val title: String,
    val detail: String,
    val packageName: String? = null,
    val appLabel: String? = null,
) {
    /** Stable identity, used to notify only about findings that are new. */
    val key: String get() = "${category.name}|$title|${packageName.orEmpty()}"
}

data class ScanResult(
    val findings: List<Finding>,
    val score: Int,
    val appCount: Int,
    val hasBaseline: Boolean,
    val scannedAt: Long,
    val durationMs: Long,
)

object Scoring {
    /** 100 minus 20 per HIGH and 5 per MEDIUM finding, ignoring risks the user has explicitly accepted. */
    fun score(findings: List<Finding>, accepted: Set<String> = emptySet()): Int {
        val active = findings.filter { it.key !in accepted }
        val high = active.count { it.severity == Severity.HIGH }
        val med = active.count { it.severity == Severity.MEDIUM }
        return (100 - high * 20 - med * 5).coerceIn(0, 100)
    }
}
