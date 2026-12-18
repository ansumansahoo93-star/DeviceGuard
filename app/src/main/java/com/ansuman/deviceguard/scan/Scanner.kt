package com.ansuman.deviceguard.scan

import android.content.Context
import android.os.SystemClock
import com.ansuman.deviceguard.scan.attest.AttestationScanner
import com.ansuman.deviceguard.store.AcceptedRisks
import com.ansuman.deviceguard.store.Baseline
import com.ansuman.deviceguard.store.BlocklistStore
import com.ansuman.deviceguard.store.SecureStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

object Scanner {

    private const val WEEK_MS = 7L * 24 * 60 * 60 * 1000

    /**
     * Runs every scanner, in parallel where they don't depend on each other:
     *   - system properties (one getprop call) and hardware attestation start immediately,
     *     while the app inventory loads;
     *   - tamper and baseline checks run alongside the permission/install/threat checks.
     */
    suspend fun run(ctx: Context, store: SecureStore): ScanResult = coroutineScope {
        val t0 = SystemClock.elapsedRealtime()

        val propsJob = async(Dispatchers.IO) { Props.dump() }
        val attestJob = async(Dispatchers.IO) { AttestationScanner.attest() }
        val baselineJob = async(Dispatchers.IO) {
            try { store.load()?.let(Baseline::fromJson) to false } catch (e: Exception) { null to true }
        }

        val apps = AppInventory.load(ctx)
        val (baseline, corrupt) = baselineJob.await()

        val integrityJob = async(Dispatchers.Default) { IntegrityScanner.scan(ctx, apps, baseline, corrupt) }
        val props = propsJob.await()
        val tamperJob = async(Dispatchers.Default) { TamperScanner.scan(ctx, apps, props) }
        val networkJob = async(Dispatchers.IO) { NetworkScanner.scan(ctx, apps) }
        val hashJob = async(Dispatchers.IO) { ApkHashScanner.scan(ctx, apps, BlocklistStore.load(ctx)) }

        val perm = PermissionScanner.scan(ctx, apps)
        val risky = perm.findings.filter { it.severity <= Severity.MEDIUM }.mapNotNull { it.packageName }.toSet()
        val install = InstallScanner.scan(ctx, apps, risky)

        val now = System.currentTimeMillis()
        val signals = apps.filter { !it.isSystem && it.pkg != ctx.packageName }.map {
            AppSignals(
                pkg = it.pkg,
                label = it.label,
                sideloaded = it.installer !in InstallScanner.TRUSTED_STORES,
                recent = now - it.firstInstallTime < WEEK_MS,
                hasLauncher = it.hasLauncher,
                granted = it.grantedDangerous,
                access = perm.access[it.pkg].orEmpty(),
            )
        }
        val threats = ThreatRules.evaluate(signals)
        val attest = AttestationScanner.findings(attestJob.await(), props)

        val findings = (hashJob.await() + threats + perm.findings + install + tamperJob.await() + attest + networkJob.await() + integrityJob.await())
            .distinctBy { it.key } // the UI list needs unique keys
            .sortedWith(compareBy({ it.severity }, { it.category }, { it.appLabel ?: "" }))

        val score = Scoring.score(findings, AcceptedRisks.load(ctx))

        ScanResult(findings, score, apps.size, baseline != null, now, SystemClock.elapsedRealtime() - t0)
    }

    /** Accept the current state of the phone as trusted. */
    suspend fun trustCurrentState(ctx: Context, store: SecureStore) {
        val apps = AppInventory.load(ctx)
        store.save(Baseline.from(apps, ctx.packageName).toJson())
    }
}
