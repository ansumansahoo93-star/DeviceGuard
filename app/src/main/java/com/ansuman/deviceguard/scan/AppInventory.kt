package com.ansuman.deviceguard.scan

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.content.pm.Signature
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/** Snapshot of one installed app — everything the scanners need, read once. */
data class AppInfo(
    val pkg: String,
    val label: String,
    val isSystem: Boolean,
    val uid: Int,
    val flags: Int,
    val targetSdk: Int,
    val firstInstallTime: Long,
    val lastUpdateTime: Long,
    val apkPath: String?,
    val versionCode: Long,
    val installer: String?,
    val requested: Set<String>,
    val grantedDangerous: Set<String>,
    val certSha256: Set<String>,
    val hasLauncher: Boolean,
)

/**
 * Speed notes (v0.2):
 *  - one getInstalledPackages() call for everything;
 *  - one queryIntentActivities() call for launcher icons instead of one lookup per app;
 *  - labels, install source and certificate hashes are only computed for user apps
 *    (system apps were ~80% of the work and never shown by name);
 *  - per-app work runs in parallel on the IO pool.
 */
object AppInventory {

    @Suppress("DEPRECATION")
    suspend fun load(ctx: Context): List<AppInfo> = coroutineScope {
        val pm = ctx.packageManager
        val flags = PackageManager.GET_PERMISSIONS or
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES

        val launchable: Set<String> = pm.queryIntentActivities(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0,
        ).mapTo(HashSet()) { it.activityInfo.packageName }

        val dangerousCache = ConcurrentHashMap<String, Boolean>()
        fun isDangerous(perm: String): Boolean = dangerousCache.getOrPut(perm) {
            try {
                val info = pm.getPermissionInfo(perm, 0)
                val base = if (Build.VERSION.SDK_INT >= 28) info.protection
                else info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE
                base == PermissionInfo.PROTECTION_DANGEROUS
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }

        fun build(pi: PackageInfo): AppInfo? {
            val ai: ApplicationInfo = pi.applicationInfo ?: return null
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val detailed = !isSystem || pi.packageName == ctx.packageName

            val granted = HashSet<String>()
            val reqPerms = pi.requestedPermissions
            val reqFlags = pi.requestedPermissionsFlags
            if (reqPerms != null && reqFlags != null) {
                for (i in reqPerms.indices) {
                    if ((reqFlags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 && isDangerous(reqPerms[i])) {
                        granted += reqPerms[i]
                    }
                }
            }
            return AppInfo(
                pkg = pi.packageName,
                label = if (detailed) runCatching { ai.loadLabel(pm).toString() }.getOrDefault(pi.packageName) else pi.packageName,
                isSystem = isSystem,
                uid = ai.uid,
                flags = ai.flags,
                targetSdk = ai.targetSdkVersion,
                firstInstallTime = pi.firstInstallTime,
                lastUpdateTime = pi.lastUpdateTime,
                apkPath = if (detailed) ai.sourceDir else null,
                versionCode = if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else pi.versionCode.toLong(),
                installer = if (detailed) installerOf(pm, pi.packageName) else null,
                requested = reqPerms?.toSet().orEmpty(),
                grantedDangerous = granted,
                certSha256 = if (detailed) signersOf(pi).map(::sha256).toSet() else emptySet(),
                hasLauncher = pi.packageName in launchable,
            )
        }

        val pkgs = pm.getInstalledPackages(flags)
        val chunk = (pkgs.size / 4).coerceAtLeast(1)
        pkgs.chunked(chunk)
            .map { part -> async(Dispatchers.IO) { part.mapNotNull(::build) } }
            .awaitAll()
            .flatten()
    }

    @Suppress("DEPRECATION")
    private fun installerOf(pm: PackageManager, pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else pm.getInstallerPackageName(pkg)
    } catch (e: Exception) {
        null
    }

    /** Current signing certificates (not past rotated keys). */
    @Suppress("DEPRECATION")
    private fun signersOf(pi: PackageInfo): List<Signature> =
        if (Build.VERSION.SDK_INT >= 28) pi.signingInfo?.apkContentsSigners?.toList().orEmpty()
        else pi.signatures?.toList().orEmpty()

    private fun sha256(sig: Signature): String =
        MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
            .joinToString("") { "%02x".format(it) }
}
