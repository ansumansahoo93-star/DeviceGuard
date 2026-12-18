package com.ansuman.deviceguard

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.ClipData
import android.content.ClipboardManager
import com.ansuman.deviceguard.monitor.CallShieldService
import com.ansuman.deviceguard.monitor.GuardService
import com.ansuman.deviceguard.monitor.MonitorWorker
import com.ansuman.deviceguard.monitor.Notifier
import com.ansuman.deviceguard.scan.*
import com.ansuman.deviceguard.store.AcceptedRisks
import com.ansuman.deviceguard.store.Baseline
import com.ansuman.deviceguard.store.BackupCodec
import com.ansuman.deviceguard.store.BlocklistStore
import com.ansuman.deviceguard.store.SecureStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.AEADBadTagException

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Findings reveal what's on the phone: block screenshots and the recent-apps thumbnail.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // Text shared in from WhatsApp/SMS ("Share → Device Guard") opens the message checker.
        val shared = intent?.takeIf { it.action == Intent.ACTION_SEND }?.getStringExtra(Intent.EXTRA_TEXT)
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                Surface(Modifier.fillMaxSize()) { DeviceGuardScreen(shared) }
            }
        }
    }
}

private enum class PassMode { EXPORT, IMPORT }

@Composable
private fun DeviceGuardScreen(sharedText: String? = null) {
    val ctx = LocalContext.current
    val app = ctx.applicationContext
    val scope = rememberCoroutineScope()
    val store = remember { SecureStore(app) }

    var result by remember { mutableStateOf<ScanResult?>(null) }
    var accepted by remember { mutableStateOf(AcceptedRisks.load(app)) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var passMode by remember { mutableStateOf<PassMode?>(null) }
    var pendingUri by remember { mutableStateOf<Uri?>(null) }
    var confirmTrust by remember { mutableStateOf(false) }
    var monitoring by remember { mutableStateOf(MonitorWorker.isEnabled(app)) }
    var live by remember { mutableStateOf(GuardService.isEnabled(app)) }
    var showAccepted by remember { mutableStateOf(false) }
    var checkerText by remember { mutableStateOf(sharedText) }

    fun scan() = scope.launch {
        busy = true
        result = try {
            withContext(Dispatchers.Default) { Scanner.run(app, store) }.also { Notifier.remember(app, it) }
        } catch (e: Exception) {
            message = "Scan failed: ${e.message}"; result
        }
        busy = false
    }
    LaunchedEffect(Unit) { scan() }

    val notifPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) message = "Monitoring is on, but alerts can't show until you allow notifications in Settings."
    }
    fun askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
    fun setMonitoring(on: Boolean) {
        MonitorWorker.setEnabled(app, on)
        monitoring = on
        if (on) askNotifications()
    }
    fun setLive(on: Boolean) {
        if (on) askNotifications()
        message = try {
            GuardService.setEnabled(app, on); live = on
            if (on) "Live protection on: you'll be alerted within seconds of a risky install or access grant." else null
        } catch (e: Exception) { "Couldn't start live protection: ${e.message}" }
    }
    fun safeDns() {
        app.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Private DNS", NetworkScanner.SAFE_DNS))
        message = "Copied ${NetworkScanner.SAFE_DNS}. In Settings, open Private DNS (often under Network & internet or Connections → More), choose \"Private DNS provider hostname\", paste, and save."
        runCatching { ctx.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
    }

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        if (uri != null) { pendingUri = uri; passMode = PassMode.EXPORT }
    }
    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) { pendingUri = uri; passMode = PassMode.IMPORT }
    }
    val threatListLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            message = withContext(Dispatchers.IO) {
                try {
                    val text = app.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) } ?: error("Could not open file")
                    val hashes = Blocklist.parse(text)
                    if (hashes.isEmpty()) "No SHA-256 hashes found in that file."
                    else { BlocklistStore.save(app, hashes); "Threat list loaded: ${hashes.size} hashes. Rescanning." }
                } catch (e: Exception) { "Failed: ${e.message}" }
            }
            scan()
        }
    }

    fun runBackup(mode: PassMode, pass: CharArray) {
        val uri = pendingUri ?: return
        scope.launch {
            busy = true
            message = withContext(Dispatchers.IO) {
                try {
                    when (mode) {
                        PassMode.EXPORT -> {
                            val json = store.load() ?: return@withContext "Set a baseline first (\"Trust current state\")."
                            val blob = BackupCodec.encrypt(json, pass)
                            app.contentResolver.openOutputStream(uri)?.use { it.write(blob) } ?: error("Could not open file")
                            "Encrypted backup saved. Without the passphrase it cannot be read or altered undetected."
                        }
                        PassMode.IMPORT -> {
                            val blob = app.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: error("Could not open file")
                            val json = BackupCodec.decrypt(blob, pass)
                            Baseline.fromJson(json) // validate structure before trusting it
                            store.save(json)
                            "Backup verified and restored. Rescanning against it."
                        }
                    }
                } catch (e: AEADBadTagException) {
                    "Backup FAILED integrity check: wrong passphrase, or the file was modified."
                } catch (e: Exception) {
                    "Failed: ${e.message}"
                } finally {
                    pass.fill('\u0000')
                }
            }
            busy = false
            if (mode == PassMode.IMPORT) scan()
        }
    }

    val all = result?.findings.orEmpty()
    val active = all.filter { it.key !in accepted }
    val acceptedFindings = all.filter { it.key in accepted }

    LazyColumn(
        Modifier.fillMaxSize().padding(horizontal = 16.dp),
        contentPadding = PaddingValues(vertical = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item { Header(result, active, Scoring.score(all, accepted), busy) }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { scan() }, enabled = !busy, modifier = Modifier.weight(1f)) { Text("Scan") }
                OutlinedButton(onClick = { confirmTrust = true }, enabled = !busy, modifier = Modifier.weight(1f)) { Text("Trust current state") }
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { exportLauncher.launch("device-guard-baseline.dgbk") }, enabled = !busy, modifier = Modifier.weight(1f)) { Text("Export backup") }
                OutlinedButton(onClick = { importLauncher.launch(arrayOf("*/*")) }, enabled = !busy, modifier = Modifier.weight(1f)) { Text("Restore backup") }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { threatListLauncher.launch(arrayOf("text/*", "application/octet-stream", "*/*")) }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                Text("Import threat list (SHA-256 hashes)")
            }
        }
        item {
            Text("Protection", fontWeight = FontWeight.Bold, fontSize = 17.sp, modifier = Modifier.padding(top = 8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text("Live protection", fontWeight = FontWeight.SemiBold)
                    Text("Alerts within seconds when an app is installed or gets screen, notification or certificate access, with one-tap uninstall.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = live, onCheckedChange = { setLive(it) })
            }
            Spacer(Modifier.height(8.dp))
            Button(onClick = { checkerText = "" }, modifier = Modifier.fillMaxWidth()) { Text("Check a message or link") }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { safeDns() }, modifier = Modifier.fillMaxWidth()) { Text("Block phishing sites (set safe DNS)") }
        }
        item { CallShieldCard() }
        item { MoneySafetyChecklist() }
        item {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.weight(1f)) {
                    Text("Background monitoring", fontWeight = FontWeight.SemiBold)
                    Text("Checks every 6 h, scans only when apps change, alerts on new HIGH risks.", style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = monitoring, onCheckedChange = { setMonitoring(it) })
            }
        }
        message?.let { m -> item { Text(m, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary) } }

        for (cat in Category.entries) {
            val inCat = active.filter { it.category == cat }
            item { Text("${cat.label} (${inCat.size})", fontWeight = FontWeight.Bold, fontSize = 17.sp, modifier = Modifier.padding(top = 12.dp)) }
            if (inCat.isEmpty() && result != null) item { Text("Nothing flagged.", style = MaterialTheme.typography.bodyMedium) }
            items(inCat, key = { it.key }) { f ->
                FindingCard(f, actionLabel = if (f.severity == Severity.INFO) null else "Accept risk") {
                    accepted = AcceptedRisks.set(app, f.key, true)
                }
            }
        }

        if (acceptedFindings.isNotEmpty()) {
            item {
                TextButton(onClick = { showAccepted = !showAccepted }) {
                    Text("${if (showAccepted) "Hide" else "Show"} accepted risks (${acceptedFindings.size})")
                }
            }
            if (showAccepted) items(acceptedFindings, key = { "acc:" + it.key }) { f ->
                FindingCard(f, actionLabel = "Undo accept") { accepted = AcceptedRisks.set(app, f.key, false) }
            }
        }
        item {
            Text(
                "Everything stays on this phone. The app has no internet permission, so it cannot send data anywhere.",
                style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 16.dp),
            )
        }
    }

    if (confirmTrust) {
        AlertDialog(
            onDismissRequest = { confirmTrust = false },
            title = { Text("Trust the current state?") },
            text = { Text("Only do this after you've dealt with every HIGH finding. Future scans will flag anything that changes from now.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmTrust = false
                    scope.launch {
                        busy = true
                        message = try {
                            withContext(Dispatchers.Default) { Scanner.trustCurrentState(app, store) }
                            "Baseline saved (encrypted, on this phone only). Export a backup to keep it safe."
                        } catch (e: Exception) { "Could not save baseline: ${e.message}" }
                        busy = false
                        scan()
                    }
                }) { Text("Trust") }
            },
            dismissButton = { TextButton(onClick = { confirmTrust = false }) { Text("Cancel") } },
        )
    }

    checkerText?.let { initial -> MessageCheckerDialog(initial) { checkerText = null } }

    passMode?.let { mode ->
        PassphraseDialog(mode, onDismiss = { passMode = null }) { pass -> passMode = null; runBackup(mode, pass) }
    }
}

@Composable
private fun Header(result: ScanResult?, active: List<Finding>, score: Int, busy: Boolean) {
    Column {
        Text("Device Guard", fontSize = 28.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(4.dp))
        when {
            busy && result == null -> Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp); Spacer(Modifier.width(8.dp)); Text("Scanning…")
            }
            result != null -> {
                val high = active.count { it.severity == Severity.HIGH }
                val med = active.count { it.severity == Severity.MEDIUM }
                Text("Hardening score: $score/100", fontSize = 20.sp, color = scoreColor(score), fontWeight = FontWeight.SemiBold)
                Text("$high high · $med medium · ${result.appCount} apps in ${"%.1f".format(result.durationMs / 1000.0)} s" +
                    if (result.hasBaseline) " · baseline active" else " · no baseline")
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth().padding(top = 6.dp))
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FindingCard(f: Finding, actionLabel: String?, onAction: () -> Unit) {
    val ctx = LocalContext.current
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    f.severity.name, color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold,
                    modifier = Modifier.background(severityColor(f.severity), RoundedCornerShape(4.dp)).padding(horizontal = 6.dp, vertical = 2.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(f.title, fontWeight = FontWeight.SemiBold)
            }
            f.appLabel?.let { Text("$it  ·  ${f.packageName}", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp)) }
            Text(f.detail, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
            FlowRow {
                f.packageName?.let { pkg ->
                    TextButton(onClick = {
                        runCatching {
                            ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", pkg, null)))
                        }
                    }) { Text("App settings") }
                }
                Fixes.forFinding(f)?.let { (label, intent) ->
                    TextButton(onClick = { runCatching { ctx.startActivity(intent) } }) { Text(label, fontWeight = FontWeight.Bold) }
                }
                actionLabel?.let { TextButton(onClick = onAction) { Text(it) } }
            }
        }
    }
}

/** Call shield: blocks international, spoofed and blocked numbers that aren't in your contacts, before the phone rings. */
@Composable
private fun CallShieldCard() {
    val ctx = LocalContext.current
    val app = ctx.applicationContext
    if (Build.VERSION.SDK_INT < 29) return
    val rm = remember { ctx.getSystemService(android.app.role.RoleManager::class.java) }
    var held by remember { mutableStateOf(rm?.isRoleHeld(android.app.role.RoleManager.ROLE_CALL_SCREENING) == true) }
    var st by remember { mutableStateOf(CallShieldService.settings(app)) }
    var number by remember { mutableStateOf("") }
    val roleLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        held = rm?.isRoleHeld(android.app.role.RoleManager.ROLE_CALL_SCREENING) == true
    }
    fun update(n: CallRules.Settings) { st = n; CallShieldService.save(app, n) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("Call shield", fontWeight = FontWeight.Bold)
            Text("Rejects scam calls before your phone rings. Your saved contacts are never blocked.", style = MaterialTheme.typography.bodySmall)
            if (!held) {
                Button(onClick = {
                    rm?.let { roleLauncher.launch(it.createRequestRoleIntent(android.app.role.RoleManager.ROLE_CALL_SCREENING)) }
                }, modifier = Modifier.padding(top = 6.dp)) { Text("Turn on call shield") }
            } else {
                Text("On", color = Color(0xFF2E7D32), fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 4.dp))
                @Composable
                fun toggle(label: String, value: Boolean, onChange: (Boolean) -> Unit) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text(label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = value, onCheckedChange = onChange)
                    }
                }
                toggle("Block international numbers", st.blockInternational) { update(st.copy(blockInternational = it)) }
                toggle("Block faked caller IDs", st.blockSpoofed) { update(st.copy(blockSpoofed = it)) }
                toggle("Block telemarketing (140…)", st.blockPromotional) { update(st.copy(blockPromotional = it)) }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(number, { number = it }, label = { Text("Block a number") }, singleLine = true, modifier = Modifier.weight(1f))
                    TextButton(onClick = {
                        if (number.count { it.isDigit() } >= 5) { update(st.copy(blocked = st.blocked + CallRules.normalise(number))); number = "" }
                    }) { Text("Add") }
                }
                if (st.blocked.isNotEmpty()) Text("Blocked: ${st.blocked.joinToString()}", style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

/**
 * The ways money leaves an account "without any OTP" in India, and the one-tap step that closes each.
 * These live outside the phone's apps (SIM, Aadhaar, telecom), so the app can't check them itself.
 */
@Composable
private fun MoneySafetyChecklist() {
    val ctx = LocalContext.current
    var open by remember { mutableStateOf(false) }
    fun go(i: Intent) = runCatching { ctx.startActivity(i) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Money safety: \"debited without OTP\"", fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                TextButton(onClick = { open = !open }) { Text(if (open) "Hide" else "Show") }
            }
            if (open) {
                @Composable
                fun step(title: String, why: String, label: String, intent: Intent) {
                    Text(title, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(top = 8.dp))
                    Text(why, style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { go(intent) }) { Text(label) }
                }
                step("1. Lock your Aadhaar fingerprints",
                    "AePS fraud withdraws cash with copied fingerprints and needs no OTP. Locking biometrics stops it; unlock only when you need it.",
                    "Open UIDAI (Lock/Unlock Biometrics)", Intent(Intent.ACTION_VIEW, Uri.parse("https://myaadhaar.uidai.gov.in/")))
                step("2. Check your calls aren't being forwarded",
                    "Scammers ask you to dial a code that forwards your calls, so OTP calls reach them. This opens *#21# in the dialer — press call. If anything says \"forwarded\", dial ##002# to cancel all forwarding.",
                    "Check call forwarding", Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode("*#21#"))))
                step("3. Watch for sudden \"No service\"",
                    "If your SIM suddenly loses network for no reason, it may have been swapped to a fraudster's SIM. Call your operator from another phone at once.",
                    "Open network settings", Intent(Settings.ACTION_WIRELESS_SETTINGS))
                step("4. Install every system update",
                    "Rare \"zero-click\" attacks need no tap at all, and are fixed by updates. Device Guard already warns when your patch is old.",
                    "Open settings", Intent(Settings.ACTION_SETTINGS))
                step("5. If money is taken: call 1930 immediately",
                    "The national cyber-fraud helpline can freeze money in transit. The first hour matters most. Then report at cybercrime.gov.in.",
                    "Call 1930", Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930")))
            }
        }
    }
}

@Composable
private fun MessageCheckerDialog(initial: String, onDismiss: () -> Unit) {
    var text by remember { mutableStateOf(initial) }
    var result by remember { mutableStateOf(if (initial.isNotBlank()) LinkChecker.check(initial) else null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Check a message or link") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Paste a suspicious SMS, WhatsApp message or link. Tip: in WhatsApp or Messages, long-press → Share → Device Guard. Checked on this phone only; nothing is sent anywhere.",
                    style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(text, { text = it; result = null }, label = { Text("Message or link") }, minLines = 3, maxLines = 8, modifier = Modifier.fillMaxWidth())
                result?.let { r ->
                    val color = when (r.verdict) {
                        LinkChecker.Verdict.DANGEROUS -> Color(0xFFC62828)
                        LinkChecker.Verdict.SUSPICIOUS -> Color(0xFFEF6C00)
                        LinkChecker.Verdict.NO_SIGNS -> Color(0xFF616161)
                    }
                    Text(r.verdict.label, color = color, fontWeight = FontWeight.Bold)
                    r.reasons.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
                    if (r.verdict != LinkChecker.Verdict.NO_SIGNS) {
                        Text("Don't click, call back or reply. To check with your bank, use the number on your card or passbook, not one in the message. Report fraud on 1930 or cybercrime.gov.in.",
                            style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = { result = LinkChecker.check(text) }, enabled = text.isNotBlank()) { Text("Check") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } },
    )
}

@Composable
private fun PassphraseDialog(mode: PassMode, onDismiss: () -> Unit, onConfirm: (CharArray) -> Unit) {
    var p1 by remember { mutableStateOf("") }
    var p2 by remember { mutableStateOf("") }
    val export = mode == PassMode.EXPORT
    val ok = if (export) p1.length >= 10 && p1 == p2 else p1.isNotEmpty()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (export) "Protect backup" else "Unlock backup") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (export) Text("At least 10 characters. There is no recovery if you forget it.")
                OutlinedTextField(p1, { p1 = it }, label = { Text("Passphrase") }, singleLine = true, visualTransformation = PasswordVisualTransformation())
                if (export) OutlinedTextField(p2, { p2 = it }, label = { Text("Repeat passphrase") }, singleLine = true, visualTransformation = PasswordVisualTransformation())
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(p1.toCharArray()) }, enabled = ok) { Text("OK") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

private fun severityColor(s: Severity) = when (s) {
    Severity.HIGH -> Color(0xFFC62828)
    Severity.MEDIUM -> Color(0xFFEF6C00)
    Severity.LOW -> Color(0xFF616161)
    Severity.INFO -> Color(0xFF1565C0)
}

private fun scoreColor(score: Int) = when {
    score >= 80 -> Color(0xFF2E7D32)
    score >= 50 -> Color(0xFFEF6C00)
    else -> Color(0xFFC62828)
}
