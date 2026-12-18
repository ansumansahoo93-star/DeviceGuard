# Device Guard — Android hardening & detection (v0.3)

An on-device security scanner for your own Android phone. No quantum branding: nothing here
runs on a quantum computer.

## First, the three "quantum" tracks, kept separate

| Track | What it really is | Relevant to this phone app? |
|---|---|---|
| **1. Genuine quantum computing** | Programs that run on real quantum hardware (IBM, Google, IonQ…), reached through a cloud API. Only useful today for narrow research problems. | **No.** A phone can't run it, and no phone-security task needs it. Calling an app "quantum powered" without this is false. |
| **2. Quantum-inspired optimization** | Ordinary classical algorithms (simulated annealing, tensor networks) that borrow ideas from quantum physics. Runs on normal CPUs. | **No real use here.** Good for scheduling/portfolio-style problems, not for detecting malware. |
| **3. Post-quantum cryptography (PQC)** | Classical encryption designed to survive future quantum attacks (NIST ML-KEM / ML-DSA, 2024). | **Yes, later.** It matters when keys are exchanged over a network. This app keeps everything local and uses AES-256, which already holds ~128-bit strength against quantum attack, so PQC isn't needed until data has to leave the phone (phase 3 below). |

## New in v0.3

- **Offline malware-hash matching**: import any text or CSV containing SHA-256 hashes (for example a MalwareBazaar export) and every user app's APK is checked against it. Hashes are cached per app version, so only new or updated apps are re-read.
- **Network & certificate checks**: user-installed CA certificates (how HTTPS interception works), sideloaded VPN apps, an active VPN, and Private DNS turned off.
- **Accept risk**: hide a reviewed finding from the score and from alerts. It isn't deleted, and "Undo accept" brings it back.
- Duplicate findings collapsed; 22 unit tests.

## How it compares with the leading Android security apps

| | Device Guard v0.3 | Google Play Protect | Bitdefender / Norton / Kaspersky etc. |
|---|---|---|---|
| Malware detection | Behaviour combinations + your own offline hash list | Cloud + on-device AI ("live threat detection") over a huge app corpus | Large signature/cloud databases; top marks in AV-TEST |
| Detects brand-new malware | Only by pattern (permissions + special access) | Yes, behavioural AI | Partly (cloud heuristics) |
| Hardening audit (lock, encryption, patch, ADB, dev options) | **Yes, detailed** | Minimal | Partial |
| Root / bootloader + hardware attestation cross-check | **Yes, offline** | Via Play Integrity for apps, not shown to you | Basic root warning |
| Baseline diff (signing-key swap, new permissions) | **Yes** | No | No |
| Fake Indian bank/UPI app and scam-APK naming rules | **Yes** | General | General |
| Sends data off the phone | **Never (no internet permission)** | Yes, by design | Yes, by design |
| Web/SMS/call scam protection, anti-theft | No | Partly (Messages, theft protection) | Yes |
| Independently tested | No | Yes | Yes |

**Bottom line:** keep Play Protect on — it catches far more known malware than any offline app can. Device Guard is the auditor beside it: it shows what your phone allows, what changed, and whether the system is lying about its own state, without trusting any cloud.

## New in v0.2

**Faster**
- One `getprop` call instead of one process per property
- One launcher query instead of one lookup per app
- Labels, install source and certificate hashes computed only for user apps (system apps were most of the work)
- App inventory built in parallel; attestation, properties, baseline, tamper and integrity checks run concurrently
- Scan time shown on screen, so the speed can be measured on the phone itself
- Background checks first ask Android's package-change counter whether anything changed, and skip the full scan when nothing did

**More advanced**
- **Threat-pattern correlation**: combines signals per app into known attack patterns — banking trojan (accessibility + overlay / notification reading / SMS), stalkerware (hidden + listening/tracking + control), dropper (fresh sideload + can install apps)
- **Lookalike detection** for bob World, YONO SBI, PhonePe, Google Pay, Paytm, BHIM, WhatsApp, HDFC, iMobile: the same name on a different package is flagged
- **APK-scam naming**: sideloaded apps named like fake KYC, e-challan, reward, PM-Kisan, loan and bill APKs
- **Hardware key attestation (offline)**: the secure chip signs the real bootloader state, bound to a fresh random challenge. If Android says "locked" but the chip says "unlocked", the app reports **root hiding detected**. It also catches a spoofed security-patch level
- **Background monitoring**: an optional toggle; checks every 6 h and notifies only on *new* HIGH findings, with notification content hidden on the lock screen
- **Unit tests** (`app/src/test`): 19 JVM tests for backup tamper detection (every single flipped byte is caught), the attestation parser, the threat rules and property parsing

To pin Google's attestation root, put its key fingerprint in `AttestationScanner.GOOGLE_ROOT_KEY_SHA256` (copy it from developer.android.com, "key attestation"). Until then the chain is checked for internal consistency only.

## What v0.1 already did

**Dangerous permissions & special access**
- Apps with SMS access that aren't your default SMS app (can read OTPs) → HIGH
- Accessibility services and device administrators from non-system apps → HIGH
- Notification listeners (see bank OTPs), screen overlays (fake login screens), permission to install other apps (droppers) → MEDIUM
- Microphone / camera / location / contacts / call-log combinations → LOW–MEDIUM

**Suspicious installs**
- Installed outside a trusted store (HIGH if the same app also holds sensitive access; MEDIUM if installed in the last 7 days)
- Debuggable builds, hidden apps (no icon) that hold permissions, apps targeting Android 5 or older

**Tamper signals**
- Root files and root managers, test-keys firmware, unlocked bootloader / verified-boot state, debuggable system image
- Xposed/LSPosed, Frida instrumentation in this app's own process
- USB debugging on, developer options on, no secure screen lock, storage encryption state, security patch age

**Baseline & backup integrity**
- "Trust current state" saves a snapshot of every user app (signing key SHA-256, install source, granted permissions)
- Later scans flag **signing-key changes** (lookalike swap), install-source changes, new permissions and new apps
- Checks Device Guard's own signature against the baseline (detects a repackaged copy of itself)
- Flags apps whose private data can be pulled with `adb backup`
- **Encrypted export/restore**: passphrase → PBKDF2-SHA256 (210k rounds) → AES-256-GCM. A wrong passphrase or a single changed byte fails the integrity check.

**Sensitive data stays on the device, from day one**
- No `INTERNET` permission in the manifest, so Android itself blocks any network access
- Baseline encrypted with a non-exportable Android Keystore key, stored in `noBackupFilesDir`
- `allowBackup=false` plus data-extraction rules that exclude everything from cloud backup and device transfer
- `FLAG_SECURE` stops screenshots and the recent-apps preview

## Build and install

1. Install Android Studio (Ladybug or newer).
2. **File → Open** and choose the `DeviceGuard` folder. Let Gradle sync (it downloads the Android plugin the first time).
3. Plug in your phone with USB debugging on and press **Run**, or **Build → Build APK(s)**.
4. After installing, **turn USB debugging off again**. The app will flag it if you don't.

From the command line, with the Android SDK installed: `./gradlew assembleDebug` and `./gradlew testDebugUnitTest`

## Honest limits

- **Hidden root:** Magisk DenyList, Shamiko or KernelSU can hide from file and property checks. Hardware attestation catches many of them. Tools using a *leaked* OEM attestation key (TrickyStore-style) can still fake it; only a server checking Google's revocation list catches those, and that needs a network.
- WorkManager adds wake-lock, boot and network-*state* permissions to the merged manifest. Those can't send data; `INTERNET` is still absent.
- An app can't look inside other apps' data or scan APK code for malware signatures the way Play Protect does. Keep Play Protect on.
- Some OEM ROMs block the AppOps checks (overlay / install-other-apps). Those checks are skipped silently there, never reported as a false "clean".
- `QUERY_ALL_PACKAGES` is fine for personal use. A Play Store listing would need a justification (security apps qualify).
- A legitimate APK signing-key rotation shows up as "Signing key changed". That is rare, and worth checking every time.

## Roadmap

- **Done in v0.2:** background rescans and alerts. Accepted-risk list done in v0.3. **Next, needs a real build first:** fix whatever the first compile reports, then Odia/Hindi text, then an optional server for Play Integrity verdicts and revocation checks.
- **Phase 3 (PQC track):** if the baseline ever syncs to a second device or a server, wrap the key exchange in hybrid X25519 + ML-KEM-768. Until then there's nothing to protect in transit.
