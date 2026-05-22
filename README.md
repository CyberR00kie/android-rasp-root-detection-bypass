# RASP Root Detection Bypass — Protectt.ai SDK
### Android Runtime Application Self-Protection — Layered Bypass Research

> **Authors:** LocalHost 
> **Target Device:** Samsung Galaxy A52s (SM-A528B)    
> **Research Category:** Mobile Application Security / Android Internals  
> **Tags:** `android` `rasp` `root-detection` `kernelsu` `lsposed` `attestation` `mobile-pentest`

---

## ⚠️ Disclaimer

This research was conducted in an **authorized penetration testing context**. All techniques documented here are intended strictly for **security research, education, and authorized assessments**. Reproducing these techniques against applications or devices without explicit written authorization may violate applicable laws and terms of service. The authors bear no responsibility for unauthorized or malicious use.

---

## Table of Contents

1. [Background & Motivation](#1-background--motivation)
2. [What is RASP?](#2-what-is-rasp)
3. [Threat Model — What the SDK Detects](#3-threat-model--what-the-sdk-detects)
4. [Attack Architecture Overview](#4-attack-architecture-overview)
5. [Tool Stack](#5-tool-stack)
6. [Phase 1 — Hardware Preparation](#phase-1--hardware-preparation)
   - [Bootloader Unlock](#bootloader-unlock)
   - [Custom Recovery — TWRP](#custom-recovery--twrp)
7. [Phase 2 — Kernel-Level Rooting](#phase-2--kernel-level-rooting)
   - [Why KernelSU Over Magisk](#why-kernelsu-over-magisk)
   - [KernelSU Manager](#kernelsu-manager)
8. [Phase 3 — Runtime Injection Layer](#phase-3--runtime-injection-layer)
   - [ReZygisk-Next](#rezygisk-next)
   - [NoHello — Stealth Hardening](#nohello--stealth-hardening)
9. [Phase 4 — Java Framework Interception](#phase-4--java-framework-interception)
   - [LSPosed (Vector Variant)](#lsposed-vector-variant)
   - [HideMyAppList](#hidemyapplist)
10. [Phase 5 — Integrity & Attestation Bypass](#phase-5--integrity--attestation-bypass)
    - [Play Integrity Fix](#play-integrity-fix)
    - [TrickyStore](#trickystore)
    - [Yurikey Box Manager](#yurikey-box-manager)
11. [Consolidated Implementation Flow](#consolidated-implementation-flow)
12. [Results & Observations](#results--observations)
13. [Detection Vectors & Defensive Notes](#detection-vectors--defensive-notes)
14. [Module References](#module-references)

---

## 1. Background & Motivation

Runtime Application Self-Protection (RASP) SDKs represent the current industry standard for in-app integrity enforcement on mobile platforms. Unlike traditional static controls, RASP operates from within the application's own process space — making it significantly harder to circumvent compared to server-side or binary-patching approaches alone.

**Protectt.ai's RASP SDK** is commercially deployed across banking, fintech, and enterprise Android applications. Understanding its detection surface is critical for mobile penetration testers conducting authorized assessments on applications that use it as a security control.

This research documents the complete methodology used to neutralize the SDK's root detection capabilities on a Samsung Galaxy A52s running a production-grade application. The goal was not simply to "root and hook" — it was to produce a device environment that the RASP SDK could not distinguish from a clean, unmodified stock device, including passing hardware-backed attestation checks.

---

## 2. What is RASP?

RASP embeds security logic directly into the application runtime. Unlike perimeter-based controls, a RASP-enabled application continuously evaluates its own execution environment throughout its lifecycle — not just at launch.

Modern RASP SDKs typically evaluate:
--------------------------------------------------------------------------------------
| Detection Category  | Examples                                                      |
|---------------------|---------------------------------------------------------------|
| Root indicators     | `su` binary presence, known root paths, mount anomalies       |
| Bootloader state    | `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`           |
| System integrity    | dm-verity violations, modified `/system` partitions           |
| Runtime tampering   | Zygote injection traces, ART method hooks                     |
| Hooking frameworks  | Frida, Xposed, LSPosed, Magisk signatures                     |
| Package enumeration | Root managers, debugging tools, automation frameworks         |
| Attestation         | Play Integrity API verdicts, hardware-backed key attestation  |
| Emulation           | Emulator fingerprints, sensor anomalies                       |
--------------------------------------------------------------------------------------
The challenge in bypassing a RASP SDK is that defeating one layer often reveals another. A piecemeal approach — hiding `su`, for example, while leaving Zygisk artifacts visible — typically results in detection through a different vector.

---

## 3. Threat Model — What the SDK Detects

Before selecting a bypass strategy, it is worth mapping what Protectt.ai's RASP SDK specifically evaluates in the context of root detection. Based on behavioral analysis, the SDK's detection surface included:

- **Kernel-level indicators:** `ro.debuggable`, `ro.secure`, SELinux state
- **Filesystem probes:** Existence of common root paths (`/system/xbin/su`, `/sbin/su`, Magisk mount paths)
- **Process tree analysis:** Presence of `magiskd`, `zygote` anomalies
- **Reflection-based checks:** Java reflection calls to detect hooked methods within the ART runtime
- **Package visibility queries:** Scanning for installed root managers, Xposed/LSPosed installers
- **Play Integrity evaluation:** MEETS_DEVICE_INTEGRITY, MEETS_STRONG_INTEGRITY
- **Hardware attestation:** Certificate chain validation via Android Keystore

![Root Detection By Protectt.ai](images/RASP-bypass-1-1.webp)

---

## 4. Attack Architecture Overview

The bypass strategy is built on a single foundational principle: **eliminate the detection surface at each layer before the RASP SDK can observe it.**

This means the tooling must be applied in the correct order, as each layer depends on the one beneath it being stable and concealed.

```
┌─────────────────────────────────────────────────────────┐
│                    Target Application                   │
│                  (RASP SDK — Protectt.ai)               │
├─────────────────────────────────────────────────────────┤
│  Attestation Layer   │  TrickyStore + Yurikey Box       │
├──────────────────────┼──────────────────────────────────┤
│  Integrity Layer     │  Play Integrity Fix              │
├──────────────────────┼──────────────────────────────────┤
│  App Hiding Layer    │  HideMyAppList (LSPosed Module)  │
├──────────────────────┼──────────────────────────────────┤
│  Java Hook Layer     │  LSPosed — Vector (KernelSU)     │
├──────────────────────┼──────────────────────────────────┤
│  Stealth Layer       │  ReZygisk-NoHello                │
├──────────────────────┼──────────────────────────────────┤
│  Injection Layer     │  ReZygisk-Next                   │
├──────────────────────┼──────────────────────────────────┤
│  Root Management     │  KernelSU Manager                │
├──────────────────────┼──────────────────────────────────┤
│  Kernel Root Layer   │  KernelSU (integrated kernel)    │
├──────────────────────┼──────────────────────────────────┤
│  Recovery Layer      │  TWRP                            │
├──────────────────────┼──────────────────────────────────┤
│  Hardware Layer      │  Samsung Galaxy A52s (unlocked)  │
└─────────────────────────────────────────────────────────┘
```

Each layer neutralizes a specific category of detection, and together they present the RASP SDK with a runtime environment that satisfies its integrity checks from top to bottom.

---

## 5. Tool Stack

-------------------------------------------------------------------------------
| Component    | Tool                | Purpose                                |
|--------------|---------------------|----------------------------------------|
| Hardware     | Samsung Galaxy A52s | Target device                          |
| Recovery     | TWRP 3.7.1.0        | Custom partition management            |
| Root         | KernelSU            | Kernel-integrated privilege management |
| Root UI      | KernelSU Manager    | Module and permission control          |
| Injection    | ReZygisk-Next       | Zygote-based process injection         |
| Stealth      | ReZygisk-NoHello    | Injection artifact suppression         |
| Java Hooks   | LSPosed (Vector)    | ART-layer method interception          |
| App Hiding   | HideMyAppList       | PackageManager API filtering           |
| Integrity    | Play Integrity Fix  | Property/fingerprint normalization     |
| Attestation  | TrickyStore         | Keystore attestation control           |
| Keybox       | Yurikey Box Manager | Hardware attestation key management    |
-------------------------------------------------------------------------------

---

## Phase 1 — Hardware Preparation

### Bootloader Unlock

Unlocking the bootloader is the prerequisite for all subsequent steps. On Samsung devices, the bootloader enforces Android Verified Boot (AVB), which prevents unsigned or modified boot images from executing. Unlocking removes this enforcement gate.

From an Android security architecture perspective, bootloader unlocking transitions the device from a `LOCKED` to `UNLOCKED` verified boot state, which has downstream effects:

- `ro.boot.verifiedbootstate` changes from `green` to `orange`
- The dm-verity enforcement posture is modified
- The device attestation certificate chain reflects the unlocked state at the TEE level

**Consequences relevant to RASP detection:**

- Several `Build` class properties shift to reflect the modified state
- The hardware attestation leaf certificate contains an `attestationApplicationId` extension that encodes the bootloader state — this is verifiable server-side
- Applications checking `SystemProperties` for `ro.boot.flash.locked` will observe `0`

> ⚠️ **Samsung-Specific Note:** Unlocking the bootloader on Samsung Galaxy devices triggers an automatic factory reset and permanently blows the Knox warranty bit (`KG State: Prenormal` → `Checking`). This is a hardware fuse — it cannot be reversed. KNOX-based enterprise functionality will be permanently disabled on the device.

---

### Custom Recovery — TWRP

TWRP (Team Win Recovery Project) replaces the stock recovery partition and provides the capability to flash unsigned ZIP packages — which is how the KernelSU-patched kernel image is installed.

TWRP's relevance is primarily operational: it is the installation mechanism, not a persistent component of the bypass. Once the kernel and modules are installed, TWRP's role in the attack chain is complete.

---

## Phase 2 — Kernel-Level Rooting

### Why KernelSU Over Magisk

This is the most architecturally significant decision in the bypass strategy.

**Magisk**, the historically dominant Android root solution, operates primarily in userspace. It achieves root by modifying the `init` process startup, mounting a fake system overlay (MagiskMount), and running a daemon (`magiskd`) that processes root requests. These artifacts — the daemon, the mount namespace manipulations, and the init modifications — are well-understood and actively targeted by RASP SDKs.

**KernelSU** integrates root privilege management directly into the Linux kernel by patching the kernel source. Root access is granted at the `syscall` level (`SU` capability is handled in-kernel), which means:

- No `magiskd` equivalent running in userspace
- No overlay filesystem mounts to detect via `/proc/mounts` inspection
- No modified `init` startup behavior
- The `su` binary can be absent from the filesystem entirely; grants happen through kernel-level GID/UID manipulation

This dramatically reduces the attack surface available to userspace detection routines — which is where the majority of RASP root checks operate.

---

### KernelSU Manager

The KernelSU Manager application provides the control plane for:

- Granting and revoking root access per-application
- Managing KernelSU modules (analogous to Magisk modules)
- Configuring visibility profiles (which apps can "see" that root is active)

Critically, the Manager itself must be hidden from the target application's package enumeration — this is handled later by HideMyAppList.

![KernelSU Modules List](images/RASP-bypass-2-1.webp)

---

## Phase 3 — Runtime Injection Layer

### ReZygisk-Next / Zygisk-Next

The Android application lifecycle revolves around `Zygote` — a persistent process that pre-initializes the Android Runtime (ART) and forks new application processes on demand. Because every application process is a child of Zygote, injecting into Zygote means injected code is automatically present in every subsequently spawned application process.

**ReZygisk-Next** is a Zygisk implementation for KernelSU environments. Zygisk (Zygote + Magic) provides the formal API for injecting native libraries into the Zygote process. This injection is what enables LSPosed to function — LSPosed's core agent (`zygisk-lsposed`) is loaded via Zygisk during the Zygote fork sequence.

The injection sequence is:
1. Zygote initializes
2. ReZygisk loads the registered Zygisk modules (LSPosed agent, etc.) into Zygote's process space
3. When the target application is forked from Zygote, the injected agent is inherited
4. LSPosed activates and applies configured hooks within that process

---

### NoHello — Stealth Hardening

Modern RASP SDKs and anti-hooking libraries have evolved to detect the presence of Zygisk injection itself — not just the hooks it enables. Detection vectors include:

- Known exported symbols from Zygisk-related shared libraries present in `/proc/<pid>/maps`
- Timing anomalies during process initialization that indicate injected code execution
- Debug log artifacts from injection framework initialization sequences

**ReZygisk-NoHello** addresses this by suppressing or modifying identifiable initialization behaviors — specifically the "hello" handshake sequence that earlier Zygisk implementations produced, which some detection routines keyed on.

The goal is to ensure that even if an application inspects its own `/proc/self/maps` or monitors initialization timing, the presence of the injection framework remains non-observable.

---

## Phase 4 — Java Framework Interception

### LSPosed (Vector Variant)

LSPosed is an Xposed Framework successor that operates at the Android Runtime (ART) layer. It allows modules to perform **method hooking** — intercepting Java/Kotlin method calls, inspecting arguments, modifying return values, or replacing implementations entirely — at runtime, without recompiling the target APK.

The **Vector** variant is a fork of LSPosed maintained for compatibility with KernelSU and newer Android versions.

**How ART method hooking works (conceptually):**

The ART runtime stores compiled method code in memory structures. LSPosed modifies the `ArtMethod` entry point for a target method, redirecting execution to a trampoline function before the original method body executes. This trampoline calls the module's hook handler, which can then call the original method, return a fabricated result, or suppress execution entirely.

For RASP bypass purposes, this enables interception of:

- `RootBeer`-style detection calls that probe for `su` binary existence via `Runtime.exec()`
- `PackageManager.getInstalledApplications()` — filtered to hide sensitive packages
- `SystemProperties.get("ro.boot.verifiedbootstate")` — return value spoofable
- Reflection-based self-integrity checks within the RASP SDK itself


---

### HideMyAppList

Once LSPosed is functional, **HideMyAppList (HMA)** operates as a module within it. HMA hooks into the Android `PackageManager` service at the Java framework level to intercept package enumeration calls.

Relevant API intercept points:

```java
PackageManager.getInstalledApplications(int flags)
PackageManager.getInstalledPackages(int flags)
PackageManager.queryIntentActivities(Intent intent, int flags)
```

HMA intercepts these calls and returns a filtered list — excluding configured packages (root managers, LSPosed, KernelSU Manager, etc.) from the results returned to the target application.

This is not achieved by uninstalling the applications — they remain fully functional. HMA creates a per-application lens through which the target app perceives its package environment.


---

## Phase 5 — Integrity & Attestation Bypass

This phase addresses the most sophisticated detection vectors in modern RASP SDKs — those that leverage Android's hardware-backed integrity infrastructure.

### Play Integrity Fix

Google's **Play Integrity API** provides applications with a cryptographically signed verdict about the device's trustworthiness. The three primary verdict labels are:

--------------------------------------------------------------------------------------------
| Verdict                  | Meaning                                                         |
|--------------------------|-----------------------------------------------------------------|
| `MEETS_BASIC_INTEGRITY`  | Device passes basic software integrity checks                   |
| `MEETS_DEVICE_INTEGRITY` | Device is certified hardware running a recognized Android build |
| `MEETS_STRONG_INTEGRITY` | Hardware-backed integrity, passing bootloader and TEE checks    |
---------------------------------------------------------------------------------------------

An unlocked bootloader will, under normal circumstances, fail `MEETS_DEVICE_INTEGRITY` and `MEETS_STRONG_INTEGRITY`.

**Play Integrity Fix** is a KernelSU module that normalizes device fingerprints and system properties to match the signature profile of known-certified, unmodified devices. This primarily targets:

- `Build.FINGERPRINT` and related `Build.*` fields
- `ro.product.*` property values
- System property profiles that the Integrity API server-side evaluation uses to determine device certification status

![Strong Integrity Bypass](images/RASP-bypass-3-1.webp)

---

### TrickyStore

`MEETS_STRONG_INTEGRITY` is significantly harder to satisfy than the lower tiers because it depends on **hardware-backed key attestation** — a cryptographic process that involves the device's Trusted Execution Environment (TEE) or StrongBox.

When an application requests hardware attestation, the TEE generates a certificate chain. The leaf certificate contains an extension (`1.3.6.1.4.1.11129.2.1.17`) that encodes the device's security state — including bootloader lock status. This extension is generated inside the TEE, making it difficult to forge without valid cryptographic material.

**TrickyStore** works by intercepting the Keystore attestation flow at the Android Keystore system service layer and substituting controlled attestation certificates — specifically, replacing the certificate chain with one that reflects a "locked" bootloader state. This requires valid keybox material (handled by Yurikey, below) to produce a certificate chain that will pass server-side verification.

---

### Yurikey Box Manager

A **keybox** is a set of cryptographic keys and corresponding certificates issued to a specific device by the OEM or Google's key provisioning infrastructure (RKPD — Remote Key Provisioning Daemon). Valid keyboxes are the prerequisite for TrickyStore's attestation spoofing to produce a certificate chain that passes Google's revocation checks.

**Yurikey Box Manager** handles the acquisition, provisioning, and management of keybox material on the device. This is the component that enables the attestation chain to appear legitimate to verifying servers — including Google's Play Integrity backend.

> ⚠️ **Research Note:** The use of leaked or non-device-specific keyboxes in production environments may be detectable through Google's revocation infrastructure. The robustness of this layer is dependent on the validity and revocation status of the keybox material in use.

![Bypassing Unlocked Bootloader Check](images/RASP-bypass-4-1.webp)

---

## Consolidated Implementation Flow

The following sequence represents the correct deployment order. Deviating from this order — particularly deploying runtime injection layers before the kernel root is stable — will produce unreliable results.

```
1. Unlock bootloader (OEM unlock via Developer Options)
        ↓
2. Flash TWRP recovery via Odin (Samsung flash tool)
        ↓
3. Flash KernelSU-integrated kernel via TWRP
        ↓
4. Install KernelSU Manager APK — verify root access
        ↓
5. Install ReZygisk-Next as KernelSU module — reboot
        ↓
6. Install ReZygisk-NoHello as KernelSU module — reboot
        ↓
7. Install LSPosed (Vector) via KernelSU module — reboot
        ↓
8. Install HideMyAppList — activate via LSPosed
   Configure whitelist: add target application package
        ↓
9. Install Play Integrity Fix as KernelSU module
        ↓
10. Install TrickyStore + Tricky-Addon as KernelSU modules
        ↓
11. Install Yurikey Box Manager — provision keybox material
        ↓
12. Verify Play Integrity verdicts with YASNAC or similar
        ↓
13. Launch target application — validate RASP bypass
```

---

## Results & Observations

Following full deployment of the above stack on the Samsung Galaxy A52s, the following outcomes were observed:

----------------------------------------------------------------------------------------
| Check                          | Pre-Bypass Result      | Post-Bypass Result          |
|--------------------------------|------------------------|-----------------------------|
| Root binary detection          | ❌ Detected           | ✅ Not detected             |
| KernelSU Manager visible       | ❌ Detected           | ✅ Hidden via HMA           |
| LSPosed framework visible      | ❌ Detected           | ✅ Hidden via HMA + NoHello |
| `ro.boot.verifiedbootstate`    | ❌ `orange` (flagged) | ✅ Normalized               |
| Play Integrity BASIC           | ❌ Failing            | ✅ Passing                  |
| Play Integrity DEVICE          | ❌ Failing            | ✅ Passing                  |
| Play Integrity STRONG          | ❌ Failing            | ✅ Passing                  |
| Bootloader state (attestation) | ❌ Unlocked           | ✅ Spoofed as locked        |       
| RASP SDK root verdict          | ❌ Rooted             | ✅ Bypassed                 |
----------------------------------------------------------------------------------------

![Protectt.ai - Root Detection Bypassed](images/RASP-bypass-5-1.webp)

---

## Module References

--------------------------------------------------------------------------------------------------------------------------------------------------
| # | Component | Link | Notes|
|------------------------------------|------------|--------------------------------------------------------------|--------------------------------|
| 1 | Bootloader Unlock Guide (A52s) | [XDA Forums](https://xdaforums.com/t/a-complete-guide-to-unlocking-and-flashing-for-the-a52s-5g.4533731/) | ⚠️Device-specific
| 2 | TWRP for Galaxy A52s           | [XDA Forums](https://xdaforums.com/t/recovery-official-twrp-3-7-1-0-for-galaxy-a52s-5g.4488419/)          | ⚠️ Device-specific
| 3 | KernelSU Kernel (A52s)         | [XDA Forums](https://xdaforums.com/t/kernel-a528b-n-ascendia-kernel-with-kernelsu-v0-9-3-for-galaxy-a52s-5g.4669065/) | ⚠️ Device-specific
| 4 | ReZygisk-Next                  | [GitHub — Dr-TSNG/ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext)                                      | 
| 5 | ReZygisk-NoHello               | [GitHub — MhmRdd/NoHello](https://github.com/MhmRdd/NoHello)                                              | 
| 6 | LSPosed (Vector)               | [GitHub — JingMatrix/Vector](https://github.com/JingMatrix/Vector)        | KernelSU-compatible fork                                                                                                                                             |
| 7 | HideMyAppList                  | [GitHub — dr-tsng/hide-my-applist](https://github.com/dr-tsng/hide-my-applist)                            | 
| 8 | Play Integrity Fix             | [GitHub — KOWX712/PlayIntegrityFix](https://github.com/KOWX712/PlayIntegrityFix) | 
| 9 | TrickyStore                    | [GitHub — 5ec1cff/TrickyStore](https://github.com/5ec1cff/TrickyStore) | 
| 10 | Tricky-Addon                  | [GitHub — KOWX712/Tricky-Addon-Update-Target-List](https://github.com/KOWX712/Tricky-Addon-Update-Target-List)     | 
| 11 | Yurikey Box Manager           | [GitHub — Yurii0307/yurikey](https://github.com/Yurii0307/yurikey) | 
-------------------------------------------------------------------------------------------------------------------------------------------------
