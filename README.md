# BTC Droid Miner (Android Bitcoin Stratum v1 Miner)

A transparent, multi-core Android Bitcoin (`SHA-256d`) Stratum v1 miner built for maximum phone CPU throughput, with zero hidden fees or connections.

## Key Speed & Safety Features
- **ARMv8 Hardware SHA-256 Engine (`miner_jni.cpp`)**: Uses native ARM64 `SHA256H` / `SHA256H2` / `SHA256SU0` / `SHA256SU1` hardware crypto instructions (`__attribute__((target("+crypto")))`) with runtime CPU capability detection, plus a `-O3` C++ fallback and zero-allocation Kotlin midstate fallback.
- **SHA-256 Midstate Precomputation**: Precomputes the first 64 bytes of every 80-byte Bitcoin block header once per `extranonce2`, cutting compression work per nonce by 33%.
- **Multi-Core Thread Control**: Scale from `1` core up to `MAX CORES`, plus a built-in **2.5-second local benchmark**.
- **Stratum v1 TCP & TLS/SSL**: Preset buttons for **CKPool Solo** (`solo.ckpool.org:3333`), **Public-Pool** (`public-pool.io:21496`, low difficulty so small miners see frequent accepted shares), and **Braiins Pool**, or any custom pool URL.
- **Battery & Thermal Protection**: Foreground service notification with live `MH/s` and one-tap **STOP**, auto-pause above `44°C` (resumes at `41°C`), and optional **Mine only while charging**.

## How to Build the Installable `.apk`

### Option A — Free Cloud Build via GitHub Actions (Recommended, includes ARMv8 HW SHA-256)
1. Push this folder to a GitHub repository.
2. Open the **Actions** tab -> **Build Android APK** -> download **`BtcDroidMiner-APK`**.
3. Copy the `.apk` to your Android phone and tap it to install.

### Option B — Build Locally on Windows (No Admin / No Android Studio Needed)
Run in PowerShell from this directory:
```powershell
# Fast Kotlin-midstate APK (~500 MB portable toolchain download on first run):
powershell -ExecutionPolicy Bypass -File .\build-apk.ps1

# Full ARMv8 Hardware-SHA256 C++ NDK APK (~1.6 GB toolchain download on first run):
powershell -ExecutionPolicy Bypass -File .\build-apk.ps1 -WithNdk
```
The compiled APK is saved to `dist\BtcDroidMiner.apk`.

### Option C — Android Studio
Open this folder in Android Studio. (To enable the C++ ARMv8 NDK engine inside Android Studio, install **NDK (Side by side)** and **CMake** in SDK Manager and set `enableNdk=true` in `gradle.properties`.)

## Getting Maximum Hashrate on a Phone
1. Build with NDK enabled (`-WithNdk` or GitHub Actions) so `ARMV8 HW SHA-256` appears in the top-right badge.
2. Remove thick phone cases, keep the phone in cool airflow, and plug into a charger.
3. Use **Public-Pool** (`stratum+tcp://public-pool.io:21496`) or **CKPool Solo** (`stratum+tcp://solo.ckpool.org:3333`) with your own Bitcoin address (`bc1q...`).

> **Hardware reality note:** Even with ARMv8 hardware SHA-256 instructions (~15–45 MH/s on modern 8-core phones), Bitcoin ASICs run at 100,000,000+ MH/s (100+ TH/s). Phone Bitcoin mining is real Stratum solo-lottery mining for a 3.125 BTC block, not guaranteed daily income.
