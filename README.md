# Droid Multi-Miner (VerusCoin VRSC • Duino-Coin DUCO • Bitcoin BTC)

A native ARMv8 hardware-accelerated Android multi-coin miner supporting the two best mobile-friendly cryptocurrencies (**VerusCoin** and **Duino-Coin**), plus **Zergpool auto-payout in Bitcoin** and **Bitcoin SHA-256d solo-lottery**.

## Supported Coins
1. **VerusCoin (`VRSC` — `VerusHash 2.2 / 2.3` ARMv8 Hardware AES + PMULL)**
   - **#1 serious crypto coin for Android phones** (~3–7 MH/s on modern 8-core ARM64 phones, ASIC-resistant).
   - Presets:
     - **Vipor VRSC** (`stratum+tcp://ap.vipor.net:5040`) — pays real `VRSC` (get a Verus `R...` wallet at https://verus.io/wallet).
     - **LuckPool** (`stratum+tcp://ap.luckpool.net:3956`) — pays real `VRSC`.
     - **Zerg -> BTC** (`stratum+tcp://verushash.mine.zergpool.com:3300`, password `c=BTC`) — mines mobile-friendly VerusHash on your phone and **auto-converts your shares into Bitcoin (`bc1...`)**!
2. **Duino-Coin (`DUCO` — `DUCO-S1` Mobile Protocol)**
   - Built specifically for smartphones & low-power devices — earns accepted `GOOD` shares every few seconds with low heat, and displays your **live `DUCO` wallet balance** inside the app.
   - Create a free username in 30 seconds at https://wallet.duinocoin.com.
3. **Bitcoin (`BTC` — `SHA-256d` ARMv8 Hardware SHA-256)**
   - Direct Bitcoin mainnet solo-lottery mining via **Public-Pool** or **CKPool Solo**.

## Build the `.apk` on GitHub (No Copy-Paste Freeze!)
1. Go to https://github.com/new and create a new repository.
2. Click **"uploading an existing file"** (or **Add file → Upload files**).
3. Open `C:\Users\User\.gemini\antigravity\scratch\btc-android-miner` in Windows File Explorer, press **`Ctrl+A`** to select everything in the folder, and **drag-and-drop** into the GitHub upload box.
4. Click the green **Commit changes** button at the bottom.
5. Wait ~3 minutes for the **Actions** tab to turn green, then open **Releases** on your Android phone and tap **`DroidMultiMiner.apk`**!
