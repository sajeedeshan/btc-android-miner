@echo off
cd /d "%~dp0"
echo Committing and pushing Droid Multi-Miner upgrade to GitHub...
"C:\Program Files\Git\cmd\git.exe" add -A
"C:\Program Files\Git\cmd\git.exe" commit -m "Upgrade to Multi-Coin Mobile Miner (VerusCoin + Duino-Coin + BTC) and fix Android SDK CI"
"C:\Program Files\Git\cmd\git.exe" push origin main
echo.
echo Done! Open https://github.com/sajeedeshan/btc-android-miner/actions to watch the APK build.
pause
