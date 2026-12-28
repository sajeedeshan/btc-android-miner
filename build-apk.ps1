<#
.SYNOPSIS
  Builds an installable BtcDroidMiner.apk on Windows without requiring Android Studio
  or administrator rights.

.DESCRIPTION
  Downloads portable OpenJDK 17, Gradle 8.7, and Android Command-Line Tools into .tools\
  (inside this project folder) if they aren't already installed, then compiles the APK
  into dist\BtcDroidMiner.apk.

  Pass -WithNdk to also install the Android NDK + CMake and compile the C++ ARMv8
  hardware-accelerated SHA-256d engine into the APK.

.EXAMPLES
  powershell -ExecutionPolicy Bypass -File .\build-apk.ps1
  powershell -ExecutionPolicy Bypass -File .\build-apk.ps1 -WithNdk
#>
[CmdletBinding()]
param(
  [switch]$WithNdk
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root     = Split-Path -Parent $MyInvocation.MyCommand.Path
$ToolsDir = Join-Path $Root ".tools"
$DistDir  = Join-Path $Root "dist"
New-Item -ItemType Directory -Force $ToolsDir, $DistDir | Out-Null

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

# 1. Portable JDK 17
$JdkHome = Get-ChildItem (Join-Path $ToolsDir "jdk") -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $JdkHome) {
  Step "Downloading portable Eclipse Temurin OpenJDK 17..."
  $jdkZip = Join-Path $ToolsDir "jdk17.zip"
  $jdkUrl = "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse"
  Invoke-WebRequest $jdkUrl -OutFile $jdkZip -UseBasicParsing
  Expand-Archive $jdkZip -DestinationPath (Join-Path $ToolsDir "jdk") -Force
  Remove-Item $jdkZip -Force
  $JdkHome = Get-ChildItem (Join-Path $ToolsDir "jdk") -Directory | Select-Object -First 1
}
$env:JAVA_HOME = $JdkHome.FullName
$env:PATH = "$($env:JAVA_HOME)\bin;$env:PATH"
Step "Using JAVA_HOME = $($env:JAVA_HOME)"

# 2. Portable Gradle 8.7
$GradleBin = Join-Path $ToolsDir "gradle\gradle-8.7\bin\gradle.bat"
if (-not (Test-Path $GradleBin)) {
  Step "Downloading Gradle 8.7..."
  $gZip = Join-Path $ToolsDir "gradle-8.7.zip"
  Invoke-WebRequest "https://services.gradle.org/distributions/gradle-8.7-bin.zip" -OutFile $gZip -UseBasicParsing
  Expand-Archive $gZip -DestinationPath (Join-Path $ToolsDir "gradle") -Force
  Remove-Item $gZip -Force
}

# 3. Portable Android SDK Command-Line Tools
$SdkRoot = Join-Path $ToolsDir "android-sdk"
$SdkMgr  = Join-Path $SdkRoot "cmdline-tools\latest\bin\sdkmanager.bat"
if (-not (Test-Path $SdkMgr)) {
  Step "Downloading Android SDK Command-Line Tools..."
  $cmdZip = Join-Path $ToolsDir "cmdline-tools.zip"
  Invoke-WebRequest "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip" -OutFile $cmdZip -UseBasicParsing
  $tmpExtract = Join-Path $ToolsDir "cmdline-tmp"
  Expand-Archive $cmdZip -DestinationPath $tmpExtract -Force
  $latestDir = Join-Path $SdkRoot "cmdline-tools\latest"
  New-Item -ItemType Directory -Force (Split-Path $latestDir) | Out-Null
  Move-Item (Join-Path $tmpExtract "cmdline-tools") $latestDir -Force
  Remove-Item $cmdZip, $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue
}

$env:ANDROID_HOME = $SdkRoot
$env:ANDROID_SDK_ROOT = $SdkRoot

Step "Accepting SDK licenses and installing Android 34 build packages..."
$yesInput = ("y`r`n" * 30)
$yesInput | & $SdkMgr --sdk_root=$SdkRoot --licenses | Out-Null

$pkgs = @("platform-tools", "platforms;android-34", "build-tools;34.0.0")
if ($WithNdk) {
  $pkgs += @("ndk;26.3.11579264", "cmake;3.22.1")
}
$yesInput | & $SdkMgr --sdk_root=$SdkRoot @pkgs

$escapedSdk = $SdkRoot.Replace("\", "\\")
Set-Content -Path (Join-Path $Root "local.properties") -Value "sdk.dir=$escapedSdk" -Encoding ASCII

# 4. Compile APK
Push-Location $Root
try {
  $ndkArg = if ($WithNdk) { "-PenableNdk=true" } else { "-PenableNdk=false" }
  Step "Compiling Release APK ($ndkArg)..."
  & $GradleBin assembleRelease $ndkArg --no-daemon
  if ($LASTEXITCODE -ne 0) { throw "Gradle build failed with exit code $LASTEXITCODE" }

  $apk = Get-ChildItem (Join-Path $Root "app\build\outputs\apk\release") -Filter "*.apk" | Select-Object -First 1
  if (-not $apk) { throw "APK output file not found." }
  $dest = Join-Path $DistDir "BtcDroidMiner.apk"
  Copy-Item $apk.FullName $dest -Force
  Step "SUCCESS! Installable APK ready at: $dest"
}
finally {
  Pop-Location
}
