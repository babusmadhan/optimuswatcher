# Optimus Watcher — Android (GeckoView)

Native Android client built with **Kotlin**, **Jetpack Compose**, and **Mozilla GeckoView**.

## Prerequisites
- Android Studio / Android SDK (API 35, minSdk 26)
- JDK 17
- Physical Android device with USB debugging enabled (recommended on 8 GB RAM machines instead of heavy emulators)

## Build & Install on Physical Device
```powershell
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

