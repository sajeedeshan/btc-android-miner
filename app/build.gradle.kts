plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val useNdk = (project.findProperty("enableNdk")?.toString()?.toBoolean() == true)

android {
    namespace = "com.antigravity.btcdroidminer"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.antigravity.btcdroidminer"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"

        if (useNdk) {
            ndk {
                abiFilters += listOf("arm64-v8a")
            }
            externalNativeBuild {
                cmake {
                    cppFlags += listOf("-std=c++17", "-O3", "-ffast-math")
                }
            }
        }
    }

    if (useNdk) {
        ndkVersion = "26.3.11579264"
        externalNativeBuild {
            cmake {
                path = file("src/main/cpp/CMakeLists.txt")
                version = "3.22.1"
            }
        }
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }

    val releaseKeyFile = file("release-key.jks")
    signingConfigs {
        if (releaseKeyFile.exists()) {
            create("releaseKey") {
                storeFile = releaseKeyFile
                storePassword = "btcminer123"
                keyAlias = "btcminer"
                keyPassword = "btcminer123"
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (releaseKeyFile.exists()) {
                signingConfigs.getByName("releaseKey")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
}
