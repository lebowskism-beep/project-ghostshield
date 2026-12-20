plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.projectghostshield.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.projectghostshield.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 6
        versionName = "0.2.4"
    }

    // Release signing from environment, only if a keystore is provided.
    // Andrew: add repository secrets GHOSTSHIELD_KEYSTORE_BASE64 (base64
    // of the .keystore file), GHOSTSHIELD_KEYSTORE_PASSWORD,
    // GHOSTSHIELD_KEY_ALIAS, GHOSTSHIELD_KEY_PASSWORD and CI will produce
    // a signed release APK. Without them the release build stays
    // unsigned (documented fallback; debug APK remains installable).
    // No keystore or password is ever committed to the repo.
    val keystorePath = System.getenv("GHOSTSHIELD_KEYSTORE_PATH")
    signingConfigs {
        if (!keystorePath.isNullOrBlank()) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("GHOSTSHIELD_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("GHOSTSHIELD_KEY_ALIAS")
                keyPassword = System.getenv("GHOSTSHIELD_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            if (!keystorePath.isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
            // Minify/shrink intentionally OFF for now. The codebase has
            // no reflection or third-party serialization, so R8 would
            // probably be safe — but enum constant NAMES are persisted
            // in SharedPreferences (profile, category, upstream, update
            // mode) and read back with valueOf() across app updates.
            // Obfuscation renaming those constants could silently break
            // stored state between versions. Until keep-rules for those
            // enums are added AND a minified build is tested on a real
            // device, correctness wins over APK size. See README.
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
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

// Deliberately zero third-party dependencies: official Android APIs only.
dependencies {
}
