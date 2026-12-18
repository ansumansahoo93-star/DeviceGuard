plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.ansuman.deviceguard"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.ansuman.deviceguard"
        minSdk = 26
        targetSdk = 35
        versionCode = 7
        versionName = "0.7.0"
    }
    // One permanent key, so every new build installs over the old one.
    // The key file is in the repo but locked with a password that exists only as the
    // GitHub secret DG_KEY_PASS — the file alone can't sign anything.
    val keyPass: String? = System.getenv("DG_KEY_PASS")
    signingConfigs {
        create("stable") {
            storeFile = rootProject.file("keystore/deviceguard.p12")
            storeType = "pkcs12"
            storePassword = keyPass
            keyAlias = "deviceguard"
            keyPassword = keyPass
        }
    }
    buildTypes {
        debug {
            if (!keyPass.isNullOrEmpty()) signingConfig = signingConfigs.getByName("stable")
        }
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
}

dependencies {
    val bom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(bom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("androidx.work:work-runtime-ktx:2.10.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}
