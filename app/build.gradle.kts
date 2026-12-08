plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}
android {
    namespace = "com.androidappmonitor.app"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.androidappmonitor.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "0.0.2"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildFeatures { compose = true; buildConfig = true }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    signingConfigs {
        if (System.getenv("MONITOR_KEYSTORE") != null) {
            create("persistent") {
                storeFile = file(System.getenv("MONITOR_KEYSTORE"))
                storePassword = System.getenv("MONITOR_STORE_PASSWORD")
                keyAlias = System.getenv("MONITOR_KEY_ALIAS")
                keyPassword = System.getenv("MONITOR_KEY_PASSWORD")
            }
        }
    }
    buildTypes { release { signingConfig = signingConfigs.findByName("persistent") } }
}
dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
