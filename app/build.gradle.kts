import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
}

val localProps = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use { load(it) }
    }
}

fun secretProperty(key: String): String {
    val value = localProps.getProperty(key) ?: System.getenv(key) ?: ""
    val escaped = value.replace("\\", "\\\\").replace("\"", "\\\"")
    return "\"$escaped\""
}

android {
    namespace = "cl.inacap.otsecaccesscontrol"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "cl.inacap.otsecaccesscontrol"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // Secretos inyectados desde local.properties / variables de entorno (nunca hardcodeados)
        buildConfigField("String", "TRANSIT_KEY", secretProperty("OTSEC_TRANSIT_KEY"))
        buildConfigField("String", "HMAC_KEY", secretProperty("OTSEC_HMAC_KEY"))
        buildConfigField("String", "SEED_ADMIN_PASS", secretProperty("OTSEC_SEED_ADMIN"))
        buildConfigField("String", "SEED_OPERADOR_PASS", secretProperty("OTSEC_SEED_OPERADOR"))
        buildConfigField("String", "SEED_AUDITOR_PASS", secretProperty("OTSEC_SEED_AUDITOR"))
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        viewBinding = true
        buildConfig = true
    }
}

dependencies {
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.constraintlayout)
    implementation(libs.androidx.core.ktx)
    implementation(libs.material)
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.7.0")
    implementation("org.mindrot:jbcrypt:0.4")
}
