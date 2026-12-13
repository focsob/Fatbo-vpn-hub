plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

// CI passes -PnodesUrl=https://raw.githubusercontent.com/<you>/<repo>/nodes/nodes.json
val nodesUrl = (project.findProperty("nodesUrl") as String?) ?: ""
val buildNumber = ((project.findProperty("buildNumber") as String?) ?: "1").toInt()
// owner/repo used to check GitHub Releases for app updates
val repoSlug = (project.findProperty("repoSlug") as String?) ?: ""

// Release signing comes ONLY from the environment (CI secrets / local shell).
// The keystore itself must never be committed to this (public) repo.
//   KEYSTORE_PATH      path to the .keystore file (absolute recommended)
//   KEYSTORE_PASSWORD  keystore password
//   KEY_ALIAS          key alias inside the keystore
//   KEY_PASSWORD       key password
// All four set  -> release builds are signed with that key.
// None set      -> fall back to the auto-generated DEBUG key, with a loud
//                  warning (local dev only; such an APK cannot update a
//                  release-signed install, and CI refuses to publish one).
// Some set      -> hard error, so a typo'd secret name can't silently
//                  downgrade a release build to debug signing.
val signingEnv = listOf("KEYSTORE_PATH", "KEYSTORE_PASSWORD", "KEY_ALIAS", "KEY_PASSWORD")
    .associateWith { System.getenv(it)?.takeIf { v -> v.isNotBlank() } }
val hasReleaseSigning = signingEnv.values.all { it != null }
if (!hasReleaseSigning && signingEnv.values.any { it != null }) {
    val missing = signingEnv.filterValues { it == null }.keys.joinToString(", ")
    throw GradleException(
        "Partial release-signing configuration: missing env var(s): $missing. " +
            "Set all of KEYSTORE_PATH, KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD, " +
            "or none of them to use debug signing."
    )
}
if (hasReleaseSigning && !file(signingEnv.getValue("KEYSTORE_PATH")!!).isFile) {
    throw GradleException(
        "KEYSTORE_PATH does not point to an existing file: ${signingEnv.getValue("KEYSTORE_PATH")}"
    )
}
if (!hasReleaseSigning && System.getenv("CI") == "true") {
    // Never let CI publish a debug-signed APK as a release, even if the
    // workflow/secrets setup hasn't been applied yet.
    throw GradleException(
        "Release signing secrets are not configured in CI " +
            "(KEYSTORE_PATH, KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD). " +
            "Refusing to build a debug-signed release APK."
    )
}
if (!hasReleaseSigning) {
    logger.warn(
        "WARNING: KEYSTORE_PATH/KEYSTORE_PASSWORD/KEY_ALIAS/KEY_PASSWORD are not set. " +
            "Falling back to DEBUG signing. This APK is for local testing only and " +
            "will NOT install as an update over a release-signed build."
    )
}

android {
    namespace = "com.vpnhub.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.vpnhub.app"
        minSdk = 36 // Android 16
        targetSdk = 36
        versionCode = buildNumber
        versionName = "1.0.$buildNumber"
        buildConfigField("String", "NODES_URL", "\"$nodesUrl\"")
        buildConfigField("String", "REPO", "\"$repoSlug\"")
        ndk { abiFilters += listOf("arm64-v8a") }
        // UI is Chinese/English only; drop the dozens of library locale variants
        resConfigs("en", "zh")
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(signingEnv.getValue("KEYSTORE_PATH")!!)
                storePassword = signingEnv.getValue("KEYSTORE_PASSWORD")
                keyAlias = signingEnv.getValue("KEY_ALIAS")
                keyPassword = signingEnv.getValue("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Debug fallback only when no signing secrets are configured at
            // all (see warning above); CI fails earlier if secrets are absent.
            signingConfig = signingConfigs.getByName(if (hasReleaseSigning) "release" else "debug")
        }
        debug {
            // Default auto-generated debug key. (Previously debug builds were
            // signed with the release key, which is why the keystore ended up
            // in the repo; that is no longer the case.)
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // minSdk 36 loads .so straight from the APK; legacy packaging stored libbox.so
        // uncompressed and extracted it at install, inflating the APK by tens of MB
        jniLibs { useLegacyPackaging = false }
    }
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation(fileTree("libs") { include("*.aar") }) // libbox.aar (sing-box core), built by CI

    implementation(platform("androidx.compose:compose-bom:2025.06.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.1")
    implementation("androidx.work:work-runtime-ktx:2.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
}
