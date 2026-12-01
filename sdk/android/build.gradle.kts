plugins {
    id("com.android.library") version "8.7.3"
    kotlin("android") version "2.2.21"
}

group = "org.luff.colophon"
version = "0.6.0-dev"

val sdkProfile = providers.gradleProperty("colophon.profile").orElse("full").get()
require(sdkProfile in setOf("full", "slim")) { "colophon.profile must be full or slim" }
val slim = sdkProfile == "slim"
if (slim) layout.buildDirectory.set(layout.projectDirectory.dir("build/slim"))
val nativeLibraries = if (slim) layout.projectDirectory.dir("native/slim/jni") else layout.projectDirectory.dir("native/jni")

// The ABIs packaged (`-Pcolophon.abis=arm64-v8a` builds only what an arm64 emulator or device needs).
val abis: List<String> = (findProperty("colophon.abis") as String?)?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
    ?: listOf("arm64-v8a", "x86_64")

android {
    namespace = "org.luff.colophon"
    compileSdk = 35
    defaultConfig {
        minSdk = 33
        consumerProguardFiles("consumer-rules.pro")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            abiFilters += abis
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    sourceSets {
        getByName("main") {
            if (slim) {
                manifest.srcFile("src/slim/AndroidManifest.xml")
                kotlin.setSrcDirs(listOf("native/slim/kotlin"))
                java.setSrcDirs(emptyList<String>())
            } else {
                kotlin.srcDir("../kotlin/src/main/kotlin")
            }
            // Outside layout.buildDirectory so `clean` cannot drop the cargo-ndk libraries.
            jniLibs.setSrcDirs(listOf(nativeLibraries))
        }
        // The surface rules (shared with the JVM module's ApiSurfaceTest), checked over this library's classes.
        getByName("test") { kotlin.srcDir("../kotlin/src/surface/kotlin") }
        // Test helpers shared with the JVM tests: a scripted WebSocket server, a TLS server, test certificates.
        getByName("androidTest") { kotlin.srcDir("../kotlin/src/testShared/kotlin") }
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            it.jvmArgs(if (System.getenv("COLOPHON_SESSION_BENCH") != null) "-Xmx2g" else "-Xmx512m")
            // The host library follows CARGO_TARGET_DIR, as scripts/test-android.sh builds it.
            val cargoTarget = System.getenv("CARGO_TARGET_DIR")?.let { file(it) } ?: rootDir.resolve("../../target")
            val hostLibs = cargoTarget.resolve("release").canonicalPath
            it.systemProperty("jna.library.path", hostLibs)
            it.systemProperty("java.library.path", hostLibs)
            it.environment("DYLD_LIBRARY_PATH", hostLibs)
            it.systemProperty("colophon.consumerRules", rootDir.resolve("consumer-rules.pro").absolutePath)
            it.systemProperty("colophon.buildGradle", rootDir.resolve("build.gradle.kts").absolutePath)
            it.systemProperty("colophon.buildScript", rootDir.resolve("../../scripts/build-android.sh").canonicalPath)
            it.systemProperty("colophon.relayScript", rootDir.resolve("../../relay/server.js").canonicalPath)
            it.systemProperty("colophon.repo", rootDir.resolve("../..").canonicalPath)
        }
    }
    publishing {
        singleVariant("release") { withSourcesJar() }
    }
}

kotlin {
    jvmToolchain(17)
    if (slim) sourceSets.named("main") { kotlin.setSrcDirs(listOf("native/slim/kotlin")) }
}

dependencies {
    if (!slim) {
        implementation("androidx.credentials:credentials:1.5.0")
        implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
        implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
        implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    }
    implementation("net.java.dev.jna:jna:5.18.1@aar")
    testImplementation("net.java.dev.jna:jna:5.18.1")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
    androidTestImplementation("net.java.dev.jna:jna:5.18.1@aar")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:rules:1.6.1")
    androidTestImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}

val checkNativeLibs = tasks.register("checkNativeLibs") {
    val nativeDir = nativeLibraries.asFile
    doLast {
        for (abi in abis) {
            val so = nativeDir.resolve("$abi/libcolophon_ffi.so")
            if (!so.isFile) {
                throw GradleException("Missing JNI library ${so.absolutePath}")
            }
        }
    }
}

tasks.configureEach {
    if (name == "mergeReleaseJniLibFolders" || name == "mergeDebugJniLibFolders") {
        dependsOn(checkNativeLibs)
    }
}

tasks.withType<Test>().configureEach {
    testLogging { events("passed", "skipped", "failed"); showStandardStreams = false }
}

// Reproducible archives (scripts/package-release.sh): fixed entry order, no build-time timestamps.
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}


