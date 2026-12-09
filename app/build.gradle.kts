import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

/*
 * Подпись релиза: если в корне проекта есть keystore.properties — берём ключ оттуда,
 * иначе остаётся debug-ключ (годится для внутренних сборок, не для раздачи).
 */
val keystoreProps = rootProject.file("keystore.properties")
val releaseSigning: Properties? = if (keystoreProps.exists()) {
    Properties().apply { keystoreProps.inputStream().use { load(it) } }
} else {
    null
}

android {
    namespace = "io.glasshouse.re"
    compileSdk = 37

    defaultConfig {
        applicationId = "io.glasshouse.re"

        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        isCoreLibraryDesugaringEnabled = true

        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    packaging {
        resources {
            excludes +=
                setOf(
                    "META-INF/LICENSE",
                    "META-INF/LICENSE.txt",
                    "META-INF/NOTICE.txt",
                    "META-INF/MANIFEST.MF",
                    "META-INF/rxjava.properties",
                )
        }
    }

    signingConfigs {
        if (releaseSigning != null) {
            create("release") {
                storeFile = rootProject.file(releaseSigning.getProperty("storeFile"))
                storePassword = releaseSigning.getProperty("storePassword")
                keyAlias = releaseSigning.getProperty("keyAlias")
                keyPassword = releaseSigning.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            // Без minify: отладочная сборка должна собираться быстро и не ломать стектрейсы.
            isMinifyEnabled = false
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isCrunchPngs = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Подпись: ключ из keystore.properties (если есть) либо debug-ключ.
            signingConfig = if (releaseSigning != null) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }

    androidResources {
        generateLocaleConfig = false
    }

    buildFeatures {
        viewBinding = true
        compose = true
    }
}

dependencies {

    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3:1.5.0-alpha29")
    // Иконки: core-набор (Icons.Filled/Outlined из базовых 40 штук), расширенный набор не нужен.
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.14.0-alpha03")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.12.0-alpha04")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.12.0-alpha04")
    implementation("io.coil-kt:coil-compose:2.7.0")

    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs_nio:2.1.5")
    implementation("androidx.appcompat:appcompat:1.8.0")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.work:work-runtime-ktx:2.12.0")

    implementation("io.github.skylot:jadx-core:1.5.6")
    implementation("io.github.skylot:jadx-dex-input:1.5.6")
    implementation("org.slf4j:slf4j-nop:2.0.20")

// implementation("org.benf:cfr:0.152")
implementation(files("libs/cfr-0.152.jar"))

// implementation("org.bitbucket.mstrobel:procyon-decompiler:0.5.30")
implementation(files("libs/procyon-decompiler-0.5.30.jar"))

    implementation(files("libs/fernflower-2.5.0.Final.jar"))

    // Мост dex -> jar для исходного пути «декомпилировать весь пакет»:
    // d2j (dex-ir/dex-translator) + ASM-визиторы.
    implementation(files("libs/dex-ir-2.4.38.jar"))
    implementation(files("libs/dex-translator-2.4.38.jar"))
    implementation(files("libs/dex-reader-api-2.4.38.jar"))
    implementation(files("libs/dex-reader-2.4.38.jar"))
    implementation(files("libs/dex-tools-2.4.38.jar"))

    implementation("org.smali:dexlib2:2.5.2")
    implementation("org.ow2.asm:asm-tree:9.7.1")
    implementation("org.ow2.asm:asm-util:9.7.1")
    implementation("org.ow2.asm:asm-commons:9.7.1")

    implementation(files("libs/ARSCLib-1.4.0.jar"))

    implementation("io.github.Rosemoe.sora-editor:editor:0.23.6")
    implementation("io.github.Rosemoe.sora-editor:language-java:0.23.6")

    implementation("io.reactivex.rxjava2:rxandroid:2.1.1")
    implementation("io.reactivex.rxjava2:rxkotlin:2.4.0")
    implementation("commons-io:commons-io:2.22.0")
    implementation("com.jakewharton.timber:timber:5.0.1")
}
