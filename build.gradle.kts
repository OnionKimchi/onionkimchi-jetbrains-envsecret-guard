import org.jetbrains.intellij.platform.gradle.TestFrameworkType

plugins {
    id("java")
    kotlin("jvm") version "2.1.0"
    id("org.jetbrains.intellij.platform") version "2.2.1"
}

group = providers.gradleProperty("pluginGroup").get()
version = providers.gradleProperty("pluginVersion").get()

repositories {
    mavenCentral()
    intellijPlatform {
        defaultRepositories()
    }
}

dependencies {
    intellijPlatform {
        intellijIdeaCommunity(providers.gradleProperty("platformVersion").get())
        bundledPlugin("com.intellij.modules.json")
        pluginVerifier()
        zipSigner()
        testFramework(TestFrameworkType.JUnit5)
    }

    testImplementation(kotlin("test-junit5"))
    testImplementation("org.junit.jupiter:junit-jupiter-api:5.10.3")
    testRuntimeOnly("org.junit.jupiter:junit-jupiter-engine:5.10.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.3")
}

kotlin {
    jvmToolchain(providers.gradleProperty("jvmTarget").get().toInt())
}

intellijPlatform {
    pluginConfiguration {
        id = providers.gradleProperty("pluginGroup")
        name = providers.gradleProperty("pluginName")
        version = providers.gradleProperty("pluginVersion")

        description = """
            Zero-server local IDE security & configuration utility for JetBrains IDEs.
            <ul>
              <li><b>Real-Time Secret Leak Guard</b>: Detects AWS, OpenAI, Anthropic, GitHub, Stripe, Slack, and private key leaks locally with zero telemetry or cloud uploads.</li>
              <li><b>.env Drift Diff &amp; Sanitizer</b>: Compares <code>.env</code> against <code>.env.example</code> to catch missing/extra keys and safely generate sanitized templates.</li>
              <li><b>Pre-Commit Gate (Pro)</b>: Batch-scans project and staged files before push with custom regex allowlists.</li>
            </ul>
        """.trimIndent()

        changeNotes = """
            <b>1.0.0</b> — Initial pilot release of EnvSecret Guard with real-time secret detection, .env parity diff, sanitized .env.example generator, and JetBrains Marketplace Freemium licensing.
        """.trimIndent()

        ideaVersion {
            sinceBuild = providers.gradleProperty("pluginSinceBuild")
            untilBuild = providers.gradleProperty("pluginUntilBuild")
        }

        // Official JetBrains Marketplace Paid/Freemium Product Descriptor
        productDescriptor {
            code = providers.gradleProperty("pluginProductCode")
            releaseDate = providers.gradleProperty("pluginReleaseDate")
            releaseVersion = providers.gradleProperty("pluginReleaseVersion")
            optional = true // Freemium: Core local scan works free; Pro unlocks batch gate & multi-env drift matrix
        }

        vendor {
            name = "OnionKimchi Labs"
            email = "support@onionkimchi.dev"
            url = "https://onionkimchi.dev"
        }
    }

    signing {
        certificateChain = providers.environmentVariable("CERTIFICATE_CHAIN")
        privateKey = providers.environmentVariable("PRIVATE_KEY")
        password = providers.environmentVariable("PRIVATE_KEY_PASSWORD")
    }

    publishing {
        token = providers.environmentVariable("PUBLISH_TOKEN")
    }

    pluginVerification {
        ides {
            recommended()
        }
    }
    buildSearchableOptions = false
}

tasks {
    test {
        useJUnitPlatform()
        testLogging {
            events("passed", "skipped", "failed")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        }
    }
}
