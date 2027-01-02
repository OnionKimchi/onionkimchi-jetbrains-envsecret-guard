import org.jetbrains.intellij.platform.gradle.IntelliJPlatformType
import org.jetbrains.intellij.platform.gradle.TestFrameworkType
import org.jetbrains.intellij.platform.gradle.tasks.VerifyPluginTask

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
        testFramework(TestFrameworkType.Platform)
    }

    testImplementation(kotlin("test-junit"))
    testImplementation("junit:junit:4.13.2")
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
            Zero-server local IDE security &amp; configuration utility for JetBrains IDEs.
            <ul>
              <li><b>Real-Time Secret Leak Guard &amp; Alt+Enter Quick-Fixes</b>: Detects AWS, OpenAI, Anthropic, GitHub, Stripe, Slack, and private key leaks locally with one-keystroke quick-fixes to externalize hardcoded secrets into environment variables or insert language-aware inline suppression comments.</li>
              <li><b>Interactive Security Inspector &amp; .env Drift Diff</b>: Inspects findings in a filterable Tool Window with double-click jump-to-file navigation, safe remediation guidance, and <code>.env</code> vs <code>.env.example</code> parity drift analysis.</li>
              <li><b>Full-Project Batch Scan &amp; Audit Reports (Pro)</b>: Unlimited full-project batch scanning plus Markdown &amp; OWASP formula-injection-safe CSV audit report exports (always masked, zero raw secrets).</li>
            </ul>
        """.trimIndent()

        changeNotes = """
            <b>1.1.0</b> — Upgraded to a full interactive Security Inspector Tool Window with severity filtering, double-click jump-to-file navigation, and <code>.env</code> drift summary; added <code>Alt+Enter</code> quick-fixes to externalize hardcoded secrets or insert inline suppression comments; added Markdown &amp; OWASP-safe CSV report export; migrated all VFS and save-dialog APIs to modern NIO <code>Path</code> equivalents for clean IntelliJ 2024.2–2026.2+ verification.<br/>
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
            email = "jungjung21b@gmail.com"
            url = "https://onionkimchi.github.io/onionkimchi-labs-docs/"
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
        failureLevel = listOf(
            VerifyPluginTask.FailureLevel.COMPATIBILITY_PROBLEMS,
            VerifyPluginTask.FailureLevel.INVALID_PLUGIN,
            VerifyPluginTask.FailureLevel.DEPRECATED_API_USAGES,
            VerifyPluginTask.FailureLevel.SCHEDULED_FOR_REMOVAL_API_USAGES,
            VerifyPluginTask.FailureLevel.INTERNAL_API_USAGES,
            VerifyPluginTask.FailureLevel.MISSING_DEPENDENCIES,
            VerifyPluginTask.FailureLevel.PLUGIN_STRUCTURE_WARNINGS
        )
        ides {
            ide(IntelliJPlatformType.IntellijIdeaCommunity, "2024.3.7")
            ide(IntelliJPlatformType.IntellijIdeaCommunity, "2025.2.6")
        }
    }
    buildSearchableOptions = false
}

tasks {
    test {
        testLogging {
            events("passed", "skipped", "failed")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        }
    }
}
