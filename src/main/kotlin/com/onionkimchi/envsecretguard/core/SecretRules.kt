package com.onionkimchi.envsecretguard.core

import kotlin.math.ln

enum class Severity {
    CRITICAL,
    HIGH,
    MEDIUM
}

data class SecretRule(
    val id: String,
    val title: String,
    val severity: Severity,
    val pattern: Regex,
    val minEntropy: Double = 0.0
)

/**
 * Curated offline signatures for cloud, LLM, VCS, payment, and private key leaks.
 * Zero external dependencies; runs 100% inside the local IDE JVM.
 */
object SecretRules {
    val DEFAULT_RULES: List<SecretRule> = listOf(
        SecretRule(
            id = "AWS_ACCESS_KEY",
            title = "AWS Access Key ID",
            severity = Severity.CRITICAL,
            pattern = Regex("""\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b""")
        ),
        SecretRule(
            id = "ANTHROPIC_API_KEY",
            title = "Anthropic API Key",
            severity = Severity.CRITICAL,
            pattern = Regex("""\bsk-ant-[A-Za-z0-9_-]{20,}\b"""),
            minEntropy = 3.2
        ),
        SecretRule(
            id = "OPENAI_API_KEY",
            title = "OpenAI API Key",
            severity = Severity.CRITICAL,
            pattern = Regex("""\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b"""),
            minEntropy = 3.2
        ),
        SecretRule(
            id = "GITHUB_PAT",
            title = "GitHub Personal Access Token",
            severity = Severity.CRITICAL,
            pattern = Regex("""\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b""")
        ),
        SecretRule(
            id = "STRIPE_LIVE_KEY",
            title = "Stripe Live Secret Key",
            severity = Severity.CRITICAL,
            pattern = Regex("""\bsk_live_[A-Za-z0-9]{20,}\b""")
        ),
        SecretRule(
            id = "SLACK_TOKEN",
            title = "Slack Bot/User Token",
            severity = Severity.HIGH,
            pattern = Regex("""\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b""")
        ),
        SecretRule(
            id = "PRIVATE_KEY_PEM",
            title = "PEM Private Key Block",
            severity = Severity.CRITICAL,
            pattern = Regex("""-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----""")
        ),
        SecretRule(
            id = "GENERIC_HIGH_ENTROPY_ASSIGNMENT",
            title = "High-Entropy Secret Assignment",
            severity = Severity.MEDIUM,
            pattern = Regex("""(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|private_?key|client_?secret)\b\s*[:=]\s*["']?([A-Za-z0-9_\-+/=]{24,})["']?"""),
            minEntropy = 3.8
        )
    )

    private val PLACEHOLDER_MARKERS = listOf(
        "example", "placeholder", "changeme", "your_", "replace_me",
        "dummy", "sample", "xxxx", "test_key", "fake_", "<", ">"
    )

    /**
     * Compute Shannon entropy in bits per character to reduce false positives on placeholders.
     */
    fun shannonEntropy(input: String): Double {
        if (input.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (ch in input) {
            counts[ch] = (counts[ch] ?: 0) + 1
        }
        val len = input.length.toDouble()
        var entropy = 0.0
        for (count in counts.values) {
            val p = count / len
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }

    /**
     * Detect common non-secret documentation placeholders so developer workflows stay quiet.
     */
    fun looksLikePlaceholder(value: String): Boolean {
        val lower = value.lowercase()
        if (PLACEHOLDER_MARKERS.any { lower.contains(it) }) return true
        // Repeated single character (e.g., "aaaaaaaaaaaaaaaaaaaaaaaa")
        if (value.length >= 8 && value.toSet().size <= 2) return true
        return false
    }
}
