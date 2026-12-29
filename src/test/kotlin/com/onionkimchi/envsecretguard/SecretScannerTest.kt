package com.onionkimchi.envsecretguard

import com.onionkimchi.envsecretguard.core.SecretScanner
import com.onionkimchi.envsecretguard.core.Severity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecretScannerTest {
    private val scanner = SecretScanner()

    @Test
    fun `detects AWS, GitHub, and Anthropic secrets and redacts raw values`() {
        val fakeAws = "AKIA" + "IOSFODNN7PRODKEY99"
        val fakeGh = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        val fakeClaude = "sk-ant-" + "api03-Zx9KqLmNpQrStUvWxYz0123456789abcdef"
        val sample = """
            AWS_KEY=$fakeAws
            GH_TOKEN=$fakeGh
            CLAUDE_KEY=$fakeClaude
        """.trimIndent()

        val findings = scanner.scanContent("config.env", sample)

        assertEquals(3, findings.size)
        assertEquals(listOf("AWS_ACCESS_KEY", "GITHUB_PAT", "ANTHROPIC_API_KEY"), findings.map { it.ruleId })
        assertTrue(findings.all { it.severity == Severity.CRITICAL })
        // Verify raw secret never appears in masked snippet
        assertFalse(findings[1].maskedSnippet.contains("1234567890abcdef"))
    }

    @Test
    fun `ignores placeholders and inline envsecret-ignore comments`() {
        val fakePlaceholderOpenAi = "sk-" + "proj-your_placeholder_key_replace_me_123456"
        val fakeIgnoredStripe = "sk_" + "live_" + "9876543210abcdefghijklmnop"
        val sample = """
            OPENAI_API_KEY=$fakePlaceholderOpenAi
            STRIPE_KEY=$fakeIgnoredStripe // envsecret-ignore
        """.trimIndent()

        val findings = scanner.scanContent("app.ts", sample)
        assertTrue(findings.isEmpty())
    }
}
