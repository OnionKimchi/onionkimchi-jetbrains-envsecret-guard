package com.onionkimchi.envsecretguard

import com.onionkimchi.envsecretguard.core.EnvDiffEngine
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EnvDiffEngineTest {
    @Test
    fun `detects missing, extra, empty keys and secrets leaked inside env example`() {
        val fakeStripeKey = "sk_" + "live_" + "9876543210AbCdEfGhIjKlMnOpQr"
        val template = """
            # App Config
            PORT=3000
            DATABASE_URL=postgres://localhost:5432/app
            STRIPE_SECRET_KEY=$fakeStripeKey
        """.trimIndent()

        val target = """
            export PORT=8080
            STRIPE_SECRET_KEY=
            DEBUG_FLAG=true # local only
        """.trimIndent()

        val report = EnvDiffEngine.compare(template, target)

        assertTrue(report.hasIssues)
        assertEquals(listOf("DATABASE_URL"), report.missingInTarget)
        assertEquals(listOf("DEBUG_FLAG"), report.extraInTarget)
        assertEquals(listOf("STRIPE_SECRET_KEY"), report.emptyInTarget)
        assertEquals(1, report.templateSecretFindings.size)
        assertEquals("STRIPE_LIVE_KEY", report.templateSecretFindings.first().ruleId)
    }

    @Test
    fun `generates sanitized env example preserving comments and non-sensitive defaults`() {
        val fakeGhToken = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        val liveEnv = """
            # Server settings
            PORT=8080
            NODE_ENV=production
            DATABASE_PASSWORD=SuperSecretPass99!
            GITHUB_TOKEN=$fakeGhToken
        """.trimIndent()

        val sanitized = EnvDiffEngine.generateSanitizedExample(liveEnv)

        assertTrue(sanitized.contains("# Server settings"))
        assertTrue(sanitized.contains("PORT=8080"))
        assertTrue(sanitized.contains("NODE_ENV=production"))
        assertTrue(sanitized.contains("DATABASE_PASSWORD=<REPLACE_WITH_DATABASE_PASSWORD>"))
        assertTrue(sanitized.contains("GITHUB_TOKEN=<REPLACE_WITH_GITHUB_TOKEN>"))
        assertFalse(sanitized.contains("SuperSecretPass99"))
        assertFalse(sanitized.contains("ghp_1234567890"))
    }
}
