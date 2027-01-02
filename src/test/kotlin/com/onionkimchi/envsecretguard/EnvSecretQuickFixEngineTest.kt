package com.onionkimchi.envsecretguard

import com.onionkimchi.envsecretguard.core.EnvSecretQuickFixEngine
import com.onionkimchi.envsecretguard.core.SecretRules
import com.onionkimchi.envsecretguard.core.SecretScanner
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EnvSecretQuickFixEngineTest {
    private val scanner = SecretScanner()

    @Test
    fun `externalizes quoted secret token across Kotlin, Java, JS, TS, Python, YAML, JSON, and env`() {
        val fakeAws = "AKIA" + "IOSFODNN7PRODK99"

        // Kotlin
        val ktLine = "val awsKey = \"$fakeAws\""
        val ktFinding = scanner.scanContent("src/Config.kt", ktLine).single()
        val ktFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            ktLine, "src/Config.kt", ktFinding.startOffset, ktFinding.endOffset
        )
        assertEquals("val awsKey = System.getenv(\"REPLACE_SECRET\")", ktFixed)
        assertTrue(scanner.scanContent("src/Config.kt", ktFixed).isEmpty())

        // Java
        val javaLine = "String awsKey = \"$fakeAws\";"
        val javaFinding = scanner.scanContent("src/Config.java", javaLine).single()
        val javaFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            javaLine, "src/Config.java", javaFinding.startOffset, javaFinding.endOffset
        )
        assertEquals("String awsKey = System.getenv(\"REPLACE_SECRET\");", javaFixed)
        assertTrue(scanner.scanContent("src/Config.java", javaFixed).isEmpty())

        // TypeScript
        val tsLine = "const awsKey = '$fakeAws';"
        val tsFinding = scanner.scanContent("src/config.ts", tsLine).single()
        val tsFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            tsLine, "src/config.ts", tsFinding.startOffset, tsFinding.endOffset
        )
        assertEquals("const awsKey = process.env.REPLACE_SECRET;", tsFixed)
        assertTrue(scanner.scanContent("src/config.ts", tsFixed).isEmpty())

        // Python
        val pyLine = "aws_key = \"$fakeAws\""
        val pyFinding = scanner.scanContent("app.py", pyLine).single()
        val pyFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            pyLine, "app.py", pyFinding.startOffset, pyFinding.endOffset
        )
        assertEquals("aws_key = os.environ[\"REPLACE_SECRET\"]", pyFixed)
        assertTrue(scanner.scanContent("app.py", pyFixed).isEmpty())

        // YAML
        val yamlLine = "aws_key: \"$fakeAws\""
        val yamlFinding = scanner.scanContent("config.yml", yamlLine).single()
        val yamlFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            yamlLine, "config.yml", yamlFinding.startOffset, yamlFinding.endOffset
        )
        assertEquals("aws_key: \"\${REPLACE_SECRET}\"", yamlFixed)
        assertTrue(scanner.scanContent("config.yml", yamlFixed).isEmpty())

        // JSON preserves valid JSON quoting
        val jsonLine = "  \"aws_key\": \"$fakeAws\""
        val jsonFinding = scanner.scanContent("settings.json", jsonLine).single()
        val jsonFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            jsonLine, "settings.json", jsonFinding.startOffset, jsonFinding.endOffset
        )
        assertEquals("  \"aws_key\": \"\${REPLACE_SECRET}\"", jsonFixed)
        assertTrue(scanner.scanContent("settings.json", jsonFixed).isEmpty())

        // .env
        val envLine = "AWS_KEY=$fakeAws"
        val envFinding = scanner.scanContent(".env", envLine).single()
        val envFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            envLine, ".env", envFinding.startOffset, envFinding.endOffset
        )
        assertEquals("AWS_KEY=\${REPLACE_SECRET}", envFixed)
        assertTrue(scanner.scanContent(".env", envFixed).isEmpty())
    }

    @Test
    fun `externalizes generic high-entropy assignment while preserving key name`() {
        val fakeSecret = "Zx9KqLmNpQrStUvWxYz0123456789AbCd"

        val jsLine = "const api_key = \"$fakeSecret\";"
        val finding = scanner.scanContent("client.js", jsLine).single()
        assertEquals("GENERIC_HIGH_ENTROPY_ASSIGNMENT", finding.ruleId)

        val fixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            jsLine, "client.js", finding.startOffset, finding.endOffset
        )
        assertEquals("const api_key = process.env.REPLACE_SECRET;", fixed)
        assertFalse(fixed.contains(fakeSecret))
        assertTrue(scanner.scanContent("client.js", fixed).isEmpty())

        // YAML assignment keeps quoted placeholder cleanly
        val yamlLine = "api_key: \"$fakeSecret\""
        val yamlFinding = scanner.scanContent("config.yaml", yamlLine).single()
        assertEquals("GENERIC_HIGH_ENTROPY_ASSIGNMENT", yamlFinding.ruleId)

        val yamlFixed = EnvSecretQuickFixEngine.externalizeSecretInLine(
            yamlLine, "config.yaml", yamlFinding.startOffset, yamlFinding.endOffset
        )
        assertEquals("api_key: \"\${REPLACE_SECRET}\"", yamlFixed)
        assertFalse(yamlFixed.contains(fakeSecret))
        assertTrue(scanner.scanContent("config.yaml", yamlFixed).isEmpty())
    }

    @Test
    fun `inserts language-appropriate inline suppression comments idempotently`() {
        val fakeGh = "ghp_" + "1234567890abcdef1234567890abcdef1234"

        val ktLine = "val token = \"$fakeGh\""
        val ktSuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(ktLine, "App.kt")
        assertTrue(ktSuppressed.endsWith("// envsecret-ignore"))
        assertEquals(ktSuppressed, EnvSecretQuickFixEngine.insertInlineSuppression(ktSuppressed, "App.kt"))
        assertTrue(scanner.scanContent("App.kt", ktSuppressed).isEmpty())

        val pyLine = "token = \"$fakeGh\""
        val pySuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(pyLine, "main.py")
        assertTrue(pySuppressed.endsWith("# envsecret-ignore"))
        assertTrue(scanner.scanContent("main.py", pySuppressed).isEmpty())

        val envLine = "GH_TOKEN=$fakeGh"
        val envSuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(envLine, ".env.local")
        assertTrue(envSuppressed.endsWith("# envsecret-ignore"))
        assertTrue(scanner.scanContent(".env.local", envSuppressed).isEmpty())

        val yamlLine = "token: $fakeGh"
        val yamlSuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(yamlLine, "deploy.yaml")
        assertTrue(yamlSuppressed.endsWith("# envsecret-ignore"))
        assertTrue(scanner.scanContent("deploy.yaml", yamlSuppressed).isEmpty())

        val sqlLine = "SELECT '$fakeGh';"
        val sqlSuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(sqlLine, "seed.sql")
        assertTrue(sqlSuppressed.endsWith("-- envsecret-ignore"))
        assertTrue(scanner.scanContent("seed.sql", sqlSuppressed).isEmpty())

        val xmlLine = "<token>$fakeGh</token>"
        val xmlSuppressed = EnvSecretQuickFixEngine.insertInlineSuppression(xmlLine, "config.xml")
        assertTrue(xmlSuppressed.endsWith("<!-- envsecret-ignore -->"))
        assertTrue(scanner.scanContent("config.xml", xmlSuppressed).isEmpty())
    }

    @Test
    fun `provides non-blank remediation guidance for every built-in rule`() {
        for (rule in SecretRules.DEFAULT_RULES) {
            val guidance = EnvSecretQuickFixEngine.remediationFor(rule.id)
            assertTrue(guidance.isNotBlank(), "Expected guidance for ${rule.id}")
        }
        assertTrue(EnvSecretQuickFixEngine.remediationFor("UNKNOWN_CUSTOM_RULE").isNotBlank())
    }
}
