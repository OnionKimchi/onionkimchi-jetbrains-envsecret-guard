package com.onionkimchi.envsecretguard

import com.onionkimchi.envsecretguard.core.EnvDiffEngine
import com.onionkimchi.envsecretguard.core.EnvSecretReportExporter
import com.onionkimchi.envsecretguard.core.ProjectScanSummary
import com.onionkimchi.envsecretguard.core.SecretFinding
import com.onionkimchi.envsecretguard.core.SecretScanner
import com.onionkimchi.envsecretguard.core.Severity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class EnvSecretReportExporterTest {

    @Test
    fun `neutralizes OWASP CSV formula injection triggers and applies RFC 4180 escaping`() {
        assertEquals("'=cmd|' /C calc'!A0", EnvSecretReportExporter.neutralizeFormula("=cmd|' /C calc'!A0"))
        assertEquals("'+1+1", EnvSecretReportExporter.neutralizeFormula("+1+1"))
        assertEquals("'-2+3", EnvSecretReportExporter.neutralizeFormula("-2+3"))
        assertEquals("'@SUM(A1:A2)", EnvSecretReportExporter.neutralizeFormula("@SUM(A1:A2)"))
        assertEquals("'\tHYPERLINK(\"http://evil\")", EnvSecretReportExporter.neutralizeFormula("\tHYPERLINK(\"http://evil\")"))
        assertEquals("'\r=1+1", EnvSecretReportExporter.neutralizeFormula("\r=1+1"))
        assertEquals("'  =1+1", EnvSecretReportExporter.neutralizeFormula("  =1+1"))
        assertEquals("safe/path.kt", EnvSecretReportExporter.neutralizeFormula("safe/path.kt"))

        // RFC 4180 quoting for commas, double quotes, and formula triggers
        assertEquals("\"'=A1,B1\"", EnvSecretReportExporter.csvCell("=A1,B1"))
        assertEquals("\"say \"\"hi\"\"\"", EnvSecretReportExporter.csvCell("say \"hi\""))
    }

    @Test
    fun `exports Markdown and CSV reports without ever leaking raw unmasked secrets`() {
        val scanner = SecretScanner()
        val rawAws = "AKIA" + "IOSFODNN7PRODK99"
        val rawStripe = "sk_" + "live_" + "9876543210AbCdEfGhIjKlMnOpQr"
        val rawGh = "ghp_" + "1234567890abcdef1234567890abcdef1234"

        val source = """
            AWS_KEY=$rawAws
            STRIPE_KEY=$rawStripe
            GH_TOKEN=$rawGh
        """.trimIndent()

        val findings = scanner.scanContent("src/secrets.env", source)
        assertEquals(3, findings.size)

        val drift = EnvDiffEngine.compare(
            templateContent = "PORT=3000\nDATABASE_URL=postgres://localhost/db",
            targetContent = "PORT=8080\nEXTRA_FLAG=1"
        )

        val summary = ProjectScanSummary(
            filesScanned = 4,
            totalFilesDiscovered = 4,
            truncatedByFreeTier = false,
            findings = findings,
            envDrift = drift,
            envTemplateFound = true,
            envTargetFound = true
        )

        val markdown = EnvSecretReportExporter.exportMarkdown(summary, "demo-app")
        val csv = EnvSecretReportExporter.exportCsv(summary)

        // Markdown checks
        assertTrue(markdown.contains("# EnvSecret Guard Security Audit Report"))
        assertTrue(markdown.contains("demo-app"))
        assertTrue(markdown.contains("DATABASE_URL"))
        assertTrue(markdown.contains("EXTRA_FLAG"))
        assertTrue(markdown.contains("AWS_ACCESS_KEY"))
        assertTrue(markdown.contains("STRIPE_LIVE_KEY"))
        assertTrue(markdown.contains("GITHUB_PAT"))

        // CSV checks
        val csvLines = csv.trim().lines()
        assertEquals("Severity,Rule,Type,File,Line,MaskedSnippet,Remediation", csvLines.first())
        assertEquals(4, csvLines.size) // header + 3 findings

        // Critical security guarantee: raw secrets NEVER appear in Markdown or CSV
        for (rawSecret in listOf(rawAws, rawStripe, rawGh)) {
            assertFalse(markdown.contains(rawSecret), "Raw secret leaked into Markdown report!")
            assertFalse(csv.contains(rawSecret), "Raw secret leaked into CSV report!")
        }

        // Masked snippets DO appear in both outputs
        for (finding in findings) {
            assertTrue(markdown.contains(finding.maskedSnippet))
            assertTrue(csv.contains(finding.maskedSnippet))
        }
    }

    @Test
    fun `escapes malicious filenames in CSV and pipe characters in Markdown`() {
        val maliciousFinding = SecretFinding(
            ruleId = "AWS_ACCESS_KEY",
            title = "AWS | Key",
            severity = Severity.CRITICAL,
            filePath = "=HYPERLINK(\"http://evil.example\")/config.env",
            line = 7,
            startOffset = 0,
            endOffset = 20,
            maskedSnippet = "AKIA...K99 (len=20)"
        )
        val summary = ProjectScanSummary(
            filesScanned = 1,
            totalFilesDiscovered = 1,
            truncatedByFreeTier = false,
            findings = listOf(maliciousFinding)
        )

        val csv = EnvSecretReportExporter.exportCsv(listOf(maliciousFinding))
        val dataRow = csv.trim().lines()[1]
        assertTrue(dataRow.contains("\"'=HYPERLINK(\"\"http://evil.example\"\")/config.env\""))

        val md = EnvSecretReportExporter.exportMarkdown(summary, "pipe|project")
        assertTrue(md.contains("pipe\\|project"))
        assertTrue(md.contains("AWS \\| Key"))
    }
}
