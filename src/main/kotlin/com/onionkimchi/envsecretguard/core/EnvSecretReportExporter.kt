package com.onionkimchi.envsecretguard.core

/**
 * Aggregated result of a local EnvSecret Guard project scan, combining secret findings
 * with optional `.env` vs `.env.example` parity drift analysis.
 */
data class ProjectScanSummary(
    val filesScanned: Int,
    val totalFilesDiscovered: Int,
    val truncatedByFreeTier: Boolean,
    val findings: List<SecretFinding>,
    val envDrift: EnvDriftReport? = null,
    val envTemplateFound: Boolean = false,
    val envTargetFound: Boolean = false
) {
    val criticalCount: Int
        get() = findings.count { it.severity == Severity.CRITICAL }

    val highCount: Int
        get() = findings.count { it.severity == Severity.HIGH }

    val mediumCount: Int
        get() = findings.count { it.severity == Severity.MEDIUM }
}

/**
 * Pure Kotlin Markdown and OWASP-safe CSV Security Audit Report Exporter.
 *
 * Security guarantees:
 *  1. NEVER outputs raw unmasked secrets — strictly uses [SecretFinding.maskedSnippet].
 *  2. Neutralizes OWASP spreadsheet formula injection prefixes (=, +, -, @, tab, CR) in CSV cells.
 */
object EnvSecretReportExporter {
    private val FORMULA_TRIGGER_CHARS = setOf('=', '+', '-', '@', '\t', '\r')

    fun exportMarkdown(summary: ProjectScanSummary, projectName: String = "Workspace"): String {
        val sb = StringBuilder()
        sb.appendLine("# EnvSecret Guard Security Audit Report")
        sb.appendLine()
        sb.appendLine("- **Project**: ${escapeMarkdown(projectName)}")
        sb.appendLine("- **Files Scanned**: ${summary.filesScanned} / ${summary.totalFilesDiscovered}")
        sb.appendLine(
            "- **Secret Findings**: ${summary.findings.size} " +
                "(Critical: ${summary.criticalCount}, High: ${summary.highCount}, Medium: ${summary.mediumCount})"
        )
        if (summary.truncatedByFreeTier) {
            sb.appendLine(
                "- **Notice**: Free tier scanned the first ${summary.filesScanned} files. " +
                    "Upgrade to EnvSecret Guard Pro for unlimited full-project batch scans."
            )
        }

        val drift = summary.envDrift
        sb.appendLine()
        sb.appendLine("## .env Parity Drift Summary")
        sb.appendLine()
        if (drift == null) {
            val detail = when {
                !summary.envTemplateFound && !summary.envTargetFound ->
                    "Neither `.env.example` nor `.env` was found at the project root."
                !summary.envTemplateFound ->
                    "`.env` was found, but `.env.example` is missing at the project root."
                else ->
                    "`.env.example` was found, but `.env` is missing at the project root."
            }
            sb.appendLine(detail)
        } else {
            sb.appendLine("- **Missing in `.env`**: ${drift.missingInTarget.size}" + formatKeyList(drift.missingInTarget))
            sb.appendLine("- **Extra in `.env`**: ${drift.extraInTarget.size}" + formatKeyList(drift.extraInTarget))
            sb.appendLine("- **Empty values in `.env`**: ${drift.emptyInTarget.size}" + formatKeyList(drift.emptyInTarget))
            sb.appendLine("- **Secrets leaked in `.env.example`**: ${drift.templateSecretFindings.size}")
        }

        sb.appendLine()
        sb.appendLine("## Secret Leak Findings")
        sb.appendLine()

        if (summary.findings.isEmpty()) {
            sb.appendLine("No hardcoded secret leaks were detected in scanned files.")
            return sb.toString()
        }

        sb.appendLine("| Severity | Rule | Type | File | Line | Masked Snippet | Remediation |")
        sb.appendLine("| --- | --- | --- | --- | ---: | --- | --- |")

        for (finding in summary.findings) {
            sb.append("| ")
            sb.append(escapeMarkdown(finding.severity.name)).append(" | ")
            sb.append(escapeMarkdown(finding.ruleId)).append(" | ")
            sb.append(escapeMarkdown(finding.title)).append(" | ")
            sb.append(escapeMarkdown(finding.filePath)).append(" | ")
            sb.append(finding.line).append(" | ")
            sb.append("`${escapeMarkdown(finding.maskedSnippet)}`").append(" | ")
            sb.append(escapeMarkdown(EnvSecretQuickFixEngine.remediationFor(finding.ruleId))).appendLine(" |")
        }

        return sb.toString()
    }

    fun exportCsv(summary: ProjectScanSummary): String = exportCsv(summary.findings)

    fun exportCsv(findings: List<SecretFinding>): String {
        val sb = StringBuilder()
        sb.appendLine("Severity,Rule,Type,File,Line,MaskedSnippet,Remediation")
        for (finding in findings) {
            val row = listOf(
                finding.severity.name,
                finding.ruleId,
                finding.title,
                finding.filePath,
                finding.line.toString(),
                finding.maskedSnippet,
                EnvSecretQuickFixEngine.remediationFor(finding.ruleId)
            ).joinToString(",") { csvCell(it) }
            sb.appendLine(row)
        }
        return sb.toString()
    }

    /**
     * OWASP CSV Formula Injection defense: prefixes dangerous leading characters with `'`.
     */
    fun neutralizeFormula(value: String): String {
        if (value.isEmpty()) return value
        val firstChar = value.first()
        val firstNonSpace = value.trimStart().firstOrNull()
        return if (firstChar in FORMULA_TRIGGER_CHARS ||
            (firstNonSpace != null && firstNonSpace in FORMULA_TRIGGER_CHARS)
        ) {
            "'$value"
        } else {
            value
        }
    }

    /**
     * Neutralizes formula triggers and applies RFC 4180 CSV cell quoting.
     */
    fun csvCell(raw: String): String {
        val safe = neutralizeFormula(raw)
        val needsQuoting = safe.any { it == ',' || it == '"' || it == '\n' || it == '\r' }
        return if (needsQuoting) {
            "\"${safe.replace("\"", "\"\"")}\""
        } else {
            safe
        }
    }

    private fun formatKeyList(keys: List<String>): String {
        if (keys.isEmpty()) return ""
        return " (${keys.joinToString(", ") { "`${escapeMarkdown(it)}`" }})"
    }

    private fun escapeMarkdown(value: String): String {
        return value
            .replace("\r\n", " ")
            .replace("\n", " ")
            .replace("|", "\\|")
            .replace("`", "'")
    }
}
