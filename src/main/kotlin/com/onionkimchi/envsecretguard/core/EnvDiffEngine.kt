package com.onionkimchi.envsecretguard.core

data class EnvEntry(
    val key: String,
    val value: String,
    val line: Int
)

data class EnvDriftReport(
    val missingInTarget: List<String>,
    val extraInTarget: List<String>,
    val emptyInTarget: List<String>,
    val templateSecretFindings: List<SecretFinding>
) {
    val hasIssues: Boolean
        get() = missingInTarget.isNotEmpty() ||
            extraInTarget.isNotEmpty() ||
            emptyInTarget.isNotEmpty() ||
            templateSecretFindings.isNotEmpty()
}

/**
 * Pure Kotlin .env Parser, Drift Differ, and Sanitized .env.example Generator.
 * Solves two painful daily team failures:
 *  1. Missing keys between .env.example and local/production .env files.
 *  2. Accidentally committing real secrets inside .env.example templates.
 */
object EnvDiffEngine {
    private val LINE_RE = Regex("""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$""")
    private val SENSITIVE_KEY_RE = Regex("""(?i)(secret|token|password|passwd|pwd|api_?key|private_?key|auth|credential)""")

    fun parse(content: String): Map<String, EnvEntry> {
        val result = LinkedHashMap<String, EnvEntry>()
        content.lines().forEachIndexed { idx, rawLine ->
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) return@forEachIndexed
            val match = LINE_RE.matchEntire(rawLine) ?: return@forEachIndexed

            val key = match.groupValues[1]
            var rawVal = match.groupValues[2].trim()

            // Strip inline comments when unquoted
            if (!rawVal.startsWith("\"") && !rawVal.startsWith("'")) {
                val hashIdx = rawVal.indexOf(" #")
                if (hashIdx >= 0) {
                    rawVal = rawVal.substring(0, hashIdx).trim()
                }
            } else if (rawVal.length >= 2 && rawVal.first() == rawVal.last()) {
                rawVal = rawVal.substring(1, rawVal.length - 1)
            }

            result[key] = EnvEntry(key = key, value = rawVal, line = idx + 1)
        }
        return result
    }

    /**
     * Compare a template (.env.example) against a target (.env).
     * Also scans the template itself to ensure no live credentials leaked into .env.example.
     */
    fun compare(
        templateContent: String,
        targetContent: String,
        templatePath: String = ".env.example",
        scanner: SecretScanner = SecretScanner()
    ): EnvDriftReport {
        val templateEntries = parse(templateContent)
        val targetEntries = parse(targetContent)

        val missingInTarget = templateEntries.keys.filter { it !in targetEntries.keys }.sorted()
        val extraInTarget = targetEntries.keys.filter { it !in templateEntries.keys }.sorted()
        val emptyInTarget = targetEntries.values
            .filter { it.value.isBlank() }
            .map { it.key }
            .sorted()

        val templateSecretFindings = scanner.scanContent(templatePath, templateContent)

        return EnvDriftReport(
            missingInTarget = missingInTarget,
            extraInTarget = extraInTarget,
            emptyInTarget = emptyInTarget,
            templateSecretFindings = templateSecretFindings
        )
    }

    /**
     * Generate a sanitized .env.example from a live .env file, preserving comments/structure
     * while scrubbing sensitive values into safe placeholders.
     */
    fun generateSanitizedExample(liveEnvContent: String): String {
        val scanner = SecretScanner()
        return liveEnvContent.lines().joinToString("\n") { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                line
            } else {
                val match = LINE_RE.matchEntire(line)
                if (match == null) {
                    line
                } else {
                    val key = match.groupValues[1]
                    val value = match.groupValues[2].trim()
                    val isSecretValue = scanner.scanContent(".env", line).isNotEmpty()
                    val isSensitiveKey = SENSITIVE_KEY_RE.containsMatchIn(key)

                    if (isSecretValue || isSensitiveKey) {
                        "$key=<REPLACE_WITH_${key.uppercase()}>"
                    } else if (value.isEmpty()) {
                        "$key="
                    } else {
                        "$key=$value"
                    }
                }
            }
        }
    }
}
