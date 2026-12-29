package com.onionkimchi.envsecretguard.core

data class SecretFinding(
    val ruleId: String,
    val title: String,
    val severity: Severity,
    val filePath: String,
    val line: Int,
    val startOffset: Int,
    val endOffset: Int,
    val maskedSnippet: String
)

/**
 * Pure Kotlin secret scanner. Never retains or exposes raw credential strings in findings;
 * always redacts matched secrets before returning them to UI or logs.
 */
class SecretScanner(
    private val rules: List<SecretRule> = SecretRules.DEFAULT_RULES,
    private val inlineIgnoreMarker: String = "envsecret-ignore"
) {
    fun scanContent(filePath: String, content: String): List<SecretFinding> {
        if (content.isEmpty()) return emptyList()

        val findings = mutableListOf<SecretFinding>()
        val lines = content.split("\n")
        var lineOffset = 0

        for ((index, rawLine) in lines.withIndex()) {
            val lineNumber = index + 1
            if (rawLine.contains(inlineIgnoreMarker, ignoreCase = true)) {
                lineOffset += rawLine.length + 1
                continue
            }

            for (rule in rules) {
                for (match in rule.pattern.findAll(rawLine)) {
                    val candidate = if (match.groupValues.size > 1 && match.groupValues[1].isNotEmpty()) {
                        match.groupValues[1]
                    } else {
                        match.value
                    }

                    if (SecretRules.looksLikePlaceholder(candidate)) continue
                    if (rule.minEntropy > 0.0 && SecretRules.shannonEntropy(candidate) < rule.minEntropy) {
                        continue
                    }

                    val start = lineOffset + match.range.first
                    val end = lineOffset + match.range.last + 1

                    findings.add(
                        SecretFinding(
                            ruleId = rule.id,
                            title = rule.title,
                            severity = rule.severity,
                            filePath = filePath,
                            line = lineNumber,
                            startOffset = start,
                            endOffset = end,
                            maskedSnippet = maskSecret(candidate)
                        )
                    )
                }
            }

            lineOffset += rawLine.length + 1
        }

        // Deduplicate overlapping matches on the same span, keeping highest severity
        return findings
            .groupBy { it.line to it.startOffset }
            .values
            .map { group -> group.minBy { it.severity.ordinal } }
            .sortedWith(compareBy<SecretFinding> { it.line }.thenBy { it.startOffset })
    }

    companion object {
        fun maskSecret(secret: String): String {
            if (secret.length <= 8) return "****"
            val prefix = secret.take(4)
            val suffix = secret.takeLast(3)
            return "$prefix...$suffix (len=${secret.length})"
        }
    }
}
