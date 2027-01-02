package com.onionkimchi.envsecretguard.core

/**
 * Pure Kotlin, unit-testable engine for EnvSecret Guard Alt+Enter quick-fixes
 * and safe remediation guidance.
 *
 * Supports two deterministic, offline line transformations:
 *  1. Externalize a hardcoded secret into a language-appropriate environment variable lookup.
 *  2. Insert a language-appropriate inline suppression comment (`envsecret-ignore`).
 */
object EnvSecretQuickFixEngine {
    const val DEFAULT_ENV_VAR: String = "REPLACE_SECRET"
    const val IGNORE_MARKER: String = "envsecret-ignore"

    private val HASH_COMMENT_EXTENSIONS = setOf(
        "py", "sh", "bash", "zsh", "yml", "yaml", "toml", "rb", "r",
        "pl", "pm", "conf", "cfg", "ini", "properties", "env", "dockerfile",
        "tf", "tfvars", "mk", "ps1"
    )

    private val HASH_COMMENT_FILENAMES = setOf(
        "dockerfile", "makefile", "gemfile", "procfile", "rakefile", "vagrantfile"
    )

    private val DOUBLE_DASH_EXTENSIONS = setOf("sql", "lua", "hs")
    private val XML_COMMENT_EXTENSIONS = setOf("xml", "html", "htm", "svg", "md")

    private val CODE_EXPRESSION_EXTENSIONS = setOf(
        "kt", "kts", "java", "groovy", "scala",
        "js", "jsx", "mjs", "cjs", "ts", "tsx",
        "py", "go", "rb", "cs", "php"
    )

    private val ASSIGNMENT_SPLIT_RE = Regex("""^(.+?[:=]\s*)(["']?)(.+?)(["']?)$""")

    /**
     * Returns the safe environment-variable lookup expression for the given file path.
     */
    fun envLookupExpression(filePath: String, envVarName: String = DEFAULT_ENV_VAR): String {
        val safeVar = sanitizeEnvVarName(envVarName)
        return when (extractExtension(filePath)) {
            "kt", "kts", "java", "groovy", "scala" -> """System.getenv("$safeVar")"""
            "js", "jsx", "mjs", "cjs", "ts", "tsx" -> "process.env.$safeVar"
            "py" -> """os.environ["$safeVar"]"""
            "go" -> """os.Getenv("$safeVar")"""
            "rb" -> """ENV["$safeVar"]"""
            "cs" -> """Environment.GetEnvironmentVariable("$safeVar")"""
            "php" -> """getenv("$safeVar")"""
            else -> "\${$safeVar}"
        }
    }

    /**
     * Returns the inline suppression comment appropriate for the file type.
     */
    fun inlineSuppressionComment(filePath: String): String {
        val fileName = extractFileName(filePath).lowercase()
        val ext = extractExtension(filePath)
        return when {
            fileName == ".env" || fileName.startsWith(".env.") || fileName in HASH_COMMENT_FILENAMES ->
                "# $IGNORE_MARKER"
            ext in HASH_COMMENT_EXTENSIONS ->
                "# $IGNORE_MARKER"
            ext in DOUBLE_DASH_EXTENSIONS ->
                "-- $IGNORE_MARKER"
            ext in XML_COMMENT_EXTENSIONS ->
                "<!-- $IGNORE_MARKER -->"
            else ->
                "// $IGNORE_MARKER"
        }
    }

    /**
     * Externalizes a hardcoded secret span within a single line into a safe environment-variable lookup.
     *
     * Handles both:
     *  - Token-only matches inside quotes (e.g. `val key = "AKIA..."` -> `val key = System.getenv("REPLACE_SECRET")`)
     *  - Assignment matches (e.g. `api_key = "AbCd..."` -> `api_key = process.env.REPLACE_SECRET`)
     *  - Config/JSON/YAML/env files (preserving JSON quotes and using `${REPLACE_SECRET}`).
     */
    fun externalizeSecretInLine(
        line: String,
        filePath: String,
        matchStartInLine: Int,
        matchEndInLine: Int,
        envVarName: String = DEFAULT_ENV_VAR
    ): String {
        if (line.isEmpty()) return line
        val safeStart = matchStartInLine.coerceIn(0, line.length)
        val safeEnd = matchEndInLine.coerceIn(safeStart, line.length)
        if (safeEnd <= safeStart) return line

        val ext = extractExtension(filePath)
        val isCodeExpr = ext in CODE_EXPRESSION_EXTENSIONS
        val isJson = ext == "json" || ext == "jsonc"
        val lookupExpr = envLookupExpression(filePath, envVarName)
        val matchedText = line.substring(safeStart, safeEnd)

        // Case 1: Match itself includes an assignment key and separator (e.g., GENERIC_HIGH_ENTROPY_ASSIGNMENT)
        val assignMatch = ASSIGNMENT_SPLIT_RE.matchEntire(matchedText)
        if (assignMatch != null) {
            val prefix = assignMatch.groupValues[1]
            val openQuote = assignMatch.groupValues[2]
            val closeQuote = assignMatch.groupValues[4]
            val replacement = when {
                isCodeExpr -> "$prefix$lookupExpr"
                isJson -> "$prefix\"$lookupExpr\""
                openQuote.isNotEmpty() && openQuote == closeQuote -> "$prefix$openQuote$lookupExpr$closeQuote"
                else -> "$prefix$lookupExpr"
            }
            return line.substring(0, safeStart) + replacement + line.substring(safeEnd)
        }

        // Case 2: Match is the raw secret token itself (potentially enclosed in matching quotes)
        val hasSurroundingQuotes = safeStart > 0 && safeEnd < line.length &&
            ((line[safeStart - 1] == '"' && line[safeEnd] == '"') ||
                (line[safeStart - 1] == '\'' && line[safeEnd] == '\''))

        return if (hasSurroundingQuotes && isCodeExpr) {
            line.substring(0, safeStart - 1) + lookupExpr + line.substring(safeEnd + 1)
        } else {
            line.substring(0, safeStart) + lookupExpr + line.substring(safeEnd)
        }
    }

    /**
     * Appends an inline suppression comment to the given line (idempotent).
     */
    fun insertInlineSuppression(line: String, filePath: String): String {
        if (line.contains(IGNORE_MARKER, ignoreCase = true)) {
            return line
        }
        val hasCr = line.endsWith("\r")
        val body = if (hasCr) line.dropLast(1) else line
        val comment = inlineSuppressionComment(filePath)
        val updated = if (body.isBlank()) {
            comment
        } else {
            "${body.trimEnd()} $comment"
        }
        return if (hasCr) "$updated\r" else updated
    }

    /**
     * Returns actionable, safe remediation guidance tailored to the secret rule ID.
     * Never echoes raw secrets.
     */
    fun remediationFor(ruleId: String): String {
        return when (ruleId) {
            "AWS_ACCESS_KEY" ->
                "Revoke/rotate this IAM key in AWS IAM immediately, move credentials to AWS IAM roles or environment variables, and remove from Git history."
            "ANTHROPIC_API_KEY" ->
                "Rotate this key in the Anthropic Console, store it in a local .env file (gitignored) or secret manager, and load via environment variable."
            "OPENAI_API_KEY" ->
                "Revoke this key in OpenAI API settings, load it from environment variables (e.g. OPENAI_API_KEY), and ensure .env is listed in .gitignore."
            "GITHUB_PAT" ->
                "Revoke this token under GitHub Developer Settings, issue a fine-grained least-privilege replacement, and inject via CI/local environment variables."
            "STRIPE_LIVE_KEY" ->
                "Roll this live secret key immediately in the Stripe Dashboard, restrict access, and inject via your deployment secret manager."
            "SLACK_TOKEN" ->
                "Revoke/regenerate this Slack app token in Slack API settings and supply it via runtime environment variables."
            "PRIVATE_KEY_PEM" ->
                "Never commit PEM private keys. Store keys in a secret vault (AWS Secrets Manager, Vault, KMS) or mount read-only at runtime, and rotate the compromised key pair."
            "GENERIC_HIGH_ENTROPY_ASSIGNMENT" ->
                "Externalize high-entropy secrets into environment variables or a secret manager. If this is an intentional non-secret fixture, suppress with an inline envsecret-ignore comment."
            else ->
                "Move hardcoded credentials to environment variables or a secret manager, rotate the exposed value if it was committed, and keep .env out of version control."
        }
    }

    private fun extractFileName(filePath: String): String {
        val normalized = filePath.replace('\\', '/')
        return normalized.substringAfterLast('/')
    }

    private fun extractExtension(filePath: String): String {
        val name = extractFileName(filePath).lowercase()
        if (name == ".env" || name.startsWith(".env.")) return "env"
        val dot = name.lastIndexOf('.')
        return if (dot > 0 && dot < name.length - 1) name.substring(dot + 1) else ""
    }

    private fun sanitizeEnvVarName(raw: String): String {
        val cleaned = raw.trim()
            .uppercase()
            .replace(Regex("""[^A-Z0-9_]"""), "_")
            .trim('_')
        return cleaned.ifEmpty { DEFAULT_ENV_VAR }
    }
}
