package com.onionkimchi.envsecretguard.ide

import com.intellij.lang.annotation.AnnotationHolder
import com.intellij.lang.annotation.ExternalAnnotator
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiFile
import com.onionkimchi.envsecretguard.core.SecretFinding
import com.onionkimchi.envsecretguard.core.SecretScanner
import com.onionkimchi.envsecretguard.core.Severity

/**
 * Lightweight inline editor annotator (Free tier core feature).
 * Highlights detected secrets directly in the open editor with Alt+Enter quick-fixes
 * and zero network calls.
 */
class SecretLeakAnnotator : ExternalAnnotator<Pair<String, String>, List<SecretFinding>>() {
    private val scanner = SecretScanner()

    override fun collectInformation(file: PsiFile): Pair<String, String>? {
        val text = file.text
        if (text.isBlank() || text.length > 512_000) return null
        val path = file.virtualFile?.path ?: file.name
        return path to text
    }

    override fun doAnnotate(collectedInfo: Pair<String, String>?): List<SecretFinding> {
        if (collectedInfo == null) return emptyList()
        val (path, text) = collectedInfo
        return scanner.scanContent(path, text)
    }

    override fun apply(file: PsiFile, annotationResult: List<SecretFinding>?, holder: AnnotationHolder) {
        if (annotationResult.isNullOrEmpty()) return
        val maxLen = file.textLength

        for (finding in annotationResult) {
            val safeStart = finding.startOffset.coerceIn(0, maxLen)
            val safeEnd = finding.endOffset.coerceIn(safeStart, maxLen)
            if (safeEnd <= safeStart) continue

            val highlight = when (finding.severity) {
                Severity.CRITICAL -> HighlightSeverity.ERROR
                Severity.HIGH -> HighlightSeverity.WARNING
                Severity.MEDIUM -> HighlightSeverity.WEAK_WARNING
            }

            holder.newAnnotation(
                highlight,
                "[EnvSecret Guard] Potential ${finding.title} detected (${finding.maskedSnippet}). Press Alt+Enter to externalize or suppress."
            )
                .range(TextRange(safeStart, safeEnd))
                .withFix(EnvSecretQuickFixIntention.externalize(finding))
                .withFix(EnvSecretQuickFixIntention.suppress(finding))
                .create()
        }
    }
}
