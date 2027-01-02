package com.onionkimchi.envsecretguard.ide

import com.intellij.codeInsight.intention.IntentionAction
import com.intellij.openapi.editor.Editor
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.TextRange
import com.intellij.psi.PsiDocumentManager
import com.intellij.psi.PsiFile
import com.onionkimchi.envsecretguard.core.EnvSecretQuickFixEngine
import com.onionkimchi.envsecretguard.core.SecretFinding

/**
 * Alt+Enter Quick-Fix intention attached to [SecretLeakAnnotator] findings.
 *
 * Uses only non-deprecated IntelliJ Platform 2024.2–2026.2+ APIs and holds only immutable
 * value fields so intention preview works safely without retaining PSI references.
 */
class EnvSecretQuickFixIntention(
    private val mode: Mode,
    private val filePath: String,
    private val line: Int,
    private val startOffset: Int,
    private val endOffset: Int,
    private val ruleTitle: String
) : IntentionAction, DumbAware {

    enum class Mode {
        EXTERNALIZE,
        SUPPRESS
    }

    override fun getText(): String {
        return when (mode) {
            Mode.EXTERNALIZE -> {
                val expr = EnvSecretQuickFixEngine.envLookupExpression(filePath)
                "EnvSecret Guard: Externalize $ruleTitle to $expr"
            }
            Mode.SUPPRESS -> {
                val comment = EnvSecretQuickFixEngine.inlineSuppressionComment(filePath)
                "EnvSecret Guard: Suppress on this line ($comment)"
            }
        }
    }

    override fun getFamilyName(): String = "EnvSecret Guard Quick-Fixes"

    override fun isAvailable(project: Project, editor: Editor?, file: PsiFile?): Boolean {
        if (file == null || !file.isWritable) return false
        val document = PsiDocumentManager.getInstance(project).getDocument(file) ?: editor?.document ?: return false
        val lineIndex = line - 1
        if (lineIndex !in 0 until document.lineCount) return false

        val lineStart = document.getLineStartOffset(lineIndex)
        val lineEnd = document.getLineEndOffset(lineIndex)
        val lineText = document.getText(TextRange(lineStart, lineEnd))

        return when (mode) {
            Mode.SUPPRESS -> !lineText.contains(EnvSecretQuickFixEngine.IGNORE_MARKER, ignoreCase = true)
            Mode.EXTERNALIZE -> {
                val relStart = startOffset - lineStart
                val relEnd = endOffset - lineStart
                relStart >= 0 && relEnd > relStart && relEnd <= lineText.length
            }
        }
    }

    override fun invoke(project: Project, editor: Editor?, file: PsiFile?) {
        if (file == null || !file.isWritable) return
        val documentManager = PsiDocumentManager.getInstance(project)
        val document = documentManager.getDocument(file) ?: editor?.document ?: return
        val lineIndex = line - 1
        if (lineIndex !in 0 until document.lineCount) return

        val lineStart = document.getLineStartOffset(lineIndex)
        val lineEnd = document.getLineEndOffset(lineIndex)
        val lineText = document.getText(TextRange(lineStart, lineEnd))

        val updatedLine = when (mode) {
            Mode.EXTERNALIZE -> {
                val relStart = (startOffset - lineStart).coerceIn(0, lineText.length)
                val relEnd = (endOffset - lineStart).coerceIn(relStart, lineText.length)
                if (relEnd <= relStart) return
                EnvSecretQuickFixEngine.externalizeSecretInLine(
                    line = lineText,
                    filePath = filePath,
                    matchStartInLine = relStart,
                    matchEndInLine = relEnd
                )
            }
            Mode.SUPPRESS -> EnvSecretQuickFixEngine.insertInlineSuppression(lineText, filePath)
        }

        if (updatedLine != lineText) {
            document.replaceString(lineStart, lineEnd, updatedLine)
            documentManager.commitDocument(document)
        }
    }

    override fun startInWriteAction(): Boolean = true

    companion object {
        fun externalize(finding: SecretFinding): EnvSecretQuickFixIntention {
            return EnvSecretQuickFixIntention(
                mode = Mode.EXTERNALIZE,
                filePath = finding.filePath,
                line = finding.line,
                startOffset = finding.startOffset,
                endOffset = finding.endOffset,
                ruleTitle = finding.title
            )
        }

        fun suppress(finding: SecretFinding): EnvSecretQuickFixIntention {
            return EnvSecretQuickFixIntention(
                mode = Mode.SUPPRESS,
                filePath = finding.filePath,
                line = finding.line,
                startOffset = finding.startOffset,
                endOffset = finding.endOffset,
                ruleTitle = finding.title
            )
        }
    }
}
