package com.onionkimchi.envsecretguard.ide

import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.util.Disposer
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBPanel
import com.intellij.ui.components.JBScrollPane
import com.intellij.ui.components.JBTextArea
import com.intellij.ui.content.ContentFactory
import com.intellij.ui.table.JBTable
import com.onionkimchi.envsecretguard.core.EnvSecretQuickFixEngine
import com.onionkimchi.envsecretguard.core.ProjectScanSummary
import com.onionkimchi.envsecretguard.core.SecretFinding
import com.onionkimchi.envsecretguard.core.Severity
import com.onionkimchi.envsecretguard.license.CheckLicense
import com.onionkimchi.envsecretguard.license.LicenseState
import java.awt.BorderLayout
import java.awt.Dimension
import java.awt.FlowLayout
import java.awt.event.MouseAdapter
import java.awt.event.MouseEvent
import javax.swing.BorderFactory
import javax.swing.JButton
import javax.swing.JSplitPane
import javax.swing.ListSelectionModel
import javax.swing.table.DefaultTableModel

/**
 * Interactive bottom Tool Window for EnvSecret Guard.
 * Displays license tier badge, scan/drift summary counters, severity filter, findings table
 * with double-click jump-to-file navigation, remediation guidance, `.env` drift summary,
 * and Pro-gated Markdown / OWASP-safe CSV audit report export.
 */
class EnvSecretToolWindowFactory : ToolWindowFactory, DumbAware {

    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val service = EnvSecretProjectService.getInstance(project)
        val panel = EnvSecretToolWindowPanel(project, service)
        val content = ContentFactory.getInstance().createContent(panel, "Security Inspector", false)
        Disposer.register(content) { panel.dispose() }
        toolWindow.contentManager.addContent(content)
    }

    private class EnvSecretToolWindowPanel(
        private val project: Project,
        private val service: EnvSecretProjectService
    ) : JBPanel<EnvSecretToolWindowPanel>(BorderLayout()) {

        private var latestSummary: ProjectScanSummary? = null
        private var allFindings: List<SecretFinding> = emptyList()
        private var visibleFindings: List<SecretFinding> = emptyList()

        private val statusLabel = JBLabel()
        private val severityCombo = ComboBox(arrayOf("All Severities", "CRITICAL", "HIGH", "MEDIUM"))
        private val scanButton = JButton("Scan Project")
        private val exportMdButton = JButton("Export MD")
        private val exportCsvButton = JButton("Export CSV")

        private val tableModel = object : DefaultTableModel(
            arrayOf("Severity", "Rule / Type", "File", "Line", "Masked Snippet"),
            0
        ) {
            override fun isCellEditable(row: Int, column: Int): Boolean = false
        }

        private val findingsTable = JBTable(tableModel).apply {
            setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
            autoCreateRowSorter = true
            rowHeight = 24
            emptyText.text = "Click 'Scan Project' to inspect local files for secret leaks and .env drift."
            columnModel.getColumn(0).preferredWidth = 80
            columnModel.getColumn(1).preferredWidth = 240
            columnModel.getColumn(2).preferredWidth = 240
            columnModel.getColumn(3).preferredWidth = 55
            columnModel.getColumn(4).preferredWidth = 200
        }

        private val detailArea = JBTextArea().apply {
            isEditable = false
            lineWrap = true
            wrapStyleWord = true
            border = BorderFactory.createEmptyBorder(8, 10, 8, 10)
            text = "Run 'Scan Project' to audit local files. Double-click any finding row to jump directly to the source line."
        }

        private val summaryListener: (ProjectScanSummary) -> Unit = { summary ->
            latestSummary = summary
            allFindings = summary.findings
            updateHeader(summary)
            refreshTable()
        }

        init {
            border = BorderFactory.createEmptyBorder(8, 10, 8, 10)

            val controls = JBPanel<JBPanel<*>>(FlowLayout(FlowLayout.RIGHT, 6, 0)).apply {
                isOpaque = false
                add(JBLabel("Severity:"))
                add(severityCombo)
                add(scanButton)
                add(exportMdButton)
                add(exportCsvButton)
            }

            val topBar = JBPanel<JBPanel<*>>(BorderLayout(10, 0)).apply {
                border = BorderFactory.createEmptyBorder(0, 0, 8, 0)
                add(statusLabel, BorderLayout.WEST)
                add(controls, BorderLayout.EAST)
            }

            val detailScroll = JBScrollPane(detailArea).apply {
                preferredSize = Dimension(100, 120)
                border = BorderFactory.createTitledBorder("Remediation Guidance & .env Drift Summary")
            }

            val splitPane = JSplitPane(
                JSplitPane.VERTICAL_SPLIT,
                JBScrollPane(findingsTable),
                detailScroll
            ).apply {
                resizeWeight = 0.68
                border = BorderFactory.createEmptyBorder()
            }

            add(topBar, BorderLayout.NORTH)
            add(splitPane, BorderLayout.CENTER)

            severityCombo.addActionListener { refreshTable() }
            scanButton.addActionListener { service.runProjectScan(notifyUser = true) }
            exportMdButton.addActionListener { service.exportReport(asCsv = false) }
            exportCsvButton.addActionListener { service.exportReport(asCsv = true) }

            findingsTable.selectionModel.addListSelectionListener { event ->
                if (!event.valueIsAdjusting) {
                    updateDetailPane()
                }
            }

            findingsTable.addMouseListener(object : MouseAdapter() {
                override fun mouseClicked(e: MouseEvent) {
                    if (e.clickCount == 2) {
                        navigateToSelectedFinding()
                    }
                }
            })

            updateHeader(null)
            service.addListener(summaryListener)
        }

        fun dispose() {
            service.removeListener(summaryListener)
        }

        private fun updateHeader(summary: ProjectScanSummary?) {
            val tierBadge = when (CheckLicense.resolveState()) {
                LicenseState.LICENSED -> "PRO"
                LicenseState.EVALUATION -> "TRIAL"
                LicenseState.UNLICENSED -> "FREE"
                LicenseState.INITIALIZING -> "FREE"
            }

            if (summary == null) {
                statusLabel.text =
                    "<html><b>EnvSecret Guard</b> [$tierBadge] &mdash; 100% Local / Zero-Server Secret &amp; .env Inspector</html>"
                return
            }

            val drift = summary.envDrift
            val driftSegment = if (drift != null) {
                " &nbsp;|&nbsp; .env drift: <b>${drift.missingInTarget.size}</b> missing, <b>${drift.extraInTarget.size}</b> extra"
            } else {
                " &nbsp;|&nbsp; .env drift: n/a"
            }

            val truncSegment = if (summary.truncatedByFreeTier) {
                " &nbsp;|&nbsp; <i>Free limit: ${summary.filesScanned}/${summary.totalFilesDiscovered} files</i>"
            } else {
                ""
            }

            statusLabel.text = "<html><b>EnvSecret Guard</b> [$tierBadge]" +
                " &nbsp;|&nbsp; Files: <b>${summary.filesScanned}</b>" +
                " &nbsp;|&nbsp; Findings: <b>${summary.findings.size}</b> " +
                "(C:${summary.criticalCount} / H:${summary.highCount} / M:${summary.mediumCount})" +
                "$driftSegment$truncSegment</html>"
        }

        private fun refreshTable() {
            val selectedFilter = severityCombo.selectedItem as? String ?: "All Severities"
            visibleFindings = when (selectedFilter) {
                "CRITICAL" -> allFindings.filter { it.severity == Severity.CRITICAL }
                "HIGH" -> allFindings.filter { it.severity == Severity.HIGH }
                "MEDIUM" -> allFindings.filter { it.severity == Severity.MEDIUM }
                else -> allFindings
            }

            tableModel.rowCount = 0
            for (finding in visibleFindings) {
                tableModel.addRow(
                    arrayOf(
                        finding.severity.name,
                        "${finding.ruleId} — ${finding.title}",
                        finding.filePath,
                        finding.line,
                        finding.maskedSnippet
                    )
                )
            }

            if (visibleFindings.isNotEmpty()) {
                findingsTable.setRowSelectionInterval(0, 0)
            }
            updateDetailPane()
        }

        private fun getSelectedFinding(): SecretFinding? {
            val viewRow = findingsTable.selectedRow
            if (viewRow < 0) return null
            val modelRow = findingsTable.convertRowIndexToModel(viewRow)
            return visibleFindings.getOrNull(modelRow)
        }

        private fun navigateToSelectedFinding() {
            val finding = getSelectedFinding() ?: return
            val virtualFile = service.resolveVirtualFile(finding.filePath) ?: return
            OpenFileDescriptor(project, virtualFile, (finding.line - 1).coerceAtLeast(0), 0).navigate(true)
        }

        private fun updateDetailPane() {
            val finding = getSelectedFinding()
            val summary = latestSummary

            detailArea.text = buildString {
                if (finding != null) {
                    val suppressSyntax = EnvSecretQuickFixEngine.inlineSuppressionComment(finding.filePath)
                    val lookupSample = EnvSecretQuickFixEngine.envLookupExpression(finding.filePath)
                    appendLine("[${finding.severity.name}] ${finding.ruleId} — ${finding.title}")
                    appendLine("Location: ${finding.filePath}:${finding.line}  |  Masked: ${finding.maskedSnippet}")
                    appendLine("Remediation: ${EnvSecretQuickFixEngine.remediationFor(finding.ruleId)}")
                    appendLine("Quick-Fix (Alt+Enter): Externalize to `$lookupSample` or suppress with `$suppressSyntax`")
                } else if (summary == null) {
                    appendLine("No project scan has been run yet. Click 'Scan Project' to inspect local files.")
                } else if (allFindings.isEmpty()) {
                    appendLine("All ${summary.filesScanned} scanned file(s) passed secret leak checks with 0 findings.")
                } else {
                    appendLine("No findings match the active severity filter.")
                }

                if (summary != null) {
                    appendLine()
                    append(formatDriftSummary(summary))
                }
            }
            detailArea.caretPosition = 0
        }

        private fun formatDriftSummary(summary: ProjectScanSummary): String {
            val drift = summary.envDrift
            if (drift == null) {
                return when {
                    !summary.envTemplateFound && !summary.envTargetFound ->
                        ".env Drift: Neither .env.example nor .env found at project root."
                    !summary.envTemplateFound ->
                        ".env Drift: .env found, but .env.example is missing at project root."
                    else ->
                        ".env Drift: .env.example found, but .env is missing at project root."
                }
            }

            return buildString {
                append(".env Parity Drift (.env.example vs .env): ")
                if (!drift.hasIssues) {
                    append("In sync (0 missing, 0 extra, 0 empty, 0 template leaks).")
                } else {
                    append("${drift.missingInTarget.size} missing, ")
                    append("${drift.extraInTarget.size} extra, ")
                    append("${drift.emptyInTarget.size} empty, ")
                    append("${drift.templateSecretFindings.size} template secret leak(s).")
                    if (drift.missingInTarget.isNotEmpty()) {
                        appendLine()
                        append("  Missing in .env: ${drift.missingInTarget.joinToString(", ")}")
                    }
                    if (drift.extraInTarget.isNotEmpty()) {
                        appendLine()
                        append("  Extra in .env: ${drift.extraInTarget.joinToString(", ")}")
                    }
                    if (drift.emptyInTarget.isNotEmpty()) {
                        appendLine()
                        append("  Empty in .env: ${drift.emptyInTarget.joinToString(", ")}")
                    }
                }
            }
        }
    }
}
