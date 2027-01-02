package com.onionkimchi.envsecretguard.ide

import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.components.Service
import com.intellij.openapi.fileChooser.FileChooserFactory
import com.intellij.openapi.fileChooser.FileSaverDescriptor
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.vfs.VirtualFileManager
import com.onionkimchi.envsecretguard.core.EnvDiffEngine
import com.onionkimchi.envsecretguard.core.EnvDriftReport
import com.onionkimchi.envsecretguard.core.EnvSecretReportExporter
import com.onionkimchi.envsecretguard.core.ProjectScanSummary
import com.onionkimchi.envsecretguard.core.SecretFinding
import com.onionkimchi.envsecretguard.core.SecretScanner
import com.onionkimchi.envsecretguard.license.CheckLicense
import com.onionkimchi.envsecretguard.license.GuardFeature
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import javax.swing.SwingUtilities

/**
 * Project-scoped service coordinating offline secret scans, `.env` vs `.env.example` parity drift
 * checks, Tool Window listener notifications (always dispatched on EDT), and audit report exports.
 */
@Service(Service.Level.PROJECT)
class EnvSecretProjectService(private val project: Project) {

    private val scanner = SecretScanner()
    private val listeners = CopyOnWriteArrayList<(ProjectScanSummary) -> Unit>()

    @Volatile
    var lastSummary: ProjectScanSummary? = null
        private set

    fun addListener(listener: (ProjectScanSummary) -> Unit) {
        listeners.add(listener)
        val current = lastSummary
        if (current != null) {
            SwingUtilities.invokeLater { listener(current) }
        }
    }

    fun removeListener(listener: (ProjectScanSummary) -> Unit) {
        listeners.remove(listener)
    }

    /**
     * Runs a 100% local project scan for leaked secrets and `.env` parity drift.
     *
     * Free tier scans up to [FREE_TIER_FILE_LIMIT] prioritized files plus root `.env` parity diff;
     * Pro tier unlocks unlimited full-project batch scanning.
     */
    fun runProjectScan(notifyUser: Boolean = true): ProjectScanSummary {
        val basePath = project.basePath
        val baseDir = basePath?.let {
            VirtualFileManager.getInstance().refreshAndFindFileByNioPath(Path.of(it))
        }

        if (baseDir == null) {
            val empty = ProjectScanSummary(
                filesScanned = 0,
                totalFilesDiscovered = 0,
                truncatedByFreeTier = false,
                findings = emptyList()
            )
            publish(empty)
            return empty
        }

        val discovered = linkedMapOf<String, VirtualFile>()

        // Prioritize open editor files so Free tier users always scan active files first.
        val openFiles = runCatching { FileEditorManager.getInstance(project).selectedFiles }.getOrNull()
        openFiles?.forEach { vf ->
            if (isScannableFile(vf)) {
                discovered[vf.path] = vf
            }
        }

        // Also prioritize root .env and .env.example if present.
        val envExample = baseDir.findChild(".env.example")
        val envFile = baseDir.findChild(".env")
        if (envExample != null && isScannableFile(envExample)) {
            discovered.putIfAbsent(envExample.path, envExample)
        }
        if (envFile != null && isScannableFile(envFile)) {
            discovered.putIfAbsent(envFile.path, envFile)
        }

        val projectFiles = mutableListOf<VirtualFile>()
        collectScannableFiles(baseDir, projectFiles)
        projectFiles.sortBy { it.path }
        for (vf in projectFiles) {
            discovered.putIfAbsent(vf.path, vf)
        }

        val allCandidates = discovered.values.toList()
        val batchAccess = CheckLicense.canUseFeature(GuardFeature.PROJECT_BATCH_SCAN)
        val totalDiscovered = allCandidates.size
        val truncated = !batchAccess.allowed && totalDiscovered > FREE_TIER_FILE_LIMIT
        val filesToScan = if (truncated) allCandidates.take(FREE_TIER_FILE_LIMIT) else allCandidates

        val findings = mutableListOf<SecretFinding>()
        for (vf in filesToScan) {
            runCatching {
                val text = String(vf.contentsToByteArray(), StandardCharsets.UTF_8)
                val displayPath = toRelativePath(basePath, vf.path)
                findings.addAll(scanner.scanContent(displayPath, text))
            }
        }

        val driftReport: EnvDriftReport? = if (envExample != null && envFile != null) {
            runCatching {
                EnvDiffEngine.compare(
                    templateContent = String(envExample.contentsToByteArray(), StandardCharsets.UTF_8),
                    targetContent = String(envFile.contentsToByteArray(), StandardCharsets.UTF_8),
                    templatePath = ".env.example",
                    scanner = scanner
                )
            }.getOrNull()
        } else {
            null
        }

        val summary = ProjectScanSummary(
            filesScanned = filesToScan.size,
            totalFilesDiscovered = totalDiscovered,
            truncatedByFreeTier = truncated,
            findings = findings,
            envDrift = driftReport,
            envTemplateFound = envExample != null,
            envTargetFound = envFile != null
        )
        publish(summary)

        if (notifyUser) {
            val driftSuffix = if (driftReport != null) {
                " | .env drift: ${driftReport.missingInTarget.size} missing, " +
                    "${driftReport.extraInTarget.size} extra, ${driftReport.emptyInTarget.size} empty"
            } else {
                ""
            }
            val tierNote = if (truncated) {
                " (Free tier scanned ${summary.filesScanned} of $totalDiscovered files; upgrade to Pro for unlimited full-project batch scans & report export.)"
            } else {
                ""
            }
            val type = when {
                summary.criticalCount > 0 -> NotificationType.ERROR
                summary.findings.isNotEmpty() || driftReport?.hasIssues == true -> NotificationType.WARNING
                else -> NotificationType.INFORMATION
            }
            notify(
                "EnvSecret Guard Scan Complete",
                "Scanned ${summary.filesScanned} file(s): ${summary.findings.size} secret finding(s) " +
                    "[${summary.criticalCount} critical, ${summary.highCount} high, ${summary.mediumCount} medium]" +
                    "$driftSuffix.$tierNote",
                type
            )
        }

        return summary
    }

    /**
     * Prompts the user with a modern NIO-Path save dialog to export the latest audit report
     * as Markdown (.md) or OWASP formula-injection-safe CSV (.csv).
     * Never outputs raw unmasked secrets.
     */
    fun exportReport(): Path? {
        val access = CheckLicense.canUseFeature(GuardFeature.REPORT_EXPORT)
        if (!access.allowed) {
            notify(
                "EnvSecret Guard Pro Required",
                access.reason ?: "Upgrade to EnvSecret Guard Pro on JetBrains Marketplace to export Markdown/CSV audit reports.",
                NotificationType.WARNING
            )
            return null
        }

        val summary = lastSummary ?: runProjectScan(notifyUser = false)
        val descriptor = FileSaverDescriptor(
            "Export EnvSecret Guard Audit Report",
            "Save audit report as Markdown (.md) or OWASP-safe CSV (.csv)"
        )
        val baseDir: Path? = project.basePath?.let { Path.of(it) }
        val dialog = FileChooserFactory.getInstance().createSaveFileDialog(descriptor, project)
        val wrapper = dialog.save(baseDir, "envsecret-audit-report.md") ?: return null
        val targetPath = wrapper.file.toPath()

        val content = if (targetPath.fileName.toString().endsWith(".csv", ignoreCase = true)) {
            EnvSecretReportExporter.exportCsv(summary.findings)
        } else {
            EnvSecretReportExporter.exportMarkdown(summary, project.name)
        }

        return runCatching {
            Files.writeString(targetPath, content, StandardCharsets.UTF_8)
            VirtualFileManager.getInstance().refreshAndFindFileByNioPath(targetPath)?.refresh(false, false)
            notify(
                "EnvSecret Guard Report Exported",
                "Saved security audit report to $targetPath (${summary.findings.size} finding(s)).",
                NotificationType.INFORMATION
            )
            targetPath
        }.onFailure { err ->
            notify(
                "Export Failed",
                "Could not write report: ${err.message}",
                NotificationType.ERROR
            )
        }.getOrNull()
    }

    /**
     * Resolves a relative or absolute finding path into a [VirtualFile] using modern NIO Path VFS.
     */
    fun resolveVirtualFile(filePath: String): VirtualFile? {
        return runCatching {
            val candidate = Path.of(filePath)
            val resolved = if (candidate.isAbsolute) {
                candidate
            } else {
                val base = project.basePath ?: return null
                Path.of(base).resolve(filePath)
            }
            VirtualFileManager.getInstance().refreshAndFindFileByNioPath(resolved)
        }.getOrNull()
    }

    fun notify(title: String, content: String, type: NotificationType) {
        NotificationGroupManager.getInstance()
            .getNotificationGroup(NOTIFICATION_GROUP_ID)
            .createNotification(title, content, type)
            .notify(project)
    }

    private fun publish(summary: ProjectScanSummary) {
        lastSummary = summary
        SwingUtilities.invokeLater {
            for (listener in listeners) {
                listener(summary)
            }
        }
    }

    private fun collectScannableFiles(dir: VirtualFile, out: MutableList<VirtualFile>) {
        val children = dir.children
        for (child in children) {
            if (child.isDirectory) {
                if (child.name !in IGNORED_DIRS) {
                    collectScannableFiles(child, out)
                }
            } else if (isScannableFile(child)) {
                out.add(child)
            }
        }
    }

    private fun isScannableFile(file: VirtualFile): Boolean {
        return !file.isDirectory && !file.fileType.isBinary && file.length <= MAX_SCAN_FILE_BYTES
    }

    private fun toRelativePath(basePath: String?, absolutePath: String): String {
        if (basePath.isNullOrBlank()) return absolutePath
        val normalizedBase = basePath.replace('\\', '/').trimEnd('/') + "/"
        val normalizedPath = absolutePath.replace('\\', '/')
        return if (normalizedPath.startsWith(normalizedBase)) {
            normalizedPath.removePrefix(normalizedBase)
        } else {
            absolutePath
        }
    }

    companion object {
        const val NOTIFICATION_GROUP_ID = "EnvSecret Guard Notifications"
        const val FREE_TIER_FILE_LIMIT = 10
        private const val MAX_SCAN_FILE_BYTES = 256_000L

        private val IGNORED_DIRS = setOf(
            ".git", "node_modules", "build", "dist", ".gradle", ".idea",
            "target", ".venv", "venv", "out", ".next", "vendor"
        )

        fun getInstance(project: Project): EnvSecretProjectService {
            return project.getService(EnvSecretProjectService::class.java)
        }
    }
}
