package com.onionkimchi.envsecretguard.ide

import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VfsUtil
import com.intellij.openapi.vfs.VirtualFile
import com.onionkimchi.envsecretguard.core.EnvDiffEngine
import com.onionkimchi.envsecretguard.core.SecretFinding
import com.onionkimchi.envsecretguard.core.SecretScanner
import com.onionkimchi.envsecretguard.license.CheckLicense
import com.onionkimchi.envsecretguard.license.GuardFeature
import java.io.File

/**
 * Tools -> EnvSecret Guard -> Scan Project Secrets & .env Drift
 * Demonstrates JetBrains Marketplace Freemium licensing gate via [CheckLicense].
 */
class ScanProjectSecretsAction : AnAction() {
    private val scanner = SecretScanner()

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val access = CheckLicense.canUseFeature(GuardFeature.PROJECT_BATCH_SCAN)

        if (!access.allowed) {
            notify(
                project,
                "EnvSecret Guard Pro Required",
                access.reason ?: "Upgrade on JetBrains Marketplace to run full project batch scans.",
                NotificationType.WARNING
            )
            return
        }

        val basePath = project.basePath ?: return
        val baseDir = VfsUtil.findFileByIoFile(File(basePath), true) ?: return

        val findings = mutableListOf<SecretFinding>()
        scanDirectory(baseDir, findings)

        val envExample = baseDir.findChild(".env.example")
        val envFile = baseDir.findChild(".env")
        val driftSummary = if (envExample != null && envFile != null) {
            val drift = EnvDiffEngine.compare(
                String(envExample.contentsToByteArray()),
                String(envFile.contentsToByteArray())
            )
            " | .env drift: ${drift.missingInTarget.size} missing, ${drift.extraInTarget.size} extra, ${drift.emptyInTarget.size} empty"
        } else {
            ""
        }

        val type = if (findings.isEmpty()) NotificationType.INFORMATION else NotificationType.ERROR
        notify(
            project,
            "EnvSecret Guard Scan Complete",
            "Detected ${findings.size} potential secret leak(s)$driftSummary.",
            type
        )
    }

    private fun scanDirectory(dir: VirtualFile, out: MutableList<SecretFinding>) {
        val ignoredDirs = setOf(".git", "node_modules", "build", "dist", ".gradle", ".idea")
        for (child in dir.children) {
            if (child.isDirectory) {
                if (child.name !in ignoredDirs) {
                    scanDirectory(child, out)
                }
            } else if (!child.fileType.isBinary && child.length <= 256_000) {
                runCatching {
                    val text = String(child.contentsToByteArray())
                    out.addAll(scanner.scanContent(child.path, text))
                }
            }
        }
    }

    private fun notify(project: Project, title: String, content: String, type: NotificationType) {
        NotificationGroupManager.getInstance()
            .getNotificationGroup("EnvSecret Guard Notifications")
            .createNotification(title, content, type)
            .notify(project)
    }
}
