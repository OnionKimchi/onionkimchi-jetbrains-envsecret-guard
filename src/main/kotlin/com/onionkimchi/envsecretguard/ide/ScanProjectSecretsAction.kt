package com.onionkimchi.envsecretguard.ide

import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.wm.ToolWindowManager

/**
 * Tools -> EnvSecret Guard -> Scan Project Secrets & .env Drift
 * Delegates scanning to [EnvSecretProjectService] and opens the interactive Tool Window.
 */
class ScanProjectSecretsAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        EnvSecretProjectService.getInstance(project).runProjectScan(notifyUser = true)
        ToolWindowManager.getInstance(project).getToolWindow("EnvSecret Guard")?.show()
    }
}
