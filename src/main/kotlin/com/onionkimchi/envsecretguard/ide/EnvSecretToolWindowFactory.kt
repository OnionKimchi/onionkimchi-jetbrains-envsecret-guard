package com.onionkimchi.envsecretguard.ide

import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.wm.ToolWindow
import com.intellij.openapi.wm.ToolWindowFactory
import com.intellij.ui.components.JBLabel
import com.intellij.ui.components.JBPanel
import com.intellij.ui.content.ContentFactory
import com.onionkimchi.envsecretguard.license.CheckLicense
import java.awt.BorderLayout
import javax.swing.BorderFactory

/**
 * Bottom Tool Window displaying EnvSecret Guard status, license tier badge,
 * and quick guidance for local secret scanning & .env drift checks.
 */
class EnvSecretToolWindowFactory : ToolWindowFactory, DumbAware {
    override fun createToolWindowContent(project: Project, toolWindow: ToolWindow) {
        val licenseState = CheckLicense.resolveState()
        val panel = JBPanel<JBPanel<*>>(BorderLayout()).apply {
            border = BorderFactory.createEmptyBorder(12, 16, 12, 16)
            add(
                JBLabel(
                    "<html><b>EnvSecret Guard</b> (100% Local / Zero-Server)<br/>" +
                        "License Status: <b>${licenseState.name}</b><br/><br/>" +
                        "• Inline secret leak highlighting runs automatically in open editors.<br/>" +
                        "• Run <i>Tools &rarr; EnvSecret Guard &rarr; Scan Project Secrets &amp; .env Drift</i> for batch checks.</html>"
                ),
                BorderLayout.NORTH
            )
        }

        val content = ContentFactory.getInstance().createContent(panel, "Inspector", false)
        toolWindow.contentManager.addContent(content)
    }
}
