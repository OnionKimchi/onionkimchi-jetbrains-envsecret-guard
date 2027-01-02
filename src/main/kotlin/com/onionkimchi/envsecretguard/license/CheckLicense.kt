package com.onionkimchi.envsecretguard.license

import com.intellij.ui.LicensingFacade
import java.util.Date

/**
 * Resolution status of JetBrains Marketplace Paid/Freemium license check.
 *
 * IMPORTANT: Per JetBrains Marketplace guidelines, when LicensingFacade.getInstance()
 * returns null, the licensing subsystem is still initializing — never treat null as
 * explicitly UNLICENSED.
 */
enum class LicenseState {
    LICENSED,
    EVALUATION,
    UNLICENSED,
    INITIALIZING
}

/**
 * Feature tiers for EnvSecret Guard (Freemium model with optional="true" in plugin.xml).
 */
enum class GuardFeature(val requiresPro: Boolean, val label: String) {
    INLINE_SECRET_SCAN(false, "Inline Editor Secret Leak Highlighting"),
    SINGLE_ENV_DIFF(false, "Single .env vs .env.example Parity Diff"),
    PROJECT_BATCH_SCAN(true, "Full Project & Pre-Commit Batch Secret Scan"),
    MULTI_ENV_DRIFT_MATRIX(true, "Multi-Environment (.env.dev/.staging/.prod) Drift Matrix"),
    CUSTOM_ALLOWLIST_RULES(true, "Custom Regex Rules & Team Allowlists"),
    SAFE_EXAMPLE_EXPORT(true, "One-Click Sanitized .env.example Export"),
    REPORT_EXPORT(true, "Markdown & OWASP-Safe CSV Audit Report Export")
}

/**
 * Abstraction over JetBrains LicensingFacade so license logic can be unit-tested offline
 * without booting a full IntelliJ IDE instance.
 */
interface LicenseProvider {
    fun isFacadeReady(): Boolean
    fun getConfirmationStamp(productCode: String): String?
    fun isEvaluationLicense(productCode: String): Boolean
    fun getExpirationDate(productCode: String): Date?
}

object JetBrainsLicenseProvider : LicenseProvider {
    override fun isFacadeReady(): Boolean = LicensingFacade.getInstance() != null

    override fun getConfirmationStamp(productCode: String): String? {
        return LicensingFacade.getInstance()?.getConfirmationStamp(productCode)
    }

    override fun isEvaluationLicense(productCode: String): Boolean {
        val facade = LicensingFacade.getInstance() ?: return false
        return facade.isEvaluationLicense
    }

    override fun getExpirationDate(productCode: String): Date? {
        return LicensingFacade.getInstance()?.getExpirationDate(productCode)
    }
}

/**
 * Official JetBrains Marketplace license verifier wrapper (CheckLicense pattern).
 * Replace [PRODUCT_CODE] if JetBrains assigns a different code upon Marketplace approval.
 */
object CheckLicense {
    const val PRODUCT_CODE = "PONIONENVG"

    /**
     * Evaluate current license state.
     *
     * Note: For maximum anti-tamper protection in production releases, also verify the
     * RSA signature of [LicenseProvider.getConfirmationStamp] using JetBrains' public key
     * (per JetBrains' official CheckLicense reference).
     */
    fun resolveState(
        provider: LicenseProvider = JetBrainsLicenseProvider,
        nowMillis: Long = System.currentTimeMillis()
    ): LicenseState {
        if (!provider.isFacadeReady()) {
            return LicenseState.INITIALIZING
        }

        val stamp = provider.getConfirmationStamp(PRODUCT_CODE)
        if (stamp.isNullOrBlank()) {
            return LicenseState.UNLICENSED
        }

        val expiration = provider.getExpirationDate(PRODUCT_CODE)
        if (expiration != null && expiration.time < nowMillis) {
            return LicenseState.UNLICENSED
        }

        return if (provider.isEvaluationLicense(PRODUCT_CODE)) {
            LicenseState.EVALUATION
        } else {
            LicenseState.LICENSED
        }
    }

    /**
     * Returns true if licensed/evaluating, false if unlicensed, or null if still initializing.
     */
    fun isLicensed(provider: LicenseProvider = JetBrainsLicenseProvider): Boolean? {
        return when (resolveState(provider)) {
            LicenseState.LICENSED, LicenseState.EVALUATION -> true
            LicenseState.UNLICENSED -> false
            LicenseState.INITIALIZING -> null
        }
    }

    /**
     * Freemium gate: Free features are always allowed; Pro features require an active
     * commercial or 30-day evaluation license on JetBrains Marketplace.
     */
    fun canUseFeature(
        feature: GuardFeature,
        provider: LicenseProvider = JetBrainsLicenseProvider
    ): FeatureAccessResult {
        if (!feature.requiresPro) {
            return FeatureAccessResult(allowed = true, state = resolveState(provider))
        }

        return when (val state = resolveState(provider)) {
            LicenseState.LICENSED, LicenseState.EVALUATION ->
                FeatureAccessResult(allowed = true, state = state)
            LicenseState.INITIALIZING ->
                FeatureAccessResult(
                    allowed = false,
                    state = state,
                    reason = "JetBrains licensing subsystem is still initializing. Please retry in a moment."
                )
            LicenseState.UNLICENSED ->
                FeatureAccessResult(
                    allowed = false,
                    state = state,
                    reason = "${feature.label} requires an EnvSecret Guard Pro license (30-day free trial available on JetBrains Marketplace)."
                )
        }
    }
}

data class FeatureAccessResult(
    val allowed: Boolean,
    val state: LicenseState,
    val reason: String? = null
)
