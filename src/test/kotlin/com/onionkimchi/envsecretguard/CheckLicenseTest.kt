package com.onionkimchi.envsecretguard

import com.onionkimchi.envsecretguard.license.CheckLicense
import com.onionkimchi.envsecretguard.license.GuardFeature
import com.onionkimchi.envsecretguard.license.LicenseProvider
import com.onionkimchi.envsecretguard.license.LicenseState
import java.util.Date
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CheckLicenseTest {
    private class FakeProvider(
        private val ready: Boolean = true,
        private val stamp: String? = null,
        private val evaluation: Boolean = false,
        private val expiresAt: Date? = null
    ) : LicenseProvider {
        override fun isFacadeReady(): Boolean = ready
        override fun getConfirmationStamp(productCode: String): String? = stamp
        override fun isEvaluationLicense(productCode: String): Boolean = evaluation
        override fun getExpirationDate(productCode: String): Date? = expiresAt
    }

    @Test
    fun `returns INITIALIZING and null isLicensed when LicensingFacade is not ready`() {
        val provider = FakeProvider(ready = false)
        assertEquals(LicenseState.INITIALIZING, CheckLicense.resolveState(provider))
        assertNull(CheckLicense.isLicensed(provider))
        // Free feature remains usable while initializing
        assertTrue(CheckLicense.canUseFeature(GuardFeature.INLINE_SECRET_SCAN, provider).allowed)
        assertFalse(CheckLicense.canUseFeature(GuardFeature.PROJECT_BATCH_SCAN, provider).allowed)
    }

    @Test
    fun `allows free features when unlicensed and unlocks Pro features when licensed or evaluating`() {
        val unlicensed = FakeProvider(ready = true, stamp = null)
        assertEquals(LicenseState.UNLICENSED, CheckLicense.resolveState(unlicensed))
        assertTrue(CheckLicense.canUseFeature(GuardFeature.SINGLE_ENV_DIFF, unlicensed).allowed)
        assertFalse(CheckLicense.canUseFeature(GuardFeature.PROJECT_BATCH_SCAN, unlicensed).allowed)

        val evaluation = FakeProvider(
            ready = true,
            stamp = "valid-eval-stamp",
            evaluation = true,
            expiresAt = Date(System.currentTimeMillis() + 86_400_000L)
        )
        assertEquals(LicenseState.EVALUATION, CheckLicense.resolveState(evaluation))
        assertTrue(CheckLicense.canUseFeature(GuardFeature.PROJECT_BATCH_SCAN, evaluation).allowed)

        val expired = FakeProvider(
            ready = true,
            stamp = "expired-stamp",
            expiresAt = Date(System.currentTimeMillis() - 86_400_000L)
        )
        assertEquals(LicenseState.UNLICENSED, CheckLicense.resolveState(expired))
    }
}
