package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class UpdateApkIdentityTest {
    private val installed = UpdateApkIdentity("com.vento.vpn", 1003, setOf("release-signature"))

    @Test fun sameVersionCiBuildAndNewReleaseCanReplaceInstalledApp() {
        assertNull(updateApkProblem(installed, installed.copy()))
        assertNull(updateApkProblem(installed, installed.copy(versionCode = 1004)))
    }
    @Test fun releaseTagComparisonDoesNotDependOnAndroidBuildCode() {
        assertTrue(isNewReleaseVersion("0.1.3", "v0.1.4"))
        assertTrue(isNewReleaseVersion("0.1.9", "0.1.10"))
        assertTrue(isNewReleaseVersion("0.1.999", "0.2.0"))
        assertFalse(isNewReleaseVersion("0.1.3", "v0.1.3"))
        assertFalse(isNewReleaseVersion("0.1.3", "0.1.2"))
        assertFalse(isNewReleaseVersion("0.1.3", "unknown"))
    }
    @Test fun rejectsOtherPackageEvenWithSameCertificate() {
        assertNotNull(updateApkProblem(installed, installed.copy(packageName = "com.vento.other")))
    }
    @Test fun rejectsDebugKeyOrMissingCertificate() {
        assertNotNull(updateApkProblem(installed, installed.copy(signers = setOf("debug-signature"))))
        assertNotNull(updateApkProblem(installed, installed.copy(signers = emptySet())))
        assertNotNull(updateApkProblem(installed.copy(signers = emptySet()), installed.copy(signers = emptySet())))
    }
    @Test fun rejectsDowngradeAndMismatchedMultiSigner() {
        assertNotNull(updateApkProblem(installed, installed.copy(versionCode = 1002)))
        assertNotNull(updateApkProblem(installed, installed.copy(signers = setOf("release-signature", "extra"))))
    }
}
