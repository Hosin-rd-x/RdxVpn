package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.update.GitHubReleases
import dev.cluvex.zedsecure.data.update.NudgePolicy
import dev.cluvex.zedsecure.data.update.UpdateChecker
import dev.cluvex.zedsecure.data.update.UpdateInfo
import org.junit.Assert.*
import org.junit.Test

class UpdatePolicyTest {
    private val arm64 = listOf("arm64-v8a")
    private val hash = "ab".repeat(32)
    private val beta = "3.8.27-beta.10"

    private fun release(
        version: String,
        code: Int? = null,
        abi: String = "arm64-v8a",
        draft: Boolean = false,
        prerelease: Boolean = '-' in version,
        digest: String? = null,
    ): String {
        val marker = code?.let { "<!-- rdx-version-code: $it -->" }.orEmpty()
        val name = "RdxVpn-$version-$abi.apk"
        return """{
            "tag_name":"v$version", "draft":$draft, "prerelease":$prerelease,
            "body":"Changes\n$marker", "html_url":"https://github.com/page",
            "assets":[{"name":"$name", "digest":${digest?.let { "\"$it\"" } ?: "null"},
            "browser_download_url":"${GitHubReleases.PROJECT_URL}/releases/download/v$version/$name"}]
        }"""
    }

    @Test fun betaMetadataBelongsToSelectedApk() {
        val body = release(beta, 107, digest = "sha256:$hash")
        val info = requireNotNull(UpdateChecker.parseGitHubRelease(body, arm64))
        assertEquals(beta, info.versionName)
        assertEquals(107, info.versionCode)
        assertEquals(hash, info.sha256)
        assertEquals("Changes", info.releaseNotes)
        assertTrue(info.downloadUrl!!.endsWith("RdxVpn-$beta-arm64-v8a.apk"))
    }

    @Test fun dedicatedX86IsStillRecognized() {
        val info = UpdateChecker.parseGitHubRelease(release(beta, abi = "x86_64"), listOf("x86_64"))
        assertTrue(info?.downloadUrl?.endsWith("-x86_64.apk") == true)
    }

    @Test fun legacyReleasesUseNameAndOnlyArmGetsUniversal() {
        val body = release("3.8.27", abi = "universal")
        val info = requireNotNull(UpdateChecker.parseGitHubRelease(body, arm64))
        assertTrue(info.downloadUrl!!.endsWith("universal.apk"))
        assertNull(info.versionCode)
        assertNull(info.sha256)
        assertTrue(info.isNewerThan(beta, 96))
        assertFalse(info.isNewerThan("3.8.27", 96))
        for (abis in listOf(emptyList(), listOf("x86_64"))) {
            assertEquals("https://github.com/page", UpdateChecker.parseGitHubRelease(body, abis)?.downloadUrl)
        }
        assertEquals("https://github.com/page", UpdateChecker.parseGitHubRelease(
            release(beta), listOf("armeabi-v7a"),
        )?.downloadUrl)
    }

    @Test fun knownCodeMustIncreaseWithoutNameRegression() {
        val info = UpdateInfo(beta, "", versionCode = 96)
        assertTrue(info.isNewerThan(beta, 95))
        assertFalse(info.isNewerThan(beta, 96))
        assertFalse(info.isNewerThan("3.8.27-beta.9", 97))
        assertFalse(info.isNewerThan("3.8.27-beta.9", 96))
        assertFalse(info.isNewerThan("3.8.27", 95))
        assertFalse(info.isNewerThan(beta, null))
    }

    @Test fun onlyBetaRequestsListAndSelectsNewestCompatibleRelease() {
        assertEquals(GitHubReleases.LATEST_API, GitHubReleases.apiFor("3.8.26"))
        assertTrue(GitHubReleases.apiFor(beta).endsWith("/releases"))
        val releases = listOf(
            release("3.9.1", 110, draft = true), release("3.9.0", 109, abi = "armeabi-v7a"),
            release("3.8.30-alpha.1", 108), release("3.8.29", 80),
            release("3.8.28", 107, prerelease = true), release("3.8.26"),
            release("3.8.27-beta.9", 95), release(beta, 96),
        )
        fun pick(items: List<String>) = UpdateChecker.selectGitHubRelease(
            items.joinToString(prefix = "[", postfix = "]"), arm64, "3.8.27-beta.8", 94,
        )?.versionName
        assertEquals(beta, pick(releases))
        assertEquals("3.8.27", pick(releases + release("3.8.27", 97)))
        assertNull(UpdateChecker.selectGitHubRelease(release(beta, 96), arm64, "3.8.26", 91))
    }

    @Test fun laterExpiresAndNeverSuppressesAnotherBuild() {
        val info = UpdateInfo(beta, "", versionCode = 97)
        val interval = NudgePolicy.UPDATE_CHECK_INTERVAL_MS
        assertTrue(info.snoozed(info.reminderKey, 1L, interval))
        assertFalse(info.snoozed(info.reminderKey, 1L, interval + 1L))
        assertFalse(info.snoozed(info.copy(versionCode = 96).reminderKey, 1L, interval))
    }
}
