package dev.cluvex.zedsecure.data.assets

import dev.cluvex.zedsecure.domain.model.AppSettings
import dev.cluvex.zedsecure.domain.model.GeoFilesSource

data class GeoAsset(
    val name: String,
    val present: Boolean,
    val sizeBytes: Long,
    val updatedAt: Long,
)

interface GeoAssets {
    fun state(): List<GeoAsset>

    fun allPresent(): Boolean

    /**
     * 3.8.27-beta.4: true when the files on disk are still the slim
     * bundled copies and an enabled rule names a geosite/geoip code they
     * do not have, so the full files must be downloaded.
     */
    fun lacksCodesFor(settings: AppSettings): Boolean = false

    suspend fun downloadAll(source: GeoFilesSource = GeoFilesSource.Chocolate4U): Boolean

    suspend fun importBytes(bytes: ByteArray, name: String): Boolean

    companion object {
        const val GEOIP = "geoip.dat"
        const val GEOSITE = "geosite.dat"
        val FILES = listOf(GEOIP, GEOSITE)
    }
}
