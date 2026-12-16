package dev.cluvex.zedsecure.entitlement

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Ciphertext in noBackupFilesDir; the AES key never leaves AndroidKeyStore. */
internal class InstallSecret(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "rdx-entitlement-beta.secret"))

    fun load(): String {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val stored = try { file.readFully() } catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            null
        }
        if (stored != null) {
            require(stored.size == 12 + 32 + 16)
            val key = keyStore.getKey(ALIAS, null) as SecretKey
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, stored, 0, 12))
            return hex(cipher.doFinal(stored, 12, stored.size - 12))
        }
        val key = keyStore.getKey(ALIAS, null) as? SecretKey ?: KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore",
        ).apply {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build())
        }.generateKey()
        val secret = ByteArray(32).also(SecureRandom()::nextBytes)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == 12)
        val encrypted = cipher.iv + cipher.doFinal(secret)
        val out = file.startWrite()
        try {
            out.write(encrypted)
            file.finishWrite(out)
        } catch (e: Exception) {
            file.failWrite(out)
            throw e
        }
        // Do not send a new credential unless its ciphertext was committed.
        check(file.readFully().contentEquals(encrypted))
        return hex(secret)
    }

    private fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (byte in bytes) {
            val value = byte.toInt() and 255
            append(HEX[value shr 4]); append(HEX[value and 15])
        }
    }

    private companion object {
        const val ALIAS = "rdx_entitlement_beta_install_v1"
        const val HEX = "0123456789abcdef"
    }
}
