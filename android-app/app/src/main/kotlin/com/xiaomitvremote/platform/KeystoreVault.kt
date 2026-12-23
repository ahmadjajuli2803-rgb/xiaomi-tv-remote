package com.xiaomitvremote.platform

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts and stores the Rust-generated RSA-2048 client identity using an AES-256-GCM key
 * held in Android Keystore. Non-secret device metadata is persisted separately in internal storage.
 *
 * Security invariants:
 * - Never writes plaintext private keys to disk.
 * - Never logs key material or decrypted buffers.
 * - Stored in app-private `filesDir` with `allowBackup="false"`.
 */
class KeystoreVault(private val context: Context) {

    private val identityFile: File get() = File(context.filesDir, "client_identity.enc")
    private val storeFile: File get() = File(context.filesDir, "device_store.json")

    fun loadOrCreateIdentity(generator: () -> ByteArray?): ByteArray {
        if (identityFile.exists()) {
            runCatching { decryptBytes(identityFile.readBytes()) }
                .getOrNull()
                ?.takeIf { it.size > 4 }
                ?.let { return it }
        }
        val generated = generator() ?: error("Failed to generate RSA-2048 client identity")
        val encrypted = encryptBytes(generated)
        writeAtomic(identityFile, encrypted)
        return generated
    }

    fun loadStoreJson(): String {
        return if (storeFile.exists()) {
            runCatching { storeFile.readText(Charsets.UTF_8) }.getOrDefault("")
        } else {
            ""
        }
    }

    fun saveStoreJson(json: String) {
        writeAtomic(storeFile, json.toByteArray(Charsets.UTF_8))
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun encryptBytes(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + ciphertext.size).apply {
            this[0] = iv.size.toByte()
            System.arraycopy(iv, 0, this, 1, iv.size)
            System.arraycopy(ciphertext, 0, this, 1 + iv.size, ciphertext.size)
        }
    }

    private fun decryptBytes(blob: ByteArray): ByteArray {
        require(blob.size > 13) { "Corrupt encrypted identity blob" }
        val ivLen = blob[0].toInt() and 0xFF
        require(ivLen in 12..16 && blob.size > 1 + ivLen) { "Invalid IV length" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeBytes(data)
        if (!tmp.renameTo(target)) {
            target.writeBytes(data)
            tmp.delete()
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "xiaomi_tv_remote_identity_aes256"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
