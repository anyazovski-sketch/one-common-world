package world.onecommon.ocw

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Provider
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Local Ed25519 device key; private PKCS#8 is AES-GCM wrapped by Android Keystore. */
class DeviceKeyVault(context: Context) {
    private val app = context.applicationContext
    private val alias = "ocw.device.vault.aes.v1"
    private val file = File(app.noBackupFilesDir, "ocw-device-key-v1.json")
    private val ed25519Provider: Provider by lazy { BouncyCastleProvider() }
    data class Descriptor(val deviceId: String, val publicKeyBase64Url: String, val fingerprintSha256: String)

    @Synchronized fun getOrCreate(): Descriptor {
        check(android.os.Build.VERSION.SDK_INT >= 33) { "Android 13+ is required for the Android Keystore AES wrapper." }
        if (file.exists()) return readDescriptor()
        val pair = KeyPairGenerator.getInstance("Ed25519", ed25519Provider).generateKeyPair()
        val deviceId = "android-" + b64url(ByteArray(16).also { java.security.SecureRandom().nextBytes(it) })
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, aesKey())
        val encrypted = cipher.doFinal(pair.private.encoded)
        val publicRaw = pair.public.encoded.takeLast(32).toByteArray()
        val record = JSONObject().put("version", 1).put("device_id", deviceId)
            .put("public_key", b64url(publicRaw)).put("iv", b64url(cipher.iv))
            .put("ciphertext", b64url(encrypted))
        val temp = File(file.parentFile, file.name + ".tmp")
        temp.writeText(record.toString(), StandardCharsets.UTF_8)
        check(temp.renameTo(file)) { "Could not atomically persist device key." }
        return descriptor(deviceId, publicRaw)
    }

    @Synchronized fun sign(message: ByteArray): ByteArray {
        require(message.isNotEmpty())
        val record = JSONObject(file.readText(StandardCharsets.UTF_8))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(128, unb64(record.getString("iv"))))
        val pkcs8 = cipher.doFinal(unb64(record.getString("ciphertext")))
        try {
            val privateKey = KeyFactory.getInstance("Ed25519", ed25519Provider)
                .generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            return Signature.getInstance("Ed25519", ed25519Provider).run {
                initSign(privateKey); update(message); sign()
            }
        } finally { pkcs8.fill(0) }
    }

    fun verify(message: ByteArray, signature: ByteArray): Boolean {
        require(message.isNotEmpty())
        val rawPublicKey = unb64(JSONObject(file.readText(StandardCharsets.UTF_8)).getString("public_key"))
        val publicKey = KeyFactory.getInstance("Ed25519", ed25519Provider)
            .generatePublic(X509EncodedKeySpec(ED25519_SPKI_PREFIX + rawPublicKey))
        return Signature.getInstance("Ed25519", ed25519Provider).run {
            initVerify(publicKey); update(message); verify(signature)
        }
    }

    fun publicDescriptor(): Descriptor {
        check(file.exists()) { "Device key has not been created." }
        return readDescriptor()
    }

    private fun readDescriptor(): Descriptor {
        val record = JSONObject(file.readText(StandardCharsets.UTF_8))
        require(record.optInt("version") == 1)
        return descriptor(record.getString("device_id"), unb64(record.getString("public_key")))
    }

    private fun descriptor(id: String, raw: ByteArray): Descriptor {
        val hash = MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it) }
        return Descriptor(id, b64url(raw), hash)
    }

    private fun aesKey(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build())
        return gen.generateKey()
    }

    private fun b64url(b: ByteArray) = Base64.encodeToString(b, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    private fun unb64(s: String) = Base64.decode(s, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    companion object {
        private val ED25519_SPKI_PREFIX = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
        )
    }
}
