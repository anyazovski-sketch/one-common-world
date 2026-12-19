package world.onecommon.ocw

import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

/** Signed proof-of-possession request; not a BFT enrollment credential. */
class DeviceEnrollmentRequest(private val vault: DeviceKeyVault) {
    data class Request(
        val protocol: String, val version: Int, val deviceId: String,
        val deviceSigningPublicKey: String, val nonce: String,
        val issuedAtEpochSeconds: Long, val signature: String
    ) {
        fun toJson(): String = JSONObject()
            .put("protocol", protocol).put("version", version)
            .put("device_id", deviceId).put("device_signing_public_key", deviceSigningPublicKey)
            .put("nonce", nonce).put("issued_at", issuedAtEpochSeconds)
            .put("signature", signature).toString()
    }

    fun create(nowEpochSeconds: Long = System.currentTimeMillis() / 1000): Request {
        val d = vault.publicDescriptor()
        val nonce = Base64.encodeToString(ByteArray(32).also { SecureRandom().nextBytes(it) },
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val message = statement(d.deviceId, d.publicKeyBase64Url, nonce, nowEpochSeconds)
        val signature = Base64.encodeToString(vault.sign(message),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        check(vault.verify(message, Base64.decode(signature,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)))
        return Request("ocw-device-enrollment-intent", 1, d.deviceId,
            d.publicKeyBase64Url, nonce, nowEpochSeconds, signature)
    }

    companion object {
        private const val DOMAIN = "OCW-DEVICE-ENROLLMENT-INTENT-V1\u0000"
        fun statement(deviceId: String, publicKey: String, nonce: String, issuedAt: Long): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(DOMAIN.toByteArray(Charsets.UTF_8))
            listOf(deviceId, publicKey, nonce, issuedAt.toString()).forEach { field ->
                val b = field.toByteArray(Charsets.UTF_8)
                require(b.size <= 4096)
                out.write(byteArrayOf((b.size ushr 24).toByte(), (b.size ushr 16).toByte(),
                    (b.size ushr 8).toByte(), b.size.toByte()))
                out.write(b)
            }
            return out.toByteArray()
        }
    }
}
