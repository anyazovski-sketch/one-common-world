package world.onecommon.ocw
import android.content.Context
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

@RunWith(AndroidJUnit4::class)
class DeviceKeyVaultTest {
    @Test fun keyPersistsAndSignsLocally() {
        val c = ApplicationProvider.getApplicationContext<Context>()
        val vault = DeviceKeyVault(c); val d = vault.getOrCreate()
        val reopened = DeviceKeyVault(c).publicDescriptor()
        assertEquals(d.deviceId, reopened.deviceId)
        assertEquals(d.publicKeyBase64Url, reopened.publicKeyBase64Url)
        val raw = Base64.decode(d.publicKeyBase64Url, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val prefix = byteArrayOf(0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00)
        val provider = BouncyCastleProvider()
        val key = KeyFactory.getInstance("Ed25519", provider).generatePublic(X509EncodedKeySpec(prefix + raw))
        val msg = "ocw-mobile-key-test".toByteArray()
        val verifier = Signature.getInstance("Ed25519", provider); verifier.initVerify(key); verifier.update(msg)
        assertEquals(true, verifier.verify(vault.sign(msg)))
    }
}
