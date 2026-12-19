package world.onecommon.ocw

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DeviceKeyVaultTest {
    @Test fun keyPersistsAndSignsLocally() {
        val c = ApplicationProvider.getApplicationContext<Context>()
        val vault = DeviceKeyVault(c)
        val d = vault.getOrCreate()
        val reopened = DeviceKeyVault(c).publicDescriptor()
        assertEquals(d.deviceId, reopened.deviceId)
        assertEquals(d.publicKeyBase64Url, reopened.publicKeyBase64Url)

        val message = "OCW local signature self-test v1".toByteArray(Charsets.UTF_8)
        val signature = vault.sign(message)
        assertTrue("The public key must verify the private-key signature", vault.verify(message, signature))
        assertFalse(
            "A signature must not validate for a changed message",
            vault.verify("OCW local signature self-test v1 (изменено)".toByteArray(Charsets.UTF_8), signature)
        )
    }
}
