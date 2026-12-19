package world.onecommon.ocw

import android.content.Context
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DeviceEnrollmentRequestTest {
    @Test fun requestHasVerifiableProofOfPossessionAndRejectsTampering() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val vault = DeviceKeyVault(context)
        vault.getOrCreate()
        val request = DeviceEnrollmentRequest(vault).create(1_800_000_000L)
        val message = DeviceEnrollmentRequest.statement(request.deviceId,
            request.deviceSigningPublicKey, request.nonce, request.issuedAtEpochSeconds)
        val signature = Base64.decode(request.signature,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        assertTrue(vault.verify(message, signature))
        assertEquals("ocw-device-enrollment-intent", request.protocol)
        assertEquals(1, request.version)
        assertFalse(request.toJson().contains("private_key"))
        assertFalse(vault.verify(DeviceEnrollmentRequest.statement(request.deviceId,
            request.deviceSigningPublicKey, request.nonce, request.issuedAtEpochSeconds + 1), signature))
    }
}
