package world.onecommon.ocw
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DurableOutboxTest {
    @Test fun queueSurvivesReopenAndDeduplicates() {
        val c = ApplicationProvider.getApplicationContext<Context>(); c.deleteDatabase("ocw-mobile-outbox.db")
        val q = DurableOutbox(c); val payload = """{"operation":"signed-test"}""".toByteArray()
        val a = q.enqueue("op-1", payload); val duplicate = q.enqueue("op-1", payload)
        assertEquals(a.sequence, duplicate.sequence)
        q.enqueue("op-2", """{"operation":"signed-test-2"}""".toByteArray())
        assertEquals(listOf("op-1","op-2"), DurableOutbox(c).pending().map { it.operationId })
    }
    @Test fun operationIdCannotBeReusedWithDifferentPayload() {
        val c = ApplicationProvider.getApplicationContext<Context>(); c.deleteDatabase("ocw-mobile-outbox.db")
        val q = DurableOutbox(c); q.enqueue("op-1", "first".toByteArray())
        assertThrows(IllegalStateException::class.java) { q.enqueue("op-1", "different".toByteArray()) }
    }
    @Test fun peerAcceptanceAndFinalityAreDistinct() {
        val c = ApplicationProvider.getApplicationContext<Context>(); c.deleteDatabase("ocw-mobile-outbox.db")
        val q = DurableOutbox(c); val item = q.enqueue("op-1", "signed".toByteArray())
        assertTrue(q.markPeerAccepted(item.operationId, item.payloadSha256, "peer-ack"))
        assertEquals("peer_accepted", q.find(item.operationId)?.status)
        assertEquals("peer_accepted", q.awaitingFinality().single().status)
        assertTrue(q.pending().isEmpty())
        assertTrue(q.markFinalized(item.operationId, item.payloadSha256, "commit-certificate-1"))
        assertEquals("finalized", q.find(item.operationId)?.status)
        assertTrue(q.awaitingFinality().isEmpty())
    }
}
