package world.onecommon.ocw

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import java.security.MessageDigest

/** Durable idempotent queue for operations that have already been signed locally. */
class DurableOutbox(context: Context) : SQLiteOpenHelper(context.applicationContext, "ocw-mobile-outbox.db", null, 1) {
    data class Item(val sequence: Long, val operationId: String, val payload: ByteArray, val payloadSha256: String, val status: String)
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("""CREATE TABLE outbox(sequence INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT NOT NULL UNIQUE,
            payload BLOB NOT NULL, payload_sha256 TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('queued','peer_accepted','finalized')),
            peer_receipt TEXT, created_at INTEGER NOT NULL)""")
    }
    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        error("No destructive migration path from database version $oldVersion to $newVersion.")
    }
    @Synchronized fun enqueue(operationId: String, signedPayload: ByteArray): Item {
        require(operationId.isNotBlank() && operationId.length <= 160)
        require(signedPayload.isNotEmpty() && signedPayload.size <= 1_048_576)
        val hash = sha256(signedPayload); val db = writableDatabase; db.beginTransaction()
        try {
            val existing = db.rawQuery("SELECT sequence,payload,payload_sha256,status FROM outbox WHERE operation_id=?", arrayOf(operationId)).use { c ->
                if (!c.moveToFirst()) null else {
                    check(c.getString(2) == hash && c.getBlob(1).contentEquals(signedPayload)) { "Operation ID reused with a different payload." }
                    Item(c.getLong(0), operationId, c.getBlob(1), hash, c.getString(3))
                }
            }
            if (existing != null) { db.setTransactionSuccessful(); return existing }
            val v = ContentValues().apply {
                put("operation_id", operationId); put("payload", signedPayload); put("payload_sha256", hash)
                put("status", "queued"); put("created_at", System.currentTimeMillis())
            }
            val seq = db.insertOrThrow("outbox", null, v); db.setTransactionSuccessful()
            return Item(seq, operationId, signedPayload.copyOf(), hash, "queued")
        } finally { db.endTransaction() }
    }
    @Synchronized fun pending(limit: Int = 50): List<Item> {
        require(limit in 1..500)
        return readableDatabase.rawQuery("SELECT sequence,operation_id,payload,payload_sha256,status FROM outbox WHERE status='queued' ORDER BY sequence LIMIT ?", arrayOf(limit.toString())).use { c ->
            buildList { while (c.moveToNext()) add(Item(c.getLong(0), c.getString(1), c.getBlob(2), c.getString(3), c.getString(4))) }
        }
    }
    @Synchronized fun markPeerAccepted(id: String, hash: String, receipt: String): Boolean {
        require(receipt.isNotBlank() && receipt.length <= 2048)
        val v = ContentValues().apply { put("status", "peer_accepted"); put("peer_receipt", receipt) }
        return writableDatabase.update("outbox", v, "operation_id=? AND payload_sha256=? AND status='queued'", arrayOf(id, hash)) == 1
    }
    @Synchronized fun markFinalized(id: String, hash: String, certificateId: String): Boolean {
        require(certificateId.isNotBlank() && certificateId.length <= 256)
        val v = ContentValues().apply { put("status", "finalized"); put("peer_receipt", certificateId) }
        return writableDatabase.update("outbox", v, "operation_id=? AND payload_sha256=? AND status IN ('queued','peer_accepted')", arrayOf(id, hash)) == 1
    }
    /** Items awaiting network send; peer-accepted items are not resent blindly. */
    @Synchronized fun awaitingFinality(limit: Int = 100): List<Item> {
        require(limit in 1..500)
        return readableDatabase.rawQuery(
            "SELECT sequence,operation_id,payload,payload_sha256,status FROM outbox " +
                "WHERE status IN ('queued','peer_accepted') ORDER BY sequence LIMIT ?",
            arrayOf(limit.toString())).use { c ->
            buildList { while (c.moveToNext()) add(Item(c.getLong(0), c.getString(1), c.getBlob(2), c.getString(3), c.getString(4))) }
        }
    }

    @Synchronized fun find(operationId: String): Item? {
        return readableDatabase.rawQuery(
            "SELECT sequence,operation_id,payload,payload_sha256,status FROM outbox WHERE operation_id=?",
            arrayOf(operationId)).use { c ->
            if (!c.moveToFirst()) null else Item(c.getLong(0), c.getString(1), c.getBlob(2), c.getString(3), c.getString(4))
        }
    }

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
