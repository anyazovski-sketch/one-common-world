package world.onecommon.ocw
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
class NetworkNodeClientTest {
 private fun status()=JSONObject().put("network_connected",true).put("state","quorum_verified")
  .put("validator_count",4).put("quorum",3).put("matching_validators",org.json.JSONArray(listOf("v1","v2","v3")))
  .put("bft",JSONObject().put("epoch",2).put("height",42).put("value_hash","a".repeat(64)))
 @Test fun acceptsVerifiedQuorum(){ val s=NetworkNodeClient.parseVerifiedSnapshot("https://node.example",status()); assertEquals(42L,s.height); assertEquals(3,s.matchingValidators.size) }
 @Test fun rejectsUnavailableStatus(){ assertThrows(IllegalArgumentException::class.java){NetworkNodeClient.parseVerifiedSnapshot("https://node.example",status().put("state","unavailable"))} }
 @Test fun rejectsBelowQuorum(){ assertThrows(IllegalArgumentException::class.java){NetworkNodeClient.parseVerifiedSnapshot("https://node.example",status().put("matching_validators",org.json.JSONArray(listOf("v1","v2"))))} }
 @Test fun rejectsInvalidTipHash(){ val s=status();s.getJSONObject("bft").put("value_hash","bad");assertThrows(IllegalArgumentException::class.java){NetworkNodeClient.parseVerifiedSnapshot("https://node.example",s)} }
 @Test fun emptyConfigIsValidButHttpAndUnpinnedNodesAreRejected(){
  assertTrue(NetworkNodeClient.parseEndpoints("""{"protocol":"ocw-mobile-node-endpoints","version":1,"nodes":[]}""").isEmpty())
  val bad="""{"protocol":"ocw-mobile-node-endpoints","version":1,"nodes":[{"base_url":"http://node.example","spki_sha256":"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}"""
  assertThrows(IllegalArgumentException::class.java){NetworkNodeClient.parseEndpoints(bad)}
 }
}
