package world.onecommon.ocw
import org.json.JSONArray
import org.json.JSONObject
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import javax.net.ssl.HttpsURLConnection

/** Fail-closed HTTPS connector for pinned OCW node APIs. */
class NetworkNodeClient(private val endpoints: List<NodeEndpoint>, private val connectTimeoutMs:Int=4000, private val readTimeoutMs:Int=5000) {
 data class NodeEndpoint(val baseUrl:String,val spkiSha256Pin:String)
 data class NetworkSnapshot(val endpoint:String,val matchingValidators:List<String>,val validatorCount:Int,val quorum:Int,val epoch:Long,val height:Long,val valueHash:String)
 data class ProbeResult(val snapshot:NetworkSnapshot?,val failures:List<String>) { val connected:Boolean get()=snapshot!=null }
 init { require(connectTimeoutMs in 500..30000 && readTimeoutMs in 500..30000); endpoints.forEach(::validateEndpoint) }
 fun probeAny():ProbeResult {
  val failures=mutableListOf<String>()
  for(endpoint in endpoints) try { return ProbeResult(probe(endpoint),failures) }
  catch(error:Exception) { failures += "${endpoint.baseUrl}: ${error.javaClass.simpleName}" }
  return ProbeResult(null,failures)
 }
 private fun probe(endpoint:NodeEndpoint):NetworkSnapshot {
  val connection=(URL(endpoint.baseUrl.trimEnd('/')+"/v1/network/status").openConnection() as HttpsURLConnection).apply {
   requestMethod="GET"; connectTimeout=connectTimeoutMs; readTimeout=readTimeoutMs
   instanceFollowRedirects=false; setRequestProperty("Accept","application/json"); useCaches=false
  }
  try {
   connection.connect()
   require(connection.responseCode==200) { "node_api_http_error" }
   require(connection.serverCertificates.any { cert ->
    "sha256/"+Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded))==endpoint.spkiSha256Pin
   }) { "node_tls_pin_mismatch" }
   val body=connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
   require(body.length<=65536) { "node_status_response_too_large" }
   return parseVerifiedSnapshot(endpoint.baseUrl,JSONObject(body))
  } finally { connection.disconnect() }
 }
 companion object {
  fun parseEndpoints(json:String):List<NodeEndpoint> {
   require(json.length<=32768)
   val root=JSONObject(json); require(root.optString("protocol")=="ocw-mobile-node-endpoints" && root.optInt("version")==1)
   val a=root.optJSONArray("nodes")?:JSONArray(); require(a.length()<=16)
   val result=(0 until a.length()).map { i ->
    val o=a.getJSONObject(i); require(o.length()==2 && o.has("base_url") && o.has("spki_sha256"))
    NodeEndpoint(o.getString("base_url"),o.getString("spki_sha256"))
   }
   result.forEach(::validateEndpoint); require(result.map{it.baseUrl}.distinct().size==result.size)
   return result
  }
  private fun validateEndpoint(e:NodeEndpoint) {
   val u=URL(e.baseUrl); require(u.protocol=="https" && u.host.isNotBlank())
   require(u.userInfo==null && u.query==null && u.ref==null && (u.path.isEmpty()||u.path=="/"))
   require(e.spkiSha256Pin.matches(Regex("sha256/[A-Za-z0-9+/]{43}=")))
  }
  internal fun parseVerifiedSnapshot(baseUrl:String,b:JSONObject):NetworkSnapshot {
   require(b.optBoolean("network_connected",false) && b.optString("state")=="quorum_verified")
   val count=b.getInt("validator_count"); val quorum=b.getInt("quorum"); val a=b.getJSONArray("matching_validators")
   val matching=(0 until a.length()).map{a.getString(it)}.distinct()
   require(count>0 && quorum>0 && quorum<=count && matching.size>=quorum && matching.all{it.isNotBlank()})
   val tip=b.getJSONObject("bft"); val epoch=tip.getLong("epoch"); val height=tip.getLong("height"); val hash=tip.getString("value_hash")
   require(epoch>=0 && height>=0 && hash.matches(Regex("[0-9a-f]{64}")))
   return NetworkSnapshot(baseUrl,matching,count,quorum,epoch,height,hash)
  }
 }
}
