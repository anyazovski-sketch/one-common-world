package world.onecommon.ocw
import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONObject

/** Shared OCW web UI with locally held device keys and pinned node connectivity. */
class MainActivity : Activity() {
 private lateinit var vault:DeviceKeyVault
 private lateinit var webView:WebView
 private lateinit var rootView:FrameLayout
 @Volatile private var networkProbeStarted=false
 companion object {
  private const val OCW_HOST="anyazovski-sketch.github.io"
  private const val OCW_PATH="/one-common-world/"
  private const val HOME_URL="https://anyazovski-sketch.github.io/one-common-world/"
 }
 @SuppressLint("SetJavaScriptEnabled")
 override fun onCreate(savedInstanceState:Bundle?) {
  super.onCreate(savedInstanceState); vault=DeviceKeyVault(this)
  try{vault.getOrCreate()}catch(_:Exception){}
  window.statusBarColor=Color.rgb(245,247,242);window.navigationBarColor=Color.rgb(245,247,242)
  @Suppress("DEPRECATION")
  window.decorView.systemUiVisibility=android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or android.view.View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
  WindowCompat.setDecorFitsSystemWindows(window,false)
  webView=WebView(this).apply {
   setBackgroundColor(Color.rgb(245,247,242));settings.javaScriptEnabled=true;settings.domStorageEnabled=true
   settings.allowFileAccess=false;settings.allowContentAccess=false;settings.javaScriptCanOpenWindowsAutomatically=false
   settings.setSupportMultipleWindows(false);settings.mixedContentMode=android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
   webViewClient=object:WebViewClient(){
    override fun shouldOverrideUrlLoading(view:WebView,request:WebResourceRequest)=!isAllowedOcwUrl(request.url.toString())
    override fun onPageFinished(view:WebView,url:String){super.onPageFinished(view,url);if(isAllowedOcwUrl(url))startNetworkProbe()}
   }
  }
  rootView=FrameLayout(this).apply{setBackgroundColor(Color.rgb(245,247,242));addView(webView,FrameLayout.LayoutParams(-1,-1))}
  ViewCompat.setOnApplyWindowInsetsListener(rootView){v,i->val bars=i.getInsets(WindowInsetsCompat.Type.systemBars());val cut=i.getInsets(WindowInsetsCompat.Type.displayCutout());v.setPadding(0,maxOf(bars.top,cut.top),0,bars.bottom);WindowInsetsCompat.CONSUMED}
  setContentView(rootView);ViewCompat.requestApplyInsets(rootView)
  if(savedInstanceState==null)webView.loadUrl(HOME_URL) else webView.restoreState(savedInstanceState)
 }
 private fun startNetworkProbe(){
  if(networkProbeStarted)return;networkProbeStarted=true
  Thread({
   val result=try{val json=assets.open("ocw-nodes.json").bufferedReader(Charsets.UTF_8).use{it.readText()};NetworkNodeClient(NetworkNodeClient.parseEndpoints(json)).probeAny()}
    catch(_:Exception){NetworkNodeClient.ProbeResult(null,listOf("node_configuration_unavailable"))}
   runOnUiThread{
    if(isFinishing||isDestroyed)return@runOnUiThread
    val script=if(result.connected){
     val s=result.snapshot!!
     "(function(){var b=document.getElementById('live-network-status'),t=document.getElementById('live-network-title'),d=document.getElementById('live-network-description');if(b&&t&&d){b.dataset.state='connected';t.textContent='Подтверждён BFT-кворум · Android подключён';d.textContent='Совпадающие валидаторы: "+s.matchingValidators.size+" из "+s.validatorCount+" · кворум: "+s.quorum+" · эпоха: "+s.epoch+" · высота: "+s.height+".';}})();"
    }else{
     val message=if(result.failures.isEmpty())"Адреса узлов и доверенные TLS-отпечатки пока не настроены." else "Не удалось подтвердить BFT-кворум ни на одном настроенном узле."
     "(function(){var b=document.getElementById('live-network-status'),t=document.getElementById('live-network-title'),d=document.getElementById('live-network-description');if(b&&t&&d){b.dataset.state='disconnected';t.textContent='Сеть OCW не подключена';d.textContent="+JSONObject.quote(message)+";}})();"
    }
    webView.evaluateJavascript(script,null)
   }
  },"ocw-node-probe").start()
 }
 private fun isAllowedOcwUrl(value:String):Boolean=try{val u=android.net.Uri.parse(value);u.scheme=="https"&&u.host==OCW_HOST&&u.path.orEmpty().startsWith(OCW_PATH)}catch(_:Exception){false}
 override fun onSaveInstanceState(outState:Bundle){webView.saveState(outState);super.onSaveInstanceState(outState)}
 @Deprecated("Deprecated in Android API; retained for compatibility with the current Activity base.")
 override fun onBackPressed(){if(::webView.isInitialized&&webView.canGoBack())webView.goBack()else super.onBackPressed()}
}
