package world.onecommon.ocw

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var vault: DeviceKeyVault
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = DeviceKeyVault(this)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER; setPadding(48,48,48,48); setBackgroundColor(0xFF10221B.toInt()) }
        root.addView(TextView(this).apply { text = "ONE COMMON WORLD"; textSize = 25f; setTextColor(0xFFEAF2EC.toInt()) })
        root.addView(TextView(this).apply { text = "Мобильный узел OCW · предварительная сборка"; textSize = 16f; setTextColor(0xFF9FB4A8.toInt()); setPadding(0,20,0,24) })
        status = TextView(this).apply { text = "Ключ устройства ещё не создан."; textSize = 15f; setTextColor(0xFFEAF2EC.toInt()); setPadding(0,12,0,28) }
        root.addView(status)
        root.addView(Button(this).apply {
            text = "Создать локальный ключ устройства"
            setOnClickListener { try { showDevice(vault.getOrCreate()) } catch (e: Exception) { status.text = "Ошибка: ${e.message}" } }
        })
        setContentView(root)
        try { showDevice(vault.publicDescriptor()) } catch (_: Exception) { }
    }
    private fun showDevice(d: DeviceKeyVault.Descriptor) {
        status.text = "Локальный ключ готов\n\nID: ${d.deviceId}\nSHA-256: ${d.fingerprintSha256}\n\nПриватный ключ хранится локально. Сетевой регистрации пока нет."
    }
}
