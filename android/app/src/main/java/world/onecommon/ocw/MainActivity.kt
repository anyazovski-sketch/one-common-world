package world.onecommon.ocw

import android.app.Activity
import android.os.Bundle
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var vault: DeviceKeyVault

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = DeviceKeyVault(this)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(48, 48, 48, 48)
            setBackgroundColor(0xFF10221B.toInt())
        }
        root.addView(TextView(this).apply {
            text = "ONE COMMON WORLD"
            textSize = 25f
            setTextColor(0xFFEAF2EC.toInt())
        })
        root.addView(TextView(this).apply {
            text = "Мобильный узел OCW"
            textSize = 16f
            setTextColor(0xFF9FB4A8.toInt())
            setPadding(0, 20, 0, 24)
        })
        status = TextView(this).apply {
            text = "Автоматическая проверка защиты устройства…"
            textSize = 15f
            setTextColor(0xFFEAF2EC.toInt())
            setPadding(0, 12, 0, 28)
        }
        root.addView(status)
        setContentView(root)

        // Device-key setup is automatic and idempotent: an existing key is reused.
        // No private key material leaves Android Keystore / the local encrypted vault.
        try {
            val descriptor = vault.getOrCreate()
            status.text = "Защита устройства активна\n\n" +
                "Локальный ключ создан или уже существовал.\n" +
                "Приватный ключ хранится только на этом устройстве.\n\n" +
                "Регистрация в BFT-сети будет выполнена автоматически после подключения " +
                "мобильного узла к API OCW."
        } catch (e: Exception) {
            status.text = "Не удалось подготовить защиту устройства автоматически.\n\n" +
                "Причина: ${e.message ?: "неизвестная ошибка"}\n\n" +
                "Существующие данные ключа не удалены."
        }
    }
}
