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
            text = "Мобильный узел OCW · предварительная сборка"
            textSize = 16f
            setTextColor(0xFF9FB4A8.toInt())
            setPadding(0, 20, 0, 24)
        })
        status = TextView(this).apply {
            text = "Ключ устройства ещё не создан."
            textSize = 15f
            setTextColor(0xFFEAF2EC.toInt())
            setPadding(0, 12, 0, 28)
        }
        root.addView(status)
        root.addView(Button(this).apply {
            text = "Создать локальный ключ устройства"
            setOnClickListener {
                try { showDevice(vault.getOrCreate()) }
                catch (e: Exception) { status.text = "Ошибка: ${e.message}" }
            }
        })
        root.addView(Button(this).apply {
            text = "Проверить цифровую подпись"
            setOnClickListener { runSignatureCheck() }
        })
        root.addView(Button(this).apply {
            text = "Подготовить подписанную заявку ONE ID"
            setOnClickListener { createEnrollmentIntent() }
        })
        setContentView(root)
        try { showDevice(vault.publicDescriptor()) } catch (_: Exception) { }
    }

    private fun showDevice(d: DeviceKeyVault.Descriptor) {
        status.text = "Локальный ключ готов\n\nID: ${d.deviceId}\nSHA-256: ${d.fingerprintSha256}\n\nПриватный ключ хранится локально. Сетевой регистрации пока нет."
    }

    private fun createEnrollmentIntent() {
        status.text = try {
            val request = DeviceEnrollmentRequest(vault).create()
            "Подписанная заявка устройства подготовлена\\n\\n" +
                "Device ID: ${request.deviceId}\\n" +
                "Публичный ключ: ${request.deviceSigningPublicKey}\\n" +
                "Nonce: ${request.nonce}\\n" +
                "Подпись Ed25519: ${request.signature}\\n\\n" +
                "Локальная проверка подписи пройдена. Это ещё не регистрация в сети OCW."
        } catch (e: Exception) {
            "Не удалось подготовить заявку: ${e.message}"
        }
    }

    private fun runSignatureCheck() {
        val message = "OCW local signature self-test v1".toByteArray(Charsets.UTF_8)
        status.text = try {
            val signature = vault.sign(message)
            val valid = vault.verify(message, signature)
            val tamperedMessageRejected = !vault.verify(
                "OCW local signature self-test v1 (изменено)".toByteArray(Charsets.UTF_8),
                signature
            )
            if (valid && tamperedMessageRejected) {
                "Проверка цифровой подписи пройдена\n\nEd25519: подпись создана локальным приватным ключом и подтверждена публичным ключом.\nИзменённое сообщение отклонено.\nПриватный ключ не передавался по сети."
            } else {
                "Проверка цифровой подписи не пройдена.\nПодпись действительна: $valid\nИзменённое сообщение отклонено: $tamperedMessageRejected"
            }
        } catch (e: Exception) {
            "Ошибка проверки подписи: ${e.message}"
        }
    }
}
