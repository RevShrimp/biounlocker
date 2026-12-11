package com.biounlock.app

import android.os.Build
import android.os.Bundle
import android.widget.EditText
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.biounlock.app.databinding.ActivityMainBinding
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : AppCompatActivity(), RelayClient.Listener {

    private lateinit var binding: ActivityMainBinding
    private lateinit var relayClient: RelayClient
    private var pairedLaptop: PairedLaptop? = null
    private var pendingPairing: PairingQrData? = null
    private var laptopOnline: Boolean = false

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        if (result.contents != null) {
            startPairingFromUri(result.contents)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        relayClient = RelayClient(this)
        pairedLaptop = DeviceStorage.loadLaptop(this)

        binding.btnUnlock.setOnClickListener {
            val laptop = pairedLaptop
            if (laptop == null) {
                Toast.makeText(this, "Сначала привяжите ноутбук", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (!laptopOnline) {
                setStatus("Подключаемся к ноутбуку...")
                relayClient.connect(laptop.relayUrl, laptop.relayToken, laptop.deviceId) {
                    relayClient.requestUnlockChallenge()
                }
                return@setOnClickListener
            }
            setStatus("Запрос криптографического вызова от ноутбука...")
            relayClient.requestUnlockChallenge()
        }

        binding.btnPairQr.setOnClickListener {
            val options = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt("Наведите камеру на QR-код с экрана ноутбука")
                setBeepEnabled(false)
                setOrientationLocked(true)
            }
            qrLauncher.launch(options)
        }

        binding.btnPairManual.setOnClickListener {
            showManualPairingDialog()
        }

        binding.btnUnpair.setOnClickListener {
            relayClient.disconnect()
            DeviceStorage.clearLaptop(this)
            KeystoreCrypto.deleteKey()
            pairedLaptop = null
            laptopOnline = false
            updateUi()
            setStatus("Привязка удалена")
        }

        updateUi()
    }

    override fun onStart() {
        super.onStart()
        pairedLaptop?.let { laptop ->
            setStatus("Подключение к Relay-серверу...")
            relayClient.connect(laptop.relayUrl, laptop.relayToken, laptop.deviceId)
        }
    }

    override fun onStop() {
        super.onStop()
        relayClient.disconnect()
    }

    private fun showManualPairingDialog() {
        val input = EditText(this).apply {
            hint = "biounlock://pair?data=..."
        }
        AlertDialog.Builder(this)
            .setTitle("Вставить код привязки")
            .setView(input)
            .setPositiveButton("Привязать") { _, _ ->
                startPairingFromUri(input.text.toString())
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun startPairingFromUri(uri: String) {
        val bm = BiometricManager.from(this)
        if (bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            setStatus("Ошибка: настройте отпечаток пальца в настройках Android")
            return
        }

        val qrData = try {
            DeviceStorage.parsePairingUri(uri)
        } catch (e: Exception) {
            setStatus("Неверный QR-код или ссылка привязки: ${e.message}")
            return
        }

        val pubKeySpki = try {
            KeystoreCrypto.generateOrReplaceKeyPair()
        } catch (e: Exception) {
            setStatus("Ошибка генерации ключа в Android Keystore: ${e.message}")
            return
        }

        pendingPairing = qrData
        setStatus("Подключаемся к ноутбуку ${qrData.deviceName}...")
        val phoneName = "${Build.MANUFACTURER} ${Build.MODEL}"

        relayClient.connect(qrData.relayUrl, qrData.relayToken, qrData.deviceId) {
            relayClient.sendPairRequest(qrData.pairingSecret, pubKeySpki, phoneName)
        }
    }

    private fun promptFingerprintToSign(challengeId: String, nonceBase64: String, deviceId: String) {
        val signature = try {
            KeystoreCrypto.initSignatureForBiometric()
        } catch (e: Exception) {
            setStatus("Ошибка ключа Keystore: ${e.message}")
            return
        }

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(this, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val unlockedSig = result.cryptoObject?.signature
                if (unlockedSig == null) {
                    setStatus("Ошибка: CryptoObject не получен")
                    return
                }
                try {
                    val sigB64 = KeystoreCrypto.signPayload(unlockedSig, challengeId, nonceBase64, deviceId)
                    setStatus("Отправка подписанной команды разблокировки...")
                    relayClient.sendUnlockResponse(challengeId, sigB64)
                } catch (e: Exception) {
                    setStatus("Ошибка подписи: ${e.message}")
                }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                setStatus("Отменено: $errString")
            }

            override fun onAuthenticationFailed() {
                setStatus("Отпечаток не распознан, попробуйте ещё раз")
            }
        })

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Разблокировать ${pairedLaptop?.deviceName ?: "ноутбук"}")
            .setSubtitle("Приложите палец для криптографической подписи входа")
            .setNegativeButtonText("Отмена")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
    }

    // RelayClient.Listener
    override fun onRelayConnected(laptopOnline: Boolean) {
        this.laptopOnline = laptopOnline
        updateUi()
        setStatus(if (laptopOnline) "Ноутбук в сети и готов к разблокировке" else "Relay подключён, ноутбук не в сети")
    }

    override fun onLaptopStatusChanged(online: Boolean) {
        this.laptopOnline = online
        updateUi()
        setStatus(if (online) "Ноутбук появился в сети" else "Ноутбук отключился")
    }

    override fun onPairSuccess(deviceName: String) {
        val pending = pendingPairing ?: return
        val laptop = PairedLaptop(pending.deviceId, deviceName, pending.relayUrl, pending.relayToken)
        DeviceStorage.saveLaptop(this, laptop)
        pairedLaptop = laptop
        pendingPairing = null
        laptopOnline = true
        updateUi()
        setStatus("Успешно привязано к $deviceName!")
    }

    override fun onPairError(message: String) {
        pendingPairing = null
        setStatus("Ошибка привязки: $message")
    }

    override fun onUnlockChallenge(challengeId: String, nonceBase64: String, screenLocked: Boolean) {
        val laptop = pairedLaptop ?: return
        if (!screenLocked) {
            setStatus("Экран ноутбука сейчас не заблокирован (или Credential Provider не активен), но можно подтвердить:")
        }
        promptFingerprintToSign(challengeId, nonceBase64, laptop.deviceId)
    }

    override fun onUnlockResult(ok: Boolean, message: String) {
        setStatus(if (ok) "Ноутбук разблокирован!" else "Не удалось разблокировать: $message")
        Toast.makeText(this, if (ok) "Разблокировано!" else message, Toast.LENGTH_LONG).show()
    }

    override fun onError(message: String) {
        setStatus("Ошибка: $message")
    }

    override fun onDisconnected(reason: String) {
        laptopOnline = false
        updateUi()
        setStatus("Отключено от Relay: $reason")
    }

    private fun updateUi() {
        val laptop = pairedLaptop
        if (laptop == null) {
            binding.tvDeviceName.text = "Ноутбук не привязан"
            binding.tvRelayInfo.text = "Отсканируйте QR-код из мастера привязки на Windows"
            binding.btnUnlock.isEnabled = false
            binding.btnUnpair.isEnabled = false
        } else {
            val badge = if (laptopOnline) "● В сети" else "○ Не в сети"
            binding.tvDeviceName.text = "${laptop.deviceName}  ($badge)"
            binding.tvRelayInfo.text = laptop.relayUrl
            binding.btnUnlock.isEnabled = true
            binding.btnUnpair.isEnabled = true
        }
    }

    private fun setStatus(text: String) {
        binding.tvStatus.text = text
    }
}
