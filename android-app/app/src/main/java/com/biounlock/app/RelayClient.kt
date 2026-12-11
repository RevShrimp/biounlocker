package com.biounlock.app

import android.os.Handler
import android.os.Looper
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class RelayClient(private val listener: Listener) {

    interface Listener {
        fun onRelayConnected(laptopOnline: Boolean)
        fun onLaptopStatusChanged(online: Boolean)
        fun onPairSuccess(deviceName: String)
        fun onPairError(message: String)
        fun onUnlockChallenge(challengeId: String, nonceBase64: String, screenLocked: Boolean)
        fun onUnlockResult(ok: Boolean, message: String)
        fun onError(message: String)
        fun onDisconnected(reason: String)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val httpClient = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    private var webSocket: WebSocket? = null

    fun connect(relayUrl: String, relayToken: String, deviceId: String, onRegistered: (() -> Unit)? = null) {
        disconnect()

        val reqBuilder = Request.Builder()
            .url(relayUrl)
            .header("ngrok-skip-browser-warning", "1")
        if (relayToken.isNotBlank()) {
            reqBuilder.header("x-relay-token", relayToken)
        }

        webSocket = httpClient.newWebSocket(reqBuilder.build(), object : WebSocketListener() {
            override fun onOpen(ws: WebSocket, response: Response) {
                val reg = JSONObject()
                    .put("type", "register")
                    .put("role", "phone")
                    .put("deviceId", deviceId)
                ws.send(reg.toString())
            }

            override fun onMessage(ws: WebSocket, text: String) {
                val msg = try { JSONObject(text) } catch (_: Exception) { return }
                when (msg.optString("type")) {
                    "registered" -> {
                        val online = msg.optBoolean("laptopOnline", false)
                        mainHandler.post {
                            listener.onRelayConnected(online)
                            onRegistered?.invoke()
                        }
                    }
                    "laptop_status" -> {
                        val online = msg.optBoolean("online", false)
                        mainHandler.post { listener.onLaptopStatusChanged(online) }
                    }
                    "pair_ok" -> {
                        val name = msg.optString("deviceName", "Windows Laptop")
                        mainHandler.post { listener.onPairSuccess(name) }
                    }
                    "pair_error" -> {
                        val err = msg.optString("message", "Pairing failed")
                        mainHandler.post { listener.onPairError(err) }
                    }
                    "unlock_challenge" -> {
                        val challengeId = msg.optString("challengeId")
                        val nonce = msg.optString("nonceBase64")
                        val locked = msg.optBoolean("screenLocked", true)
                        mainHandler.post { listener.onUnlockChallenge(challengeId, nonce, locked) }
                    }
                    "unlock_result" -> {
                        val ok = msg.optBoolean("ok", false)
                        val info = msg.optString("message", "")
                        mainHandler.post { listener.onUnlockResult(ok, info) }
                    }
                    "error" -> {
                        val err = msg.optString("message", "Relay error")
                        mainHandler.post { listener.onError(err) }
                    }
                }
            }

            override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                mainHandler.post { listener.onDisconnected(t.message ?: "Connection failed") }
            }

            override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                mainHandler.post { listener.onDisconnected(reason.ifBlank { "Disconnected" }) }
            }
        })
    }

    fun sendPairRequest(pairingSecret: String, publicKeySpkiBase64: String, phoneName: String) {
        val msg = JSONObject()
            .put("type", "pair_request")
            .put("pairingSecret", pairingSecret)
            .put("publicKeySpkiBase64", publicKeySpkiBase64)
            .put("phoneName", phoneName)
        webSocket?.send(msg.toString())
    }

    fun requestUnlockChallenge() {
        val msg = JSONObject().put("type", "unlock_init")
        webSocket?.send(msg.toString())
    }

    fun sendUnlockResponse(challengeId: String, signatureBase64: String) {
        val msg = JSONObject()
            .put("type", "unlock_response")
            .put("challengeId", challengeId)
            .put("signatureBase64", signatureBase64)
        webSocket?.send(msg.toString())
    }

    fun disconnect() {
        webSocket?.close(1000, "Client disconnect")
        webSocket = null
    }
}
