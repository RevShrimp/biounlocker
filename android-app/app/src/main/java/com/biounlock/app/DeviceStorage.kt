package com.biounlock.app

import android.content.Context
import android.util.Base64
import org.json.JSONObject

data class PairedLaptop(
    val deviceId: String,
    val deviceName: String,
    val relayUrl: String,
    val relayToken: String
)

data class PairingQrData(
    val relayUrl: String,
    val relayToken: String,
    val deviceId: String,
    val deviceName: String,
    val pairingSecret: String
)

object DeviceStorage {
    private const val PREFS = "biounlock_prefs"

    fun saveLaptop(context: Context, laptop: PairedLaptop) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("deviceId", laptop.deviceId)
            .putString("deviceName", laptop.deviceName)
            .putString("relayUrl", laptop.relayUrl)
            .putString("relayToken", laptop.relayToken)
            .apply()
    }

    fun loadLaptop(context: Context): PairedLaptop? {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val id = p.getString("deviceId", null) ?: return null
        val name = p.getString("deviceName", "Windows Laptop") ?: "Windows Laptop"
        val url = p.getString("relayUrl", null) ?: return null
        val token = p.getString("relayToken", "") ?: ""
        return PairedLaptop(id, name, url, token)
    }

    fun clearLaptop(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }

    /**
     * Parses a biounlock://pair?data=<base64url-json> URI.
     */
    fun parsePairingUri(raw: String): PairingQrData {
        val trimmed = raw.trim()
        val marker = "data="
        val idx = trimmed.indexOf(marker)
        val b64 = if (idx >= 0) trimmed.substring(idx + marker.length) else trimmed
        val decoded = Base64.decode(b64, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val obj = JSONObject(String(decoded, Charsets.UTF_8))
        return PairingQrData(
            relayUrl = obj.getString("relayUrl"),
            relayToken = obj.optString("relayToken", ""),
            deviceId = obj.getString("deviceId"),
            deviceName = obj.optString("deviceName", "Windows Laptop"),
            pairingSecret = obj.getString("pairingSecret")
        )
    }
}
