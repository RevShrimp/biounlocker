package com.biounlock.app

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Manages a hardware-backed ECDSA P-256 keypair in Android Keystore.
 * Every private-key signing operation requires a fresh biometric (fingerprint) scan
 * via BiometricPrompt.CryptoObject.
 */
object KeystoreCrypto {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "biounlock_ecdsa_p256_v1"

    fun generateOrReplaceKeyPair(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) {
            ks.deleteEntry(KEY_ALIAS)
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        val specBuilder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            // Require strong biometric (fingerprint) for EVERY single use (timeout = 0)
            specBuilder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        } else {
            @Suppress("DEPRECATION")
            specBuilder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        kpg.initialize(specBuilder.build())
        val pair = kpg.generateKeyPair()
        // X.509 SubjectPublicKeyInfo (SPKI) DER bytes -> Base64
        return Base64.encodeToString(pair.public.encoded, Base64.NO_WRAP)
    }

    fun deleteKey() {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(KEY_ALIAS)) {
            ks.deleteEntry(KEY_ALIAS)
        }
    }

    fun initSignatureForBiometric(): Signature {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val privateKey = ks.getKey(KEY_ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("Keystore key not found. Please pair your laptop again.")
        return Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey)
        }
    }

    fun signPayload(unlockedSignature: Signature, challengeId: String, nonceBase64: String, deviceId: String): String {
        val payload = "$challengeId:$nonceBase64:$deviceId".toByteArray(Charsets.UTF_8)
        unlockedSignature.update(payload)
        val derSignature = unlockedSignature.sign()
        return Base64.encodeToString(derSignature, Base64.NO_WRAP)
    }
}
