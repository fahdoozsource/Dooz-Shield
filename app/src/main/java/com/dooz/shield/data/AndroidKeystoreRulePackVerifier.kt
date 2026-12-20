package com.dooz.shield.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dagger.hilt.android.qualifiers.ApplicationContext
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import javax.inject.Inject
import javax.inject.Singleton

/** Keeps the private signing key non-exportable in Android Keystore. */
@Singleton
class AndroidKeystoreRulePackVerifier @Inject constructor(
    @ApplicationContext context: Context,
) : RulePackVerifierProvider {
    private val appContext = context.applicationContext
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun publicKey(): PublicKey {
        if (!keyStore.containsAlias(ALIAS)) generateKey()
        return keyStore.getCertificate(ALIAS).publicKey
    }

    private fun generateKey() {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
        val specification = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_NONE)
            .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
            .setUserAuthenticationRequired(false)
            .build()
        generator.initialize(specification)
        generator.generateKeyPair()
    }

    companion object {
        private const val ALIAS = "dooz_rule_pack_signing_key"
    }
}

fun interface RulePackVerifierProvider {
    fun publicKey(): PublicKey
}
