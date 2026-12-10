package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.crypto.CryptoSecurityLab
import com.example.domain.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `read app name string from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("Qwer", appName)
    }

    @Test
    fun `jwt auditor detects alg none critical vulnerability`() {
        val lab = CryptoSecurityLab()
        // {"alg":"none","typ":"JWT"}.{"sub":"admin"}.
        val token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9."
        val audit = lab.auditJwt(token)
        assertTrue(audit.validStructure)
        assertEquals("none", audit.algorithm)
        assertTrue(audit.findings.any { it.severity == Severity.CRITICAL })
    }

    @Test
    fun `crypto lab computes deterministic sha256 and hmac`() {
        val lab = CryptoSecurityLab()
        val hashes = lab.computeHashes("qwer", "secret")
        assertEquals(64, hashes.sha256.length)
        assertEquals(128, hashes.sha512.length)
        assertEquals(64, hashes.hmacSha256?.length)
        assertEquals("qwer", lab.decodeBase64(lab.encodeBase64("qwer")))
        assertEquals("qwer", lab.decodeHex(lab.encodeHex("qwer")))
    }

    @Test
    fun `password audit evaluates strong generated token`() {
        val lab = CryptoSecurityLab()
        val token = lab.generateSecureToken(24)
        val result = lab.auditPassword(token)
        assertEquals(24, result.length)
        assertTrue(result.entropyBits > 80.0)
    }
}
