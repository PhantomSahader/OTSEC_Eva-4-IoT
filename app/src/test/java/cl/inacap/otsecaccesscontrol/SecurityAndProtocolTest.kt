package cl.inacap.otsecaccesscontrol

import org.junit.Assert.*
import org.junit.Test
import java.nio.charset.StandardCharsets

class SecurityAndProtocolTest {

    @Test
    fun hmacAndIntegrityTag_acceptsValidFrameAndRejectsMissingOrTampered() {
        val payload = "REQ_OPEN|operador.campo"
        val signed = DualNetworkManager.signCommand(payload)

        assertEquals(payload, DualNetworkManager.verifyIntegrityTag(signed))

        // Rechaza obligatoriamente tramas sin separador ni sufijo de integridad (3.1.1.1 / 3.1.1.2)
        assertNull(DualNetworkManager.verifyIntegrityTag("REQ_OPEN"))
        assertNull(DualNetworkManager.verifyIntegrityTag("APPROVE|"))

        // Rechaza trama manipulada aunque conserve el formato del sufijo
        val tampered = "REQ_OPEN|admin|" + signed.substringAfterLast('|')
        assertNull(DualNetworkManager.verifyIntegrityTag(tampered))
    }

    @Test
    fun aes256TransitEncryption_roundTripAndRandomIv() {
        val key = BuildConfig.TRANSIT_KEY.toByteArray(StandardCharsets.UTF_8)
        assertEquals(32, key.size)

        val plain = DualNetworkManager.signCommand("STATE:OPEN|APPROVED")
        val cipher1 = SecurityUtils.encryptAes256WithKey(plain, key)
        val cipher2 = SecurityUtils.encryptAes256WithKey(plain, key)

        assertNotEquals(cipher1, cipher2)
        assertEquals(plain, SecurityUtils.decryptAes256WithKey(cipher1, key))
        assertEquals(plain, SecurityUtils.decryptAes256WithKey(cipher2, key))
    }

    @Test
    fun companionWhitelistAndMacMasking_workWithoutScopeErrors() {
        assertTrue(DualNetworkManager.isAuthorizedPhoneMac("B4:6E:10:2E:9D:D4"))
        assertTrue(DualNetworkManager.isAuthorizedPhoneMac("48:8a:e8:d9:7b:0a"))
        assertFalse(DualNetworkManager.isAuthorizedPhoneMac("AA:BB:CC:DD:EE:FF"))

        val masked = DualNetworkManager.maskMacs("MAC conectada 48:8A:E8:D9:7B:0A")
        assertEquals("MAC conectada 48:8A:**:**:7B:0A", masked)
    }

    @Test
    fun passwordPolicyAndBcryptVerification_workProperly() {
        assertFalse(SecurityUtils.isStrongPassword("1234"))
        assertFalse(SecurityUtils.isStrongPassword("admin"))
        assertTrue(SecurityUtils.isStrongPassword("Operador2026"))

        val salt = SecurityUtils.generateSalt()
        val hash = SecurityUtils.hashPassword("Operador2026", salt)
        assertTrue(SecurityUtils.verifyPassword("Operador2026", hash))
        assertFalse(SecurityUtils.verifyPassword("WrongPass99", hash))
    }
}
