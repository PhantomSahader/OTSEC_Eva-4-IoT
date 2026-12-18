package cl.inacap.otsecaccesscontrol

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.mindrot.jbcrypt.BCrypt
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object SecurityUtils {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val STORAGE_KEY_ALIAS = "otsec_sqlite_aes_key"
    private const val AES_CBC_PKCS7 = "AES/CBC/PKCS7Padding"
    private const val AES_CBC_PKCS5 = "AES/CBC/PKCS5Padding"

    // 1. CONTRASEÑAS EN REPOSO: Salt aleatorio + bcrypt (factor de costo 10)
    fun generateSalt(): String = BCrypt.gensalt(10)

    fun hashPassword(password: String, salt: String): String = BCrypt.hashpw(password, salt)

    fun verifyPassword(plainPassword: String, storedHash: String): Boolean {
        return try {
            BCrypt.checkpw(plainPassword, storedHash)
        } catch (_: Exception) {
            false
        }
    }

    // 2. GESTIÓN DE CLAVES SIN HARDCODEO:
    //    - Tránsito y HMAC: inyectadas desde local.properties -> BuildConfig
    //    - Reposo SQLite: generada y custodiada en hardware por Android Keystore
    private fun requireKeyBytes(secret: String, label: String): ByteArray {
        val bytes = secret.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size == 32) {
            "$label no configurada o longitud inválida (${bytes.size} bytes; requiere 32 bytes en local.properties)."
        }
        return bytes
    }

    private fun getTransitKey(): ByteArray = requireKeyBytes(BuildConfig.TRANSIT_KEY, "OTSEC_TRANSIT_KEY")

    private fun getHmacKey(): ByteArray = requireKeyBytes(BuildConfig.HMAC_KEY, "OTSEC_HMAC_KEY")

    private fun getOrCreateStorageKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(STORAGE_KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            STORAGE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            .setKeySize(256)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    // 3. CIFRADO AES-256-CBC + BASE64 EN TRÁNSITO
    fun encryptAes256WithKey(plainText: String, key: ByteArray): String {
        val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(AES_CBC_PKCS5)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        val encrypted = cipher.doFinal(plainText.toByteArray(StandardCharsets.UTF_8))
        return Base64.getEncoder().encodeToString(iv + encrypted)
    }

    fun decryptAes256WithKey(cipherText: String, key: ByteArray): String {
        val combined = Base64.getDecoder().decode(cipherText)
        require(combined.size >= 32 && (combined.size - 16) % 16 == 0) {
            "Trama AES-256 inválida o incompleta"
        }
        val iv = combined.copyOfRange(0, 16)
        val encrypted = combined.copyOfRange(16, combined.size)
        val cipher = Cipher.getInstance(AES_CBC_PKCS5)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
    }

    fun encryptInTransit(plainText: String): String = encryptAes256WithKey(plainText, getTransitKey())

    fun decryptInTransit(cipherText: String): String = decryptAes256WithKey(cipherText, getTransitKey())

    // 4. INTEGRIDAD CRIPTOGRÁFICA HMAC-SHA256 (reemplaza XOR simple)
    fun computeHmacSha256(payload: String, keyBytes: ByteArray = getHmacKey()): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
        val digest = mac.doFinal(payload.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02X".format(it) }
    }

    fun verifyHmacSha256(payload: String, receivedHex: String, keyBytes: ByteArray = getHmacKey()): Boolean {
        val normalized = receivedHex.trim().uppercase()
        if (normalized.length != 64 || !normalized.all { it in '0'..'9' || it in 'A'..'F' }) {
            return false
        }
        val expected = computeHmacSha256(payload, keyBytes)
        return MessageDigest.isEqual(
            expected.toByteArray(StandardCharsets.US_ASCII),
            normalized.toByteArray(StandardCharsets.US_ASCII)
        )
    }

    // 5. DATOS EN REPOSO (tabla access_logs en SQLite) CON ANDROID KEYSTORE
    fun encryptAtRest(plainText: String): String {
        val cipher = Cipher.getInstance(AES_CBC_PKCS7)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateStorageKey())
        val iv = cipher.iv
        val encrypted = cipher.doFinal(plainText.toByteArray(StandardCharsets.UTF_8))
        return Base64.getEncoder().encodeToString(iv + encrypted)
    }

    fun decryptAtRest(cipherText: String): String {
        val combined = Base64.getDecoder().decode(cipherText)
        require(combined.size >= 32 && (combined.size - 16) % 16 == 0) {
            "Registro cifrado inválido en SQLite"
        }
        val iv = combined.copyOfRange(0, 16)
        val encrypted = combined.copyOfRange(16, combined.size)
        val cipher = Cipher.getInstance(AES_CBC_PKCS7)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateStorageKey(), IvParameterSpec(iv))
        return String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
    }

    // 6. POLÍTICA DE CONTRASEÑAS SEGURAS
    fun isStrongPassword(password: String): Boolean {
        val weakPins = listOf("1234", "5678", "0000", "1111", "123456", "12345678", "admin", "password")
        if (password.lowercase() in weakPins) return false
        if (password.length < 8) return false
        return password.any { it.isUpperCase() } &&
            password.any { it.isLowerCase() } &&
            password.any { it.isDigit() }
    }
}
