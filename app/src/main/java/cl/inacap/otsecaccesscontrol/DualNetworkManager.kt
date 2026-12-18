package cl.inacap.otsecaccesscontrol

import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.util.Log
import kotlinx.coroutines.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.io.PrintWriter
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.UUID

class DualNetworkManager(
    private val context: Context,
    private val onStateReceived: (state: String, angle: Int, logTag: String, logMsg: String) -> Unit,
    private val onConnectionStatusChanged: (connected: Boolean, statusText: String) -> Unit
) {
    private val port = 8899
    private val sppUuid: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")
    private val txMutex = Mutex()

    companion object {
        // Cambiar a false cuando las MACs reales ya estén cargadas
        const val discoveryMode = false

        val AUTHORIZED_PHONE_MACS = setOf(
            "B4:6E:10:2E:9D:D4", // Bluetooth Operador
            "48:8A:E8:D9:7B:09", // Bluetooth Administrador
            "48:8A:E8:D9:7B:0A"  // Wi-Fi Administrador
        )

        private val MAC_REGEX = Regex("([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")

        fun isAuthorizedPhoneMac(mac: String): Boolean {
            if (discoveryMode) return true
            return AUTHORIZED_PHONE_MACS.any { it.equals(mac.trim(), ignoreCase = true) }
        }

        fun isMacAllowed(mac: String): Boolean = isAuthorizedPhoneMac(mac)

        fun computeIntegrityTag(
            payload: String,
            hmacKeyBytes: ByteArray? = null
        ): String {
            return if (hmacKeyBytes != null) {
                SecurityUtils.computeHmacSha256(payload, hmacKeyBytes)
            } else {
                SecurityUtils.computeHmacSha256(payload)
            }
        }

        fun signCommand(
            payload: String,
            hmacKeyBytes: ByteArray? = null
        ): String = "$payload|${computeIntegrityTag(payload, hmacKeyBytes)}"

        fun encryptFrame(payload: String): String {
            val signed = signCommand(payload)
            val encrypted = SecurityUtils.encryptInTransit(signed)
            safeLogD("TX AES-256 + HMAC -> $encrypted")
            return encrypted
        }

        /**
         * Verifica de forma estricta la presencia del separador '|' y el tag HMAC-SHA256 (64 hex).
         * Nunca acepta tramas sin separador ni sin sufijo de integridad tras descifrar.
         */
        fun verifyIntegrityTag(
            rawFrame: String,
            hmacKeyBytes: ByteArray? = null
        ): String? {
            val lastSep = rawFrame.lastIndexOf('|')
            if (lastSep <= 0 || lastSep >= rawFrame.length - 1) return null
            val payload = rawFrame.substring(0, lastSep)
            val receivedHmac = rawFrame.substring(lastSep + 1).trim()
            val valid = if (hmacKeyBytes != null) {
                SecurityUtils.verifyHmacSha256(payload, receivedHmac, hmacKeyBytes)
            } else {
                SecurityUtils.verifyHmacSha256(payload, receivedHmac)
            }
            return if (valid) payload else null
        }

        fun maskMacs(text: String): String {
            return MAC_REGEX.replace(text) { m ->
                val p = m.value.split(":")
                "${p[0]}:${p[1]}:**:**:${p[4]}:${p[5]}"
            }
        }

        private fun safeLogD(msg: String) {
            try {
                Log.d("OTSEC_LOGCAT", msg)
            } catch (_: RuntimeException) {
                // Ignorado en pruebas unitarias JVM donde android.util.Log no está mockeado
            }
        }
    }

    private var serverSocket: ServerSocket? = null
    private var clientSocket: Socket? = null
    private var bluetoothSocket: BluetoothSocket? = null
    private var btOutputStream: OutputStream? = null
    private var writer: PrintWriter? = null
    private var job: Job? = null
    @Volatile private var isRunning = false
    private var activeTransport = "NONE" // "BT", "WIFI", "SERVER"

    @SuppressLint("MissingPermission")
    fun connectBluetoothEsp32(fallbackMac: String, lastUser: String, scope: CoroutineScope) {
        stop()
        isRunning = true
        activeTransport = "BT"
        job = scope.launch(Dispatchers.IO) {
            var backoffMs = 2000L
            val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            val adapter = btManager?.adapter

            while (isRunning) {
                try {
                    if (adapter == null || !adapter.isEnabled) {
                        throw IllegalStateException("Bluetooth apagado o no disponible")
                    }
                    val pairedDevice = adapter.bondedDevices?.firstOrNull { dev ->
                        val name = dev.name?.uppercase() ?: ""
                        name.contains("OTSEC") || name.contains("ESP32") || name.contains("HC-05")
                    }
                    val device = pairedDevice ?: adapter.getRemoteDevice(fallbackMac)
                    adapter.cancelDiscovery()

                    val socket = device.createRfcommSocketToServiceRecord(sppUuid)
                    socket.connect()
                    bluetoothSocket = socket
                    btOutputStream = socket.outputStream
                    backoffMs = 2000L

                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(true, "BT AES-256 + HMAC (${device.name ?: "ESP32"})")
                    }
                    listenIncomingBluetooth(socket)
                } catch (e: Exception) {
                    Log.w("OTSEC_LOGCAT", "Fail-Safe BT (${e.message}): reintento en ${backoffMs}ms ($lastUser)")
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(false, "Reconectando BT (${backoffMs / 1000}s)...")
                    }
                    closeSocketsOnly()
                    delay(backoffMs)
                    backoffMs = (backoffMs + 2000L).coerceAtMost(6000L)
                }
            }
        }
    }

    fun connectWifiEsp32(hostIp: String, lastUser: String, scope: CoroutineScope) {
        stop()
        isRunning = true
        activeTransport = "WIFI"
        job = scope.launch(Dispatchers.IO) {
            var backoffMs = 2000L
            while (isRunning) {
                try {
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(false, "Conectando Wi-Fi a $hostIp...")
                    }
                    val socket = Socket()
                    socket.connect(InetSocketAddress(hostIp, port), 3000)
                    clientSocket = socket
                    writer = PrintWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8), true)
                    backoffMs = 2000L

                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(true, "Wi-Fi AES-256 + HMAC ($hostIp)")
                    }
                    txMutex.withLock {
                        writer?.println(encryptFrame("STATUS"))
                    }
                    listenIncomingTcp(socket)
                } catch (e: Exception) {
                    Log.w("OTSEC_LOGCAT", "Fail-Safe Wi-Fi (${e.message}): reintento en ${backoffMs}ms ($lastUser)")
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(false, "Sin Wi-Fi ESP32 (${backoffMs / 1000}s)...")
                    }
                    closeSocketsOnly()
                    delay(backoffMs)
                    backoffMs = (backoffMs + 2000L).coerceAtMost(6000L)
                }
            }
        }
    }

    fun startMasterServer(lastUser: String, scope: CoroutineScope) {
        stop()
        isRunning = true
        activeTransport = "SERVER"
        job = scope.launch(Dispatchers.IO) {
            while (isRunning) {
                try {
                    serverSocket = ServerSocket(port)
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(true, "Servidor OT Activo ($lastUser)")
                    }
                    val socket = serverSocket!!.accept()
                    clientSocket = socket
                    writer = PrintWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8), true)
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(true, "Conectado AES-256 (Dual Android)")
                    }
                    listenIncomingTcp(socket)
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        onConnectionStatusChanged(false, "Reconectando Servidor...")
                    }
                    closeSocketsOnly()
                    delay(2000)
                }
            }
        }
    }

    private suspend fun listenIncomingBluetooth(socket: BluetoothSocket) {
        val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
        while (isRunning && socket.isConnected) {
            val line = reader.readLine() ?: break
            parseAndDispatchFrame(line)
        }
        throw Exception("Socket Bluetooth cerrado")
    }

    private suspend fun listenIncomingTcp(socket: Socket) {
        val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.UTF_8))
        while (isRunning && !socket.isClosed) {
            val line = reader.readLine() ?: break
            parseAndDispatchFrame(line)
        }
        throw Exception("Socket TCP cerrado")
    }

    private suspend fun parseAndDispatchFrame(rawLine: String) {
        val line = rawLine.trim()
        if (line.isEmpty()) return

        Log.d("OTSEC_LOGCAT", "RX AES-256 <- $line")

        val decrypted = try {
            SecurityUtils.decryptInTransit(line)
        } catch (e: Exception) {
            Log.e("OTSEC_LOGCAT", "Trama rechazada: fallo descifrado AES-256 (${e.message})")
            withContext(Dispatchers.Main) {
                onStateReceived("DENIED", 0, "[INT]", "Trama descartada (cifrado AES-256 inválido)")
            }
            return
        }

        // Validación obligatoria de integridad HMAC-SHA256 tras descifrar
        val verifiedPayload = verifyIntegrityTag(decrypted)
        if (verifiedPayload == null) {
            Log.e("OTSEC_LOGCAT", "Trama rechazada: falta separador o HMAC-SHA256 inválido tras descifrar")
            withContext(Dispatchers.Main) {
                onStateReceived("DENIED", 0, "[INT]", "Trama descartada por fallo de integridad (HMAC-SHA256)")
            }
            return
        }

        // 1. Modo respaldo Android-Android (JSON dentro de AES-256 + HMAC)
        if (verifiedPayload.startsWith("{")) {
            try {
                val json = JSONObject(verifiedPayload)
                withContext(Dispatchers.Main) {
                    onStateReceived(
                        json.getString("state"),
                        json.getInt("angle"),
                        json.getString("tag"),
                        json.getString("msg")
                    )
                }
                return
            } catch (_: Exception) {
                Log.e("OTSEC_LOGCAT", "JSON inválido tras verificación HMAC")
                return
            }
        }

        // 2. Protocolo ESP32 cifrado + verificado por HMAC-SHA256
        val parts = verifiedPayload.split("|")
        if (parts.size >= 4) {
            val state = parts[0]
            val angle = parts[1].toIntOrNull() ?: 0
            val tag = parts[2]
            val msg = parts[3]

            val detectedMac = MAC_REGEX.find(msg)?.value
            if (detectedMac != null && !isAuthorizedPhoneMac(detectedMac)) {
                Log.e("OTSEC_LOGCAT", "BLOQUEO MAC: $detectedMac fuera de whitelist")
                withContext(Dispatchers.Main) {
                    onStateReceived("DENIED", 0, "[SEC]", "MAC teléfono NO autorizada: $detectedMac")
                }
                return
            }

            withContext(Dispatchers.Main) {
                onStateReceived(state, angle, tag, msg)
            }
        }
    }

    suspend fun sendUserOpenRequest(username: String): Boolean = withContext(Dispatchers.IO) {
        sendPlainFrame("REQ_OPEN|$username")
    }

    suspend fun sendAdminDecision(decision: String): Boolean = withContext(Dispatchers.IO) {
        sendPlainFrame(decision.trim().uppercase())
    }

    suspend fun sendSyncLog(logId: Int, timestamp: String, tag: String, msg: String): Boolean = withContext(Dispatchers.IO) {
        val cleanMsg = msg.replace("|", "/").take(120)
        sendPlainFrame("SYNC_LOG|$logId|$timestamp $tag $cleanMsg")
    }

    suspend fun sendMcuAck(count: Int): Boolean = withContext(Dispatchers.IO) {
        sendPlainFrame("MCU_ACK|$count")
    }

    private suspend fun sendPlainFrame(plainCommand: String): Boolean {
        return txMutex.withLock {
            try {
                val frame = encryptFrame(plainCommand)
                when (activeTransport) {
                    "BT" -> {
                        val out = btOutputStream ?: return@withLock false
                        out.write("$frame\n".toByteArray(Charsets.UTF_8))
                        out.flush()
                        true
                    }
                    "WIFI", "SERVER" -> {
                        val w = writer ?: return@withLock false
                        if (clientSocket?.isClosed == true) return@withLock false
                        w.println(frame)
                        !w.checkError()
                    }
                    else -> false
                }
            } catch (e: Exception) {
                Log.e("OTSEC_LOGCAT", "Error TX ($activeTransport): ${e.message}")
                false
            }
        }
    }

    private fun closeSocketsOnly() {
        try { writer?.close() } catch (_: Exception) {}
        try { btOutputStream?.close() } catch (_: Exception) {}
        try { bluetoothSocket?.close() } catch (_: Exception) {}
        try { clientSocket?.close() } catch (_: Exception) {}
        try { serverSocket?.close() } catch (_: Exception) {}
        writer = null
        btOutputStream = null
        bluetoothSocket = null
        clientSocket = null
        serverSocket = null
    }

    fun stop() {
        isRunning = false
        job?.cancel()
        closeSocketsOnly()
    }
}
