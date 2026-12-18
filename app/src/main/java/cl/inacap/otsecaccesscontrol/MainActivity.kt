package cl.inacap.otsecaccesscontrol

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.util.Log
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import cl.inacap.otsecaccesscontrol.databinding.ActivityMainBinding
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var db: AppDatabaseHelper
    private lateinit var networkManager: DualNetworkManager

    private var currentUsername = "operador.campo"
    private var currentRole = "OPERADOR"
    private var currentHmiState = "LOCKED"
    private var isConnected = false
    private var isDarkMode = false
    private var lastConnectionMode = -1
    private var activeApprovalDialog: AlertDialog? = null
    private val inFlightSyncIds = mutableSetOf<Int>()

    private val btPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        if (grants.values.all { it }) {
            startBluetoothEsp32()
        } else {
            Toast.makeText(this, "Debes permitir Bluetooth para conectar al ESP32", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        val prefs = getSharedPreferences("otsec_prefs", Context.MODE_PRIVATE)
        isDarkMode = prefs.getBoolean("DARK_MODE", false)

        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        db = AppDatabaseHelper(this)
        val lastUser = prefs.getString("LAST_CONNECTED_USER", "operador.campo") ?: "operador.campo"

        currentUsername = intent.getStringExtra("USERNAME") ?: lastUser
        currentRole = intent.getStringExtra("ROLE") ?: "OPERADOR"
        binding.tvUserRoleSubtitle.text = "Usuario: $currentUsername · Rol: $currentRole"

        configureUiByRole()

        binding.btnToggleThemeMain.setOnClickListener {
            isDarkMode = !isDarkMode
            prefs.edit().putBoolean("DARK_MODE", isDarkMode).apply()
            applyVisualTheme()
        }

        setupConnectionControls()
        setupRoleActions()
        setupLogFilter()
        applyVisualTheme()

        if (db.getLogs().isEmpty()) {
            db.insertLog(nowTime(), "[SYS]", "Sistema OT-SEC iniciado en modo Fail-Secure (0°)", synced = true)
        }
        refreshLogsView()
    }

    private fun configureUiByRole() {
        binding.swAutoLock.visibility = View.GONE
        binding.sbServoAngle.visibility = View.GONE
        binding.tvAutoLockLabel.visibility = View.GONE
        binding.tvAngleValue.visibility = View.GONE

        when (currentRole) {
            "ADMIN" -> {
                binding.btnManageUsers.visibility = View.VISIBLE
                binding.etMasterIp.visibility = View.VISIBLE
                binding.etMasterIp.setText("192.168.4.1")

                binding.btnOpenO.visibility = View.VISIBLE
                binding.btnOpenO.text = "✅ APROBAR APERTURA"

                binding.btnLockC.visibility = View.VISIBLE
                binding.btnLockC.text = "🔒 BLOQUEAR 'C'"

                binding.btnAlarmR.visibility = View.VISIBLE
                binding.btnAlarmR.text = "❌ RECHAZAR SOLICITUD"

                binding.tvServoLabel.text = "Panel Admin: Sin solicitudes pendientes"
            }
            "OPERADOR" -> {
                binding.btnManageUsers.visibility = View.GONE
                binding.etMasterIp.visibility = View.GONE

                binding.btnOpenO.visibility = View.VISIBLE
                binding.btnOpenO.text = "📩 SOLICITAR PERMISO PARA ABRIR"

                binding.btnLockC.visibility = View.GONE
                binding.btnAlarmR.visibility = View.GONE

                binding.tvServoLabel.text = "Rol Usuario: Solo puede solicitar apertura"
            }
            else -> {
                binding.btnManageUsers.visibility = View.GONE
                binding.etMasterIp.visibility = View.VISIBLE
                binding.etMasterIp.setText("192.168.4.1")

                binding.btnOpenO.visibility = View.GONE
                binding.btnLockC.visibility = View.GONE
                binding.btnAlarmR.visibility = View.GONE

                binding.tvServoLabel.text = "Rol Auditor: Solo lectura (MACs enmascaradas)"
            }
        }
    }

    private fun applyVisualTheme() {
        if (isDarkMode) {
            binding.scrollMain.setBackgroundColor(Color.parseColor("#0F172A"))
            binding.tvMainTitle.setTextColor(Color.WHITE)
            binding.tvUserRoleSubtitle.setTextColor(Color.parseColor("#94A3B8"))
            binding.cardConnection.setCardBackgroundColor(Color.parseColor("#1E293B"))
            binding.cardConnection.strokeColor = Color.parseColor("#334155")
            binding.tvConnHeader.setTextColor(Color.parseColor("#94A3B8"))
            binding.spConnectionMode.setBackgroundColor(Color.parseColor("#0F172A"))
            binding.etMasterIp.setBackgroundColor(Color.parseColor("#0F172A"))
            binding.etMasterIp.setTextColor(Color.WHITE)
            binding.cardControls.setCardBackgroundColor(Color.parseColor("#1E293B"))
            binding.cardControls.strokeColor = Color.parseColor("#334155")
            binding.tvServoLabel.setTextColor(Color.parseColor("#CBD5E1"))
            binding.cardFilter.setCardBackgroundColor(Color.parseColor("#1E293B"))
            binding.cardFilter.strokeColor = Color.parseColor("#334155")
            binding.etFilterLogs.setTextColor(Color.WHITE)
            binding.etFilterLogs.setHintTextColor(Color.parseColor("#94A3B8"))
            binding.btnToggleThemeMain.text = "☀️"
            binding.btnToggleThemeMain.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#334155"))
            binding.btnToggleThemeMain.setTextColor(Color.WHITE)
        } else {
            binding.scrollMain.setBackgroundColor(Color.parseColor("#F1F5F9"))
            binding.tvMainTitle.setTextColor(Color.parseColor("#0F172A"))
            binding.tvUserRoleSubtitle.setTextColor(Color.parseColor("#64748B"))
            binding.cardConnection.setCardBackgroundColor(Color.parseColor("#FFFFFF"))
            binding.cardConnection.strokeColor = Color.parseColor("#E2E8F0")
            binding.tvConnHeader.setTextColor(Color.parseColor("#475569"))
            binding.spConnectionMode.setBackgroundColor(Color.parseColor("#F8FAFC"))
            binding.etMasterIp.setBackgroundColor(Color.parseColor("#F8FAFC"))
            binding.etMasterIp.setTextColor(Color.parseColor("#0F172A"))
            binding.cardControls.setCardBackgroundColor(Color.parseColor("#FFFFFF"))
            binding.cardControls.strokeColor = Color.parseColor("#E2E8F0")
            binding.tvServoLabel.setTextColor(Color.parseColor("#475569"))
            binding.cardFilter.setCardBackgroundColor(Color.parseColor("#FFFFFF"))
            binding.cardFilter.strokeColor = Color.parseColor("#E2E8F0")
            binding.etFilterLogs.setTextColor(Color.parseColor("#0F172A"))
            binding.etFilterLogs.setHintTextColor(Color.parseColor("#64748B"))
            binding.btnToggleThemeMain.text = "🌙"
            binding.btnToggleThemeMain.backgroundTintList = ColorStateList.valueOf(Color.parseColor("#E2E8F0"))
            binding.btnToggleThemeMain.setTextColor(Color.parseColor("#0F172A"))
        }
        applyHmiVisualState(currentHmiState, if (currentHmiState == "OPEN") 90 else 0)
    }

    private fun setupConnectionControls() {
        val modes = listOf(
            "Usuario BT -> ESP32 (OTSEC_ESP32_BT)",
            "Admin Wi-Fi -> ESP32 (192.168.4.1)",
            "Servidor Dual Android (Puerto 8899)"
        )
        binding.spConnectionMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, modes)
        binding.spConnectionMode.setSelection(if (currentRole == "OPERADOR") 0 else 1)

        networkManager = DualNetworkManager(
            context = this,
            onStateReceived = { state, angle, tag, msg ->
                when (state) {
                    "SYNC_ACK" -> {
                        val confirmedId = angle
                        if (confirmedId > 0) {
                            db.markLogsAsSynced(listOf(confirmedId))
                            inFlightSyncIds.remove(confirmedId)
                            db.insertLog(nowTime(), "[SYNC]", "ACK explícito recibido para registro #$confirmedId", synced = true)
                            refreshLogsView()
                            Log.i("OTSEC_LOGCAT", "Confirmación explícita SYNC_ACK recibida para ID=$confirmedId: $msg")
                            Toast.makeText(this, "✓ Registro #$confirmedId sincronizado con ACK", Toast.LENGTH_SHORT).show()
                        }
                    }
                    "MCU_SYNC" -> {
                        db.insertLog(nowTime(), tag, msg, synced = true)
                        refreshLogsView()
                        lifecycleScope.launch {
                            networkManager.sendMcuAck(angle.coerceAtLeast(1))
                        }
                    }
                    else -> {
                        db.insertLog(nowTime(), tag, msg, synced = true)
                        applyHmiVisualState(state, angle)
                        refreshLogsView()

                        if (state == "PENDING" && currentRole == "ADMIN") {
                            binding.tvServoLabel.text = "⚠️ Solicitud activa: $msg"
                            showAdminApprovalDialog(msg)
                        } else if ((state == "OPEN" || state == "REJECTED" || state == "LOCKED") && currentRole == "ADMIN") {
                            binding.tvServoLabel.text = "Panel Admin: Sin solicitudes pendientes"
                        }
                    }
                }
            },
            onConnectionStatusChanged = { connected, statusText ->
                isConnected = connected
                binding.tvConnBadge.text = "● $statusText"
                if (connected) {
                    binding.tvConnBadge.setBackgroundColor(Color.parseColor("#D1FAE5"))
                    binding.tvConnBadge.setTextColor(Color.parseColor("#059669"))
                    flushPendingOfflineCache()
                } else {
                    inFlightSyncIds.clear()
                    binding.tvConnBadge.setBackgroundColor(Color.parseColor("#FEF3C7"))
                    binding.tvConnBadge.setTextColor(Color.parseColor("#D97706"))
                }
            }
        )

        binding.btnConnect.setOnClickListener {
            connectSelectedMode(binding.spConnectionMode.selectedItemPosition)
        }

        binding.btnSimulateFailSafe.setOnClickListener {
            lifecycleScope.launch {
                val prevMode = if (lastConnectionMode >= 0) lastConnectionMode else binding.spConnectionMode.selectedItemPosition
                networkManager.stop()
                isConnected = false
                inFlightSyncIds.clear()
                binding.tvConnBadge.text = "● Sin Red (Fail-Safe activo)"
                binding.tvConnBadge.setBackgroundColor(Color.parseColor("#FEE2E2"))
                binding.tvConnBadge.setTextColor(Color.parseColor("#DC2626"))
                applyHmiVisualState("LOCKED", 0)

                db.insertLog(nowTime(), "[ALERTA]", "Evento retenido offline por corte de red (esperando ACK)", synced = false)
                refreshLogsView()
                Toast.makeText(this@MainActivity, "Corte simulado: caché offline activa. Reconectando...", Toast.LENGTH_SHORT).show()

                delay(2000)
                connectSelectedMode(prevMode)
            }
        }
    }

    private fun connectSelectedMode(mode: Int) {
        lastConnectionMode = mode
        when (mode) {
            0 -> checkBtPermissionsAndConnect()
            1 -> {
                val ip = binding.etMasterIp.text.toString().trim().ifEmpty { "192.168.4.1" }
                networkManager.connectWifiEsp32(ip, currentUsername, lifecycleScope)
            }
            2 -> networkManager.startMasterServer(currentUsername, lifecycleScope)
        }
    }

    private fun checkBtPermissionsAndConnect() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val needed = arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN)
            if (needed.any { ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED }) {
                btPermissionLauncher.launch(needed)
                return
            }
        }
        startBluetoothEsp32()
    }

    private fun startBluetoothEsp32() {
        networkManager.connectBluetoothEsp32("00:21:13:04:22:90", currentUsername, lifecycleScope)
    }

    private fun setupRoleActions() {
        binding.btnOpenO.setOnClickListener {
            lifecycleScope.launch {
                if (currentRole == "OPERADOR") {
                    if (!isConnected) {
                        saveOfflineAction("[SOLICITUD]", "Solicitud offline de '$currentUsername' (en caché)")
                        return@launch
                    }
                    val ok = networkManager.sendUserOpenRequest(currentUsername)
                    if (ok) {
                        Toast.makeText(this@MainActivity, "Solicitud cifrada AES-256 + HMAC enviada al ESP32", Toast.LENGTH_SHORT).show()
                    } else {
                        saveOfflineAction("[SOLICITUD]", "Fallo BT: solicitud de '$currentUsername' guardada offline")
                    }
                } else if (currentRole == "ADMIN") {
                    if (!isConnected) {
                        Toast.makeText(this@MainActivity, "Conéctate por Wi-Fi al ESP32 primero", Toast.LENGTH_SHORT).show()
                        return@launch
                    }
                    val ok = networkManager.sendAdminDecision("APPROVE")
                    if (!ok) saveOfflineAction("[APROBADO]", "Fallo Wi-Fi al aprobar (retenido en caché)")
                }
            }
        }

        binding.btnLockC.setOnClickListener {
            if (currentRole != "ADMIN") return@setOnClickListener
            lifecycleScope.launch {
                if (!isConnected || !networkManager.sendAdminDecision("LOCK")) {
                    saveOfflineAction("[ESTADO]", "Fallo Wi-Fi al bloquear (Fail-Secure local)")
                }
            }
        }

        binding.btnAlarmR.setOnClickListener {
            if (currentRole != "ADMIN") return@setOnClickListener
            lifecycleScope.launch {
                if (!isConnected || !networkManager.sendAdminDecision("REJECT")) {
                    saveOfflineAction("[RECHAZADO]", "Fallo Wi-Fi al rechazar (retenido en caché)")
                }
            }
        }

        binding.btnManageUsers.setOnClickListener { showCreateUserDialog() }
        binding.btnLogout.setOnClickListener { finish() }
    }

    private fun saveOfflineAction(tag: String, msg: String) {
        db.insertLog(nowTime(), tag, msg, synced = false)
        refreshLogsView()
        Toast.makeText(this, "Sin enlace: guardado cifrado en SQLite esperando ACK", Toast.LENGTH_SHORT).show()
    }

    private fun showAdminApprovalDialog(requestDetails: String) {
        if (isFinishing || isDestroyed) return
        activeApprovalDialog?.dismiss()
        activeApprovalDialog = AlertDialog.Builder(this)
            .setTitle("📩 Solicitud de Apertura de Puerta")
            .setMessage("$requestDetails\n\n¿Autorizar accionamiento del cerrojo?")
            .setPositiveButton("✅ Aprobar") { _, _ ->
                lifecycleScope.launch { networkManager.sendAdminDecision("APPROVE") }
            }
            .setNegativeButton("❌ Rechazar") { _, _ ->
                lifecycleScope.launch { networkManager.sendAdminDecision("REJECT") }
            }
            .show()
    }

    /**
     * Transmite logs offline al ESP32 SIN marcarlos como synced=true hasta recibir
     * confirmación explícita SYNC_ACK|<id> desde el microcontrolador.
     */
    private fun flushPendingOfflineCache() {
        val pendingLogs = db.getUnsyncedLogs()
        if (pendingLogs.isEmpty()) return

        lifecycleScope.launch {
            delay(300)
            var sentCount = 0
            for (item in pendingLogs) {
                if (item.id in inFlightSyncIds) continue
                val sent = networkManager.sendSyncLog(item.id, item.timestamp, item.tag, item.message)
                if (sent) {
                    inFlightSyncIds.add(item.id)
                    sentCount++
                }
            }
            if (sentCount > 0) {
                Log.i("OTSEC_LOGCAT", "Enviados $sentCount eventos offline; aguardando SYNC_ACK explícito antes de marcar synced=true.")
            } else {
                Log.w("OTSEC_LOGCAT", "Sincronización pendiente; se reintentará al estabilizar enlace.")
            }
        }
    }

    private fun applyHmiVisualState(state: String, angle: Int) {
        currentHmiState = state
        when (state) {
            "OPEN" -> {
                binding.cardHmiState.setCardBackgroundColor(Color.parseColor("#10B981"))
                binding.tvHmiHeaderRight.text = "ABIERTO · 90°"
                binding.tvHmiIcon.text = "🔓"
                binding.tvHmiTitle.text = "PUERTA ABIERTA (90°)\nAcceso Aprobado"
            }
            "PENDING" -> {
                binding.cardHmiState.setCardBackgroundColor(Color.parseColor("#F59E0B"))
                binding.tvHmiHeaderRight.text = "EN ESPERA · 0°"
                binding.tvHmiIcon.text = "⏳"
                binding.tvHmiTitle.text = "SOLICITUD PENDIENTE\nEsperando aprobación Admin"
            }
            "REJECTED", "ALARM", "DENIED" -> {
                binding.cardHmiState.setCardBackgroundColor(Color.parseColor("#EF4444"))
                binding.tvHmiHeaderRight.text = "DENEGADO · 0°"
                binding.tvHmiIcon.text = "🚨"
                binding.tvHmiTitle.text = "PUERTA CERRADA (0°)\nSolicitud Rechazada / Bloqueada"
            }
            else -> {
                val lockedColor = if (isDarkMode) "#2A2D34" else "#334155"
                binding.cardHmiState.setCardBackgroundColor(Color.parseColor(lockedColor))
                binding.tvHmiHeaderRight.text = "FAIL-SECURE · ${angle}°"
                binding.tvHmiIcon.text = "🔒"
                binding.tvHmiTitle.text = "PUERTA CERRADA (${angle}°) - Fail-Secure"
            }
        }
    }

    private fun setupLogFilter() {
        binding.etFilterLogs.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = refreshLogsView()
            override fun afterTextChanged(s: Editable?) {}
        })
    }

    private fun refreshLogsView() {
        val query = binding.etFilterLogs.text.toString().trim()
        val logs = db.getLogs(query)
        val formatted = logs.takeLast(12).reversed().joinToString("\n") {
            val syncTag = if (it.synced) "✓" else "⏳(Caché)"
            val visibleMsg = if (currentRole == "AUDITOR") DualNetworkManager.maskMacs(it.message) else it.message
            "${it.timestamp} ${it.tag} $visibleMsg [$syncTag]"
        }
        binding.tvTerminalLogs.text = if (formatted.isEmpty()) "Sin coincidencias en SQLite..." else formatted
        binding.tvLogCount.text = "${logs.size} eventos · ${nowTime()}"
    }

    private fun showCreateUserDialog() {
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(50, 30, 50, 10)
        }
        val etNewUser = EditText(this).apply { hint = "Nuevo usuario (ej: operador2)" }
        val etNewPass = EditText(this).apply { hint = "Contraseña segura (mín 8 chars, Mayús+Num)" }
        val etNewRole = EditText(this).apply {
            hint = "Rol: OPERADOR o AUDITOR"
            setText("OPERADOR")
        }
        layout.addView(etNewUser)
        layout.addView(etNewPass)
        layout.addView(etNewRole)

        AlertDialog.Builder(this)
            .setTitle("Crear Usuario (Exclusivo Administrador OT)")
            .setView(layout)
            .setPositiveButton("Guardar con bcrypt + Salt") { _, _ ->
                val u = etNewUser.text.toString().trim()
                val p = etNewPass.text.toString()
                val r = etNewRole.text.toString().trim().uppercase()

                if (u.isBlank()) {
                    Toast.makeText(this, "Debe ingresar un nombre de usuario válido.", Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                if (!SecurityUtils.isStrongPassword(p)) {
                    Toast.makeText(this, "Requiere mín. 8 caracteres, mayúscula y número.", Toast.LENGTH_LONG).show()
                    return@setPositiveButton
                }
                val roleToSave = if (r == "AUDITOR") "AUDITOR" else "OPERADOR"
                val created = db.createUser(u, p, roleToSave)
                if (created) {
                    db.insertLog(nowTime(), "[SEC]", "Admin creó usuario '$u' ($roleToSave) con bcrypt+Salt", synced = true)
                    refreshLogsView()
                    Toast.makeText(this, "Usuario '$u' creado ($roleToSave)", Toast.LENGTH_SHORT).show()
                } else {
                    Toast.makeText(this, "El usuario '$u' ya existe", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("Cancelar", null)
            .show()
    }

    private fun nowTime(): String = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())

    override fun onDestroy() {
        super.onDestroy()
        activeApprovalDialog?.dismiss()
        networkManager.stop()
    }
}
