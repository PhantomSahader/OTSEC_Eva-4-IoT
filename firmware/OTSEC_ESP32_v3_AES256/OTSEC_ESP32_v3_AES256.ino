/*
 * OT-SEC ESP32 v3 — Control de Acceso Perimetral Dual (Wi-Fi Admin + Bluetooth Operador)
 * Cifrado AES-256-CBC + Integridad HMAC-SHA256 + Claves en NVS (Preferences) + Cache NVS + ACK Explicito
 */
#include <WiFi.h>
#include <esp_wifi.h>
#include <BluetoothSerial.h>
#include <Preferences.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include "mbedtls/aes.h"
#include "mbedtls/base64.h"
#include "mbedtls/md.h"
#include "secrets.h"

// ==================== 1. WHITELIST MAC Y CREDENCIALES EN NVS (3.1.1.1 / 3.1.4.11) ====================
// Paso 1: dejar en true para capturar las MAC reales en el Monitor Serie (115200).
// Paso 2: pegar las MAC reales abajo y cambiar a false antes de evaluar.
const bool MODO_DESCUBRIR_MAC = false;

const char* MACS_BT_AUTORIZADAS[] = {
  "B4:6E:10:2E:9D:D4", // Celular Operador (Bluetooth)
  "48:8A:E8:D9:7B:09"  // Celular 2 (Bluetooth)
};
const int NUM_MACS_BT = sizeof(MACS_BT_AUTORIZADAS) / sizeof(MACS_BT_AUTORIZADAS[0]);

const char* MACS_WIFI_AUTORIZADAS[] = {
  "48:8A:E8:D9:7B:0A"  // Celular Admin (Wi-Fi)
};
const int NUM_MACS_WIFI = sizeof(MACS_WIFI_AUTORIZADAS) / sizeof(MACS_WIFI_AUTORIZADAS[0]);

// Material criptografico cargado en runtime desde Flash NVS (aprovisionado desde secrets.h local)
uint8_t runtimeAesKey[32]  = {0};
uint8_t runtimeHmacKey[32] = {0};
String runtimeWifiSsid     = OTSEC_WIFI_AP_SSID;
String runtimeWifiPass     = "";
bool clavesProvisionadas   = false;

// ==================== 2. RED, HARDWARE Y TIEMPOS DE CONTINGENCIA ====================
const uint16_t TCP_PORT  = 8899;
const char* BT_DEV_NAME  = "OTSEC_ESP32_BT";

// Pines hardware (ajustar si se vuelve a flashear en otro cableado)
const int PIN_SDA    = 21;
const int PIN_SCL    = 22;
const int PIN_SERVO  = 13;
const int PIN_LED_V  = 26;
const int PIN_LED_R  = 27;
const int PIN_BUZZER = 25;

// Ahorro energetico (3.1.3.10) y Fail-Secure / Auto-Lock (3.1.4.13)
const unsigned long LCD_SLEEP_MS = 15000; // Apaga retroiluminacion LCD tras 15 s inactivo
const unsigned long AUTO_LOCK_MS = 3000;  // Cierra automatico a 0° tras 3 s abierto

// ==================== 3. CACHE OFFLINE NO VOLATIL EN NVS (3.1.1.4) ====================
const int MAX_MCU_CACHE = 10;
String mcuCache[MAX_MCU_CACHE];
int mcuCacheCount    = 0;
bool esperandoMcuAck = false;

Preferences prefsSec;
Preferences prefsCache;

// ==================== 4. OBJETOS Y ESTADOS GLOBALES ====================
WiFiServer wifiServer(TCP_PORT);
WiFiClient adminClient;
BluetoothSerial SerialBT;
LiquidCrystal_I2C* lcd = nullptr;
Servo servoCerrojo;

bool lcdEncendida       = true;
bool puertaAbierta      = false;
bool solicitudPendiente = false;
bool btAutorizado       = false;
bool wifiAdminActivo    = false;
String ultimaMacBt      = "";
String ultimaMacWifi    = "";
volatile bool alertaBtPendiente = false;
String macBtDenegadaPendiente   = "";

unsigned long ultimaActividadLcd = 0;
unsigned long tiempoApertura     = 0;

// ==================== 5. UTILIDADES DE SEGURIDAD, NVS Y HMAC-SHA256 ====================
void inicializarSeguridadNvs() {
  prefsSec.begin("otsec_sec", false);

  String aesSeed  = String(OTSEC_AES_KEY_STR);
  String hmacSeed = String(OTSEC_HMAC_KEY_STR);

  if (prefsSec.getBytesLength("aes_key") != 32 && aesSeed.length() == 32) {
    prefsSec.putBytes("aes_key", aesSeed.c_str(), 32);
  }
  if (prefsSec.getBytesLength("hmac_key") != 32 && hmacSeed.length() == 32) {
    prefsSec.putBytes("hmac_key", hmacSeed.c_str(), 32);
  }
  if (!prefsSec.isKey("wifi_pass")) {
    prefsSec.putString("wifi_pass", OTSEC_WIFI_AP_PASS);
  }

  size_t lenAes  = prefsSec.getBytes("aes_key", runtimeAesKey, 32);
  size_t lenHmac = prefsSec.getBytes("hmac_key", runtimeHmacKey, 32);
  runtimeWifiPass = prefsSec.getString("wifi_pass", "");
  prefsSec.end();

  clavesProvisionadas = (lenAes == 32 && lenHmac == 32 && runtimeWifiPass.length() >= 8);
  Serial.println(clavesProvisionadas
    ? "[NVS SEC] Claves AES-256, HMAC-SHA256 y Wi-Fi cargadas desde Flash NVS"
    : "[NVS SEC] ERROR: Claves no aprovisionadas o longitud invalida");
}

bool esMacAutorizada(const String& mac, const char* lista[], int cantidad) {
  if (MODO_DESCUBRIR_MAC) return true;
  String macUpper = mac;
  macUpper.toUpperCase();
  for (int i = 0; i < cantidad; i++) {
    if (macUpper.equalsIgnoreCase(lista[i])) {
      return true;
    }
  }
  return false;
}

// Integridad criptografica mediante HMAC-SHA256 (3.1.1.2)
String calcularHmacSha256Hex(const String& payload) {
  if (!clavesProvisionadas) return "";
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!mdInfo) return "";

  uint8_t digest[32];
  if (mbedtls_md_hmac(mdInfo, runtimeHmacKey, sizeof(runtimeHmacKey),
                      (const unsigned char*)payload.c_str(), payload.length(),
                      digest) != 0) {
    return "";
  }

  char hexBuf[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hexBuf + (i * 2), 3, "%02X", digest[i]);
  }
  hexBuf[64] = '\0';
  return String(hexBuf);
}

bool compararConstanteHex(const String& a, const String& b) {
  if (a.length() != 64 || b.length() != 64) return false;
  uint8_t diff = 0;
  for (int i = 0; i < 64; i++) {
    char ca = (char)toupper((unsigned char)a[i]);
    char cb = (char)toupper((unsigned char)b[i]);
    diff |= (uint8_t)(ca ^ cb);
  }
  return diff == 0;
}

String firmarTrama(const String& payload) {
  String mac = calcularHmacSha256Hex(payload);
  if (mac.length() != 64) return "";
  return payload + "|" + mac;
}

bool verificarTrama(const String& trama, String& payloadOut) {
  int sep = trama.lastIndexOf('|');
  if (sep <= 0) {
    Serial.println("[INT] Trama rechazada: falta separador obligatorio '|HMAC'");
    return false;
  }
  String cuerpo = trama.substring(0, sep);
  String tagRecibido = trama.substring(sep + 1);
  tagRecibido.trim();
  if (tagRecibido.length() != 64) {
    Serial.println("[INT] Trama rechazada: longitud HMAC-SHA256 invalida");
    return false;
  }
  String tagEsperado = calcularHmacSha256Hex(cuerpo);
  if (compararConstanteHex(tagRecibido, tagEsperado)) {
    payloadOut = cuerpo;
    return true;
  }
  Serial.println("[INT] Trama rechazada: firma HMAC-SHA256 no coincide");
  return false;
}

// ==================== 6. CIFRADO / DESCIFRADO AES-256-CBC + BASE64 ====================
String cifrarAES256Base64(const String& textoPlano) {
  if (!clavesProvisionadas || textoPlano.length() == 0) return "";
  size_t inputLen = textoPlano.length();
  size_t padLen = 16 - (inputLen % 16);
  size_t totalLen = inputLen + padLen;

  uint8_t* padded = (uint8_t*)malloc(totalLen);
  uint8_t* ivAndCipher = (uint8_t*)malloc(16 + totalLen);
  if (!padded || !ivAndCipher) {
    free(padded);
    free(ivAndCipher);
    return "";
  }

  memcpy(padded, textoPlano.c_str(), inputLen);
  memset(padded + inputLen, (uint8_t)padLen, padLen); // PKCS7

  uint8_t iv[16];
  uint8_t ivCopy[16];
  for (int i = 0; i < 16; i++) {
    iv[i] = (uint8_t)(esp_random() & 0xFF);
  }
  memcpy(ivCopy, iv, 16);
  memcpy(ivAndCipher, iv, 16);

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, runtimeAesKey, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, totalLen, ivCopy, padded, ivAndCipher + 16);
  mbedtls_aes_free(&aes);

  size_t b64MaxLen = ((16 + totalLen + 2) / 3) * 4 + 4;
  unsigned char* b64Out = (unsigned char*)malloc(b64MaxLen);
  size_t b64Len = 0;
  String resultado = "";

  if (b64Out && mbedtls_base64_encode(b64Out, b64MaxLen, &b64Len, ivAndCipher, 16 + totalLen) == 0) {
    b64Out[b64Len] = '\0';
    resultado = String((char*)b64Out);
  }

  free(padded);
  free(ivAndCipher);
  free(b64Out);
  return resultado;
}

String descifrarAES256Base64(const String& b64Texto) {
  if (!clavesProvisionadas) return "";
  size_t b64Len = b64Texto.length();
  if (b64Len < 24) return "";

  uint8_t* raw = (uint8_t*)malloc(b64Len);
  size_t rawLen = 0;
  if (!raw) return "";

  if (mbedtls_base64_decode(raw, b64Len, &rawLen, (const unsigned char*)b64Texto.c_str(), b64Len) != 0) {
    free(raw);
    return "";
  }
  if (rawLen <= 16 || ((rawLen - 16) % 16) != 0) {
    free(raw);
    return "";
  }

  size_t cipherLen = rawLen - 16;
  uint8_t iv[16];
  memcpy(iv, raw, 16);

  uint8_t* plain = (uint8_t*)malloc(cipherLen + 1);
  if (!plain) {
    free(raw);
    return "";
  }

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_dec(&aes, runtimeAesKey, 256);
  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, cipherLen, iv, raw + 16, plain);
  mbedtls_aes_free(&aes);

  uint8_t padLen = plain[cipherLen - 1];
  if (padLen == 0 || padLen > 16 || padLen > cipherLen) {
    free(raw);
    free(plain);
    return "";
  }
  for (uint8_t p = 0; p < padLen; p++) {
    if (plain[cipherLen - 1 - p] != padLen) {
      free(raw);
      free(plain);
      return "";
    }
  }
  plain[cipherLen - padLen] = '\0';
  String texto = String((char*)plain);
  free(raw);
  free(plain);
  return texto;
}

// ==================== 7. AHORRO ENERGETICO: LCD Y SERVO (3.1.3.10) ====================
void despertarLcd(const String& linea1, const String& linea2) {
  if (!lcd) return;
  if (!lcdEncendida) {
    lcd->backlight();
    lcdEncendida = true;
  }
  lcd->clear();
  lcd->setCursor(0, 0);
  lcd->print(linea1.substring(0, 16));
  lcd->setCursor(0, 1);
  lcd->print(linea2.substring(0, 16));
  ultimaActividadLcd = millis();
}

void actualizarAhorroLcd() {
  if (lcd && lcdEncendida && !puertaAbierta && (millis() - ultimaActividadLcd >= LCD_SLEEP_MS)) {
    lcd->noBacklight();
    lcdEncendida = false;
  }
}

void moverServoConAhorro(int angulo) {
  servoCerrojo.setPeriodHertz(50);
  servoCerrojo.attach(PIN_SERVO, 500, 2400);
  servoCerrojo.write(angulo);
  delay(650); // Tiempo suficiente para alcanzar la posicion mecanica
  servoCerrojo.detach(); // Corta senal PWM para eliminar consumo de retencion del SG90
}

void emitirPitidos(int cantidad, int duracionMs) {
  for (int i = 0; i < cantidad; i++) {
    digitalWrite(PIN_BUZZER, HIGH);
    delay(duracionMs);
    digitalWrite(PIN_BUZZER, LOW);
    if (i < cantidad - 1) delay(80);
  }
}

// ==================== 8. BUFFER OFFLINE NO VOLATIL EN NVS FLASH + ACK (3.1.1.4) ====================
void persistirMcuCacheEnNvs() {
  prefsCache.begin("otsec_cache", false);
  prefsCache.putInt("count", mcuCacheCount);
  for (int i = 0; i < MAX_MCU_CACHE; i++) {
    String key = "evt_" + String(i);
    if (i < mcuCacheCount) {
      prefsCache.putString(key.c_str(), mcuCache[i]);
    } else if (prefsCache.isKey(key.c_str())) {
      prefsCache.remove(key.c_str());
    }
  }
  prefsCache.end();
}

void cargarMcuCacheDesdeNvs() {
  prefsCache.begin("otsec_cache", false);
  mcuCacheCount = constrain(prefsCache.getInt("count", 0), 0, MAX_MCU_CACHE);
  for (int i = 0; i < mcuCacheCount; i++) {
    String key = "evt_" + String(i);
    mcuCache[i] = prefsCache.getString(key.c_str(), "");
  }
  prefsCache.end();
  if (mcuCacheCount > 0) {
    Serial.printf("[MCU_CACHE NVS] %d eventos pendientes recuperados tras reinicio/corte\n", mcuCacheCount);
  }
}

void guardarEnMcuCache(const String& eventoCifrado) {
  if (eventoCifrado.length() == 0) return;
  if (mcuCacheCount < MAX_MCU_CACHE) {
    mcuCache[mcuCacheCount++] = eventoCifrado;
  } else {
    // Buffer circular no volatil: desplaza el mas antiguo y conserva los ultimos 10 eventos
    for (int i = 1; i < MAX_MCU_CACHE; i++) {
      mcuCache[i - 1] = mcuCache[i];
    }
    mcuCache[MAX_MCU_CACHE - 1] = eventoCifrado;
  }
  persistirMcuCacheEnNvs();
  Serial.printf("[MCU_CACHE NVS] Evento cifrado persistido en Flash (%d/%d)\n", mcuCacheCount, MAX_MCU_CACHE);
}

void transmitirEvento(const String& mensajePlano) {
  String tramaFirmada = firmarTrama(mensajePlano);
  if (tramaFirmada.length() == 0) return;
  String tramaCifrada = cifrarAES256Base64(tramaFirmada);
  if (tramaCifrada.length() == 0) return;
  Serial.println("[TX AES-256 + HMAC] " + tramaCifrada);

  bool enviadoAlguno = false;
  if (adminClient && adminClient.connected() && wifiAdminActivo) {
    adminClient.println(tramaCifrada);
    enviadoAlguno = true;
  }
  if (SerialBT.hasClient() && btAutorizado) {
    SerialBT.println(tramaCifrada);
    enviadoAlguno = true;
  }
  if (!enviadoAlguno) {
    guardarEnMcuCache(tramaCifrada);
  }
}

void sincronizarMcuCache() {
  if (mcuCacheCount == 0) return;
  if (!(adminClient && adminClient.connected() && wifiAdminActivo)) return;

  int enviados = 0;
  for (int i = 0; i < mcuCacheCount; i++) {
    if (!adminClient.connected()) {
      Serial.println("[MCU_CACHE NVS] Corte durante sincronizacion; registros conservados");
      return;
    }
    if (mcuCache[i].length() > 0) {
      adminClient.println(mcuCache[i]);
      enviados++;
      delay(40);
    }
  }

  String aviso = cifrarAES256Base64(firmarTrama(
    "MCU_SYNC|" + String(enviados) + "|[MCU_CACHE]|Reenviados " + String(enviados) + " eventos desde NVS (esperando MCU_ACK)"
  ));
  if (aviso.length() > 0 && adminClient.connected()) {
    adminClient.println(aviso);
  }
  esperandoMcuAck = true;
  Serial.printf("[MCU_CACHE NVS] %d eventos enviados; cache conservado hasta MCU_ACK\n", enviados);
}

void confirmarMcuCacheAck() {
  int liberados = mcuCacheCount;
  mcuCacheCount = 0;
  esperandoMcuAck = false;
  for (int i = 0; i < MAX_MCU_CACHE; i++) {
    mcuCache[i] = "";
  }
  persistirMcuCacheEnNvs();
  Serial.printf("[MCU_CACHE NVS] MCU_ACK explicito recibido: %d eventos eliminados de Flash\n", liberados);
}

// ==================== 9. LOGICA DE CONTROL DE ACCESO Y FAIL-SECURE ====================
void cerrarPuertaFailSecure(const String& motivo) {
  solicitudPendiente = false;
  puertaAbierta = false;
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, LOW);
  moverServoConAhorro(0);
  despertarLcd("PUERTA CERRADA", "Fail-Secure (0)");
  transmitirEvento("LOCKED|0|[ESTADO]|Puerta cerrada Fail-Secure (" + motivo + ")");
}

void aprobarApertura() {
  solicitudPendiente = false;
  puertaAbierta = true;
  tiempoApertura = millis();
  digitalWrite(PIN_LED_R, LOW);
  digitalWrite(PIN_LED_V, HIGH);
  moverServoConAhorro(90);
  emitirPitidos(1, 100);
  despertarLcd("PUERTA ABIERTA", "Acceso aprobado");
  transmitirEvento("OPEN|90|[APROBADO]|Acceso aprobado por Administrador (90 grados)");
}

void rechazarSolicitud() {
  solicitudPendiente = false;
  puertaAbierta = false;
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, HIGH);
  emitirPitidos(3, 100);
  moverServoConAhorro(0);
  despertarLcd("ACCESO DENEGADO", "Puerta cerrada");
  transmitirEvento("REJECTED|0|[RECHAZADO]|Solicitud rechazada por Administrador");
  delay(800);
  digitalWrite(PIN_LED_R, LOW);
}

// ==================== 10. CALLBACKS DE CONEXION BT Y WI-FI ====================
void btCallback(esp_spp_cb_event_t event, esp_spp_cb_param_t* param) {
  if (event == ESP_SPP_SRV_OPEN_EVT) {
    char macBuf[18];
    snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
             param->srv_open.rem_bda[0], param->srv_open.rem_bda[1],
             param->srv_open.rem_bda[2], param->srv_open.rem_bda[3],
             param->srv_open.rem_bda[4], param->srv_open.rem_bda[5]);
    ultimaMacBt = String(macBuf);
    Serial.println("[BT] Telefono conectado MAC: " + ultimaMacBt);

    if (esMacAutorizada(ultimaMacBt, MACS_BT_AUTORIZADAS, NUM_MACS_BT)) {
      btAutorizado = true;
      Serial.println("[BT] Operador autorizado MAC: " + ultimaMacBt);
    } else {
      btAutorizado = false;
      macBtDenegadaPendiente = ultimaMacBt;
      alertaBtPendiente = true;
      SerialBT.disconnect();
    }
  } else if (event == ESP_SPP_CLOSE_EVT) {
    btAutorizado = false;
  }
}

void verificarClientesWifi() {
  wifi_sta_list_t lista;
  esp_wifi_ap_get_sta_list(&lista);

  wifiAdminActivo = false;
  for (int i = 0; i < lista.num; i++) {
    wifi_sta_info_t sta = lista.sta[i];
    char macBuf[18];
    snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
             sta.mac[0], sta.mac[1], sta.mac[2], sta.mac[3], sta.mac[4], sta.mac[5]);
    String macStr = String(macBuf);

    if (esMacAutorizada(macStr, MACS_WIFI_AUTORIZADAS, NUM_MACS_WIFI)) {
      wifiAdminActivo = true;
      ultimaMacWifi = macStr;
      break;
    }
  }
}

void procesarComandoAdmin(const String& cmd) {
  Serial.println("[ADMIN WI-FI RX OK] " + cmd);

  if (cmd.startsWith("SYNC_LOG|")) {
    int p1 = cmd.indexOf('|');
    int p2 = cmd.indexOf('|', p1 + 1);
    String idStr = (p2 > p1) ? cmd.substring(p1 + 1, p2) : cmd.substring(p1 + 1);
    idStr.trim();
    int logId = idStr.toInt();
    if (logId > 0) {
      Serial.printf("[SYNC EXTERNO WIFI] Registro #%d validado -> enviando SYNC_ACK\n", logId);
      transmitirEvento("SYNC_ACK|" + String(logId) + "|[SYNC]|Confirmado ID " + String(logId));
    } else {
      Serial.println("[SYNC EXTERNO WIFI] SYNC_LOG descartado: ID invalido");
    }
  } else if (cmd.startsWith("MCU_ACK|") || cmd == "MCU_ACK") {
    confirmarMcuCacheAck();
  } else if (cmd == "STATUS") {
    transmitirEvento(puertaAbierta
      ? "OPEN|90|[ESTADO]|Puerta abierta (90 grados)"
      : "LOCKED|0|[ESTADO]|Puerta cerrada Fail-Secure (0 grados)");
  } else if (cmd == "APPROVE") {
    aprobarApertura();
  } else if (cmd == "REJECT") {
    rechazarSolicitud();
  } else if (cmd == "LOCK" || cmd == "0") {
    cerrarPuertaFailSecure("ADMIN_LOCK");
  }
}

void procesarComandoOperador(const String& cmd) {
  Serial.println("[BT OPERADOR RX OK] " + cmd);

  if (cmd.startsWith("REQ_OPEN")) {
    int sep = cmd.indexOf('|');
    String usuario = (sep > 0) ? cmd.substring(sep + 1) : "operador.campo";
    usuario.trim();
    if (usuario.length() == 0) usuario = "operador.campo";
    solicitudPendiente = true;
    despertarLcd("SOLICITUD PEND.", usuario.substring(0, 16));
    transmitirEvento("PENDING|0|[SOLICITUD]|Solicitud de apertura (" + usuario + ")");
  } else if (cmd == "STATUS") {
    transmitirEvento(puertaAbierta
      ? "OPEN|90|[ESTADO]|Puerta abierta (90 grados)"
      : "LOCKED|0|[ESTADO]|Puerta cerrada Fail-Secure (0 grados)");
  }
}

// ==================== 11. SETUP Y LOOP PRINCIPAL ====================
uint8_t detectarDireccionLcd() {
  uint8_t candidatas[] = {0x27, 0x3F};
  for (uint8_t addr : candidatas) {
    Wire.beginTransmission(addr);
    if (Wire.endTransmission() == 0) {
      Serial.printf("[LCD] Detectada automaticamente en 0x%02X\n", addr);
      return addr;
    }
  }
  return 0x27;
}

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(PIN_LED_V, OUTPUT);
  pinMode(PIN_LED_R, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_LED_V, LOW);
  digitalWrite(PIN_LED_R, LOW);
  digitalWrite(PIN_BUZZER, LOW);

  Wire.begin(PIN_SDA, PIN_SCL);
  uint8_t lcdAddr = detectarDireccionLcd();
  lcd = new LiquidCrystal_I2C(lcdAddr, 16, 2);
  lcd->init();
  lcd->backlight();

  WiFi.mode(WIFI_AP);
  inicializarSeguridadNvs();
  cargarMcuCacheDesdeNvs();
  WiFi.softAP(runtimeWifiSsid.c_str(), runtimeWifiPass.c_str());
  wifiServer.begin();
  Serial.print("[WI-FI AP] ");
  Serial.println(runtimeWifiSsid);
  Serial.print("[IP] ");
  Serial.println(WiFi.softAPIP());

  SerialBT.register_callback(btCallback);
  SerialBT.begin(BT_DEV_NAME);
  Serial.println("[BT] Activo: OTSEC_ESP32_BT (AES-256-CBC + HMAC-SHA256)");

  // Estado inicial obligatorio Fail-Secure (0°)
  cerrarPuertaFailSecure("BOOT");
}

void loop() {
  // 0. Persistir alerta pendiente de BT no autorizado fuera del callback ISR/SPP
  if (alertaBtPendiente) {
    alertaBtPendiente = false;
    String macCopia = macBtDenegadaPendiente;
    transmitirEvento("DENIED|0|[SEC]|MAC BT denegada: " + macCopia);
  }

  // 1. Aceptar cliente Wi-Fi Admin autorizado por MAC
  if (wifiServer.hasClient()) {
    verificarClientesWifi();
    if (wifiAdminActivo) {
      if (adminClient) adminClient.stop();
      adminClient = wifiServer.available();
      Serial.println("[WI-FI] Admin autorizado MAC: " + ultimaMacWifi);
      sincronizarMcuCache();
    } else {
      WiFiClient rechazado = wifiServer.available();
      rechazado.stop();
      Serial.println("[SEC] Conexion Wi-Fi rechazada por MAC no autorizada");
    }
  }

  // 2. Leer tramas cifradas desde Wi-Fi Admin
  if (adminClient && adminClient.connected() && adminClient.available()) {
    String linea = adminClient.readStringUntil('\n');
    linea.trim();
    if (linea.length() > 0) {
      Serial.println("[WIFI RX AES-256] " + linea);
      String descifrada = descifrarAES256Base64(linea);
      String cmd;
      if (descifrada.length() > 0 && verificarTrama(descifrada, cmd)) {
        procesarComandoAdmin(cmd);
      }
    }
  }

  // 3. Leer tramas cifradas desde Bluetooth Operador
  if (SerialBT.available() && btAutorizado) {
    String linea = SerialBT.readStringUntil('\n');
    linea.trim();
    if (linea.length() > 0) {
      Serial.println("[BT RX AES-256] " + linea);
      String descifrada = descifrarAES256Base64(linea);
      String cmd;
      if (descifrada.length() > 0 && verificarTrama(descifrada, cmd)) {
        procesarComandoOperador(cmd);
      }
    }
  }

  // 4. Auto-Lock tras 3 segundos de apertura (Contingencia)
  if (puertaAbierta && (millis() - tiempoApertura >= AUTO_LOCK_MS)) {
    cerrarPuertaFailSecure("AUTO_LOCK_3S");
  }

  // 5. Ahorro de energia LCD tras 15 segundos de inactividad
  actualizarAhorroLcd();
}
