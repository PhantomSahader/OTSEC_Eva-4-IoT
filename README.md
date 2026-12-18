# OT-SEC Access Control (ESP32 + Android)

Sistema de control de acceso perimetral IoT en red dual local (**Bluetooth Clásico SPP** y **Wi-Fi SoftAP**) diseñado bajo directrices de seguridad **ISO/IEC 27400**, con cifrado extremo a extremo **AES-256-CBC**, persistencia offline y contingencia **Fail-Secure**.

## Integrantes
- Felipe Rivas
- David Opazo
- Joaquín Soto

## Video Demostrativo
- [Ver demostración completa en YouTube](https://www.youtube.com/watch?v=jZWiomjs4o8)

## Estructura del Repositorio
- `app/` — Aplicación móvil Android en Kotlin (`minSdk 24` – `targetSdk 35`), autenticación con `BCrypt`, control de acceso por roles (Operador / Administrador / Auditor), base de datos SQLite cifrada (`AES-256-CBC`) y cola de sincronización offline.
- `firmware/OTSEC_ESP32_v3_AES256/` — Firmware para **ESP32-WROOM-32** en Arduino IDE (`mbedtls` AES-256-CBC, checksum XOR, lista blanca de direcciones MAC en BT/Wi-Fi, caché en RAM, arranque `Fail-Secure` en `0°`, corte PWM del servo y reposo automático de LCD I2C).

## Hardware y Pinout (ESP32 Dev Module)
| Componente | Conexión ESP32 | Función |
| :--- | :--- | :--- |
| Pantalla LCD 16x2 I2C | `SDA: GPIO 21` · `SCL: GPIO 22` · `VIN (5V)` | Estado local y reposo automático (15 s) |
| Servomotor SG90 | `Señal: GPIO 13` · `VIN (5V)` · `GND` | Cerrojo `Fail-Secure` (`0°` cerrado / `90°` abierto, `Auto-Lock` 3 s) |
| LED Verde / LED Rojo | `GPIO 26` / `GPIO 27` (resistencias `220 Ω`) | Señalización de acceso aprobado / denegado |
| Buzzer Activo | `GPIO 25` · `GND` | Alerta sonora de eventos y rechazos |

## Medidas de Seguridad y Resiliencia Implementadas
- **Cifrado en tránsito y en reposo:** `AES-256-CBC` con IV aleatorio por trama (`Base64`) e integridad mediante checksum `XOR`.
- **Control de acceso:** hash de contraseñas con `BCrypt` + Salt, lista blanca de direcciones MAC físicas en modo cerrado y `android:allowBackup="false"`.
- **Resiliencia offline:** retención de eventos en SQLite (`synced = false`) y caché en RAM del ESP32 con reconexión y sincronización automática.
- **Eficiencia energética:** desacoplamiento PWM (`detach`) del servomotor, apagado automático de retroiluminación LCD y cierre de sockets en `onDestroy()`.
