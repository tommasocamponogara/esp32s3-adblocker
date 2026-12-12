# ESP32-S3 Universal AdBlocker (Dual-Mode & Zero-Downtime)

Dispositivo hardware plug-and-play basato su **ESP32-S3** che rimuove pubblicità e tracker a livello DNS su **qualsiasi dispositivo** (PC Windows/macOS/Linux, smartphone, tablet, Smart TV, console) con **aggiornamenti automatici zero-downtime** a ogni connessione di rete.

## Funzionalità Principali

- **Dual-Mode Simultanea (scegli tu come collegarti)**:
  - **USB-C Ethernet (`TinyUSB CDC-NCM`)**: collegalo via USB-C a PC, Mac, Linux o Android; viene riconosciuto come scheda di rete (`192.168.5.1/24`) senza driver, con DHCP + NAT + DNS AdBlocker.
  - **Wi-Fi AP+STA NAT Router (`Casa_NoAds`)**: collegalo a qualsiasi porta USB (anche un alimentatore o power bank) e connetti smartphone, Smart TV o console al Wi-Fi `Casa_NoAds` (`192.168.4.1/24`), con `WIFI_PS_NONE` e HT40 (fallback HT20).
- **Motore DNS AdBlocker ad Alte Prestazioni**:
  - Fino a **250.000 domini** in PSRAM come array ordinato di hash `uint64_t` FNV-1a (ricerca binaria $O(\log N)$ + subdomain walking).
  - **Cache LRU in RAM interna (512 voci)** + **Whitelist locale** persistente su LittleFS.
  - Risposta immediata `0.0.0.0` (A) / `::` (AAAA) per domini bloccati, altrimenti inoltro a `1.1.1.1:53` (fallback `8.8.8.8:53`).
- **Aggiornamenti Zero-Downtime su Connessione di Rete**:
  - Controlla `manifest.json` via HTTPS **ogni volta che il dispositivo ottiene accesso a internet** (`IP_EVENT_STA_GOT_IP`) e ogni 6 ore.
  - **Blocklist Hot-Swap**: scarica su `/littlefs/blocklist.tmp` in background (bassa priorità), verifica SHA-256 + header, esegue **double-buffering atomico in PSRAM** (0 ms di pausa su schede 8MB PSRAM; fallback adattivo su 2MB PSRAM) e `rename` atomico su LittleFS.
  - **Firmware OTA Background**: scarica e scrive sulla partizione OTA inattiva (`ota_0`/`ota_1`) senza interrompere il traffico; riavvia solo a traffico DNS inattivo (60s) o su clic manuale, con **rollback automatico ESP-IDF**.
- **Hardware ESP32-S3-DevKitC-1 N16R8 Dual Type-C (ottimizzato) + supporto N8R2**:
  - Profilo principale `esp32s3_n16r8`: 16MB QIO Flash (OTA 4MB × 2 + 7.5MB LittleFS), 8MB Octal PSRAM 80MHz, CPU 240MHz, porta `COM/UART` dedicata ai log e porta `USB/OTG` dedicata 100% a TinyUSB CDC-NCM.
  - Profilo `esp32s3_n8r2`: 8MB Flash + 2MB Quad PSRAM con reload adattivo.
  - **LED RGB di stato integrato (GPIO 48)**: Blu = in attesa Wi-Fi; Verde = protetto e online; Ciano/Viola = aggiornamento in background; Giallo = filtro in pausa 10 min; Verde lampeggiante = OTA pronto.
  - **Tasto fisico BOOT (GPIO 0)**: pressione breve = Pausa filtro 10 min / Riprendi; pressione lunga (5s) = Reset credenziali Wi-Fi.
- **Cloud Updater AI (`/cloud-updater`)**:
  - Unisce **OISD Small** + **HaGeZi Light**, protegge i servizi italiani con allowlist deterministica + revisione **Gemini API (`google-genai`)** sui domini candidati italiani (RaiPlay, Mediaset Infinity, Sky, banche, corrieri, PA/SPID), e pubblica `blocklist.bin` + `manifest.json` su GitHub Releases ogni notte.

---

## Struttura del Repository

```text
.
├── firmware/                  # Firmware ESP-IDF 5.x (PlatformIO)
│   ├── platformio.ini         # Profili esp32s3_n16r8 (8MB PSRAM) e esp32s3_n8r2 (2MB PSRAM)
│   ├── partitions.csv         # Dual OTA (ota_0/ota_1) + LittleFS (compatibile 8MB e 16MB Flash)
│   ├── sdkconfig.defaults     # lwIP NAPT + TinyUSB CDC-NCM + OTA Rollback + Cert Bundle
│   └── src/                   # Motore DNS, Blocklist PSRAM, NetManager, Updater, Web UI
├── cloud-updater/             # Generatore blocklist.bin + manifest.json con Gemini AI
│   ├── build_blocklist.py
│   ├── italian_allowlist.txt
│   └── tests/test_blocklist.py
└── .github/workflows/
    ├── update.yml             # Aggiornamento notturno blocklist su GitHub Releases
    └── build-firmware.yml     # Compilazione CI e rilascio OTA firmware.bin
```

---

## Avvio Rapido

### 1. Configura il Cloud Updater su GitHub
1. Fai push di questo repository su GitHub.
2. In **Settings → Secrets and variables → Actions**, aggiungi il secret `GEMINI_API_KEY` (chiave API Google AI Studio).
3. Avvia manualmente il workflow **Nightly Blocklist AI Update** (tab *Actions*) per creare subito la release `latest` con `blocklist.bin` e `manifest.json`.

### 2. Compila e Flasha il Firmware ESP32-S3
Scegli il profilo adatto alla tua scheda:
- Scheda **8MB PSRAM** (es. `ESP32-S3-N16R8` o `N8R8` — consigliata per double-buffering completo):
  ```bash
  cd firmware
  pio run -e esp32s3_n16r8 -t upload
  ```
- Scheda **2MB PSRAM** (es. `ESP32-S3-N8R2`):
  ```bash
  cd firmware
  pio run -e esp32s3_n8r2 -t upload
  ```

### 3. Prima Configurazione (Web UI)
1. Collega l'ESP32-S3 al PC via USB-C **oppure** connettiti al Wi-Fi `Casa_NoAds` (password predefinita: `noads12345`).
2. Apri la Web UI su:
   - `http://192.168.4.1` (da Wi-Fi)
   - `http://192.168.5.1` (da USB-C Ethernet)
   - `http://noads.local` (mDNS)
3. Inserisci SSID/password del tuo router di casa e l'URL del tuo `manifest.json` (`https://github.com/<tuo-utente>/<tuo-repo>/releases/download/latest/manifest.json`), salva e riavvia.
4. Appena si collega a internet, scaricherà automaticamente la prima `blocklist.bin` in background e inizierà a filtrare le pubblicità.
