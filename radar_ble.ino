// ============================================================================
//  radar_ble.ino  -  mode scan BLE passif (radio unique partagee avec le WiFi)
//
//  Scan PASSIF d'advertisements (setActiveScan(false) : aucune emission, pas de
//  scan request). Chaque device devient un blip (angle = hash de l'adresse,
//  rayon = RSSI). Peut aussi alimenter le flux pcap vers Wireshark en reconstruant
//  une PDU BLE LL d'advertising (linktype 256, LE LL avec pseudo-entete).
//
//  La radio ne fait jamais WiFi + BLE en meme temps : enterBle() demonte le
//  promiscuous WiFi et coupe le WiFi avant d'initialiser le BLE ; exitBle() fait
//  l'inverse (deinit BT puis relance radarSnifferStart). syncMode() reconcilie le
//  mode a la vue courante (entrer dans RV_BLE -> BLE, en sortir -> WiFi).
// ============================================================================
#include <WiFi.h>
#include "esp_wifi.h"
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

static BLEScan*     g_bleScan = nullptr;

// ── table des devices BLE ──────────────────────────────────────────────────
int bleFindDev(const uint8_t* addr) {
    for (int i = 0; i < g_bleCount; i++) if (memcmp(g_ble[i].addr, addr, 6) == 0) return i;
    int idx = -1;
    if (g_bleCount < BLE_MAX_DEV) idx = g_bleCount++;
    else {   // table pleine : evince le plus vieux
        uint32_t oldest = 0xFFFFFFFF;
        for (int i = 0; i < g_bleCount; i++) if (g_ble[i].last_seen < oldest) { oldest = g_ble[i].last_seen; idx = i; }
    }
    memset(&g_ble[idx], 0, sizeof(BleDev));
    memcpy(g_ble[idx].addr, addr, 6);
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) { h ^= addr[i]; h *= 16777619u; }
    g_ble[idx].angle = (h % 3600) / 10.0f;
    g_ble[idx].rssi = -99;
    g_ble[idx].company = 0xFFFF;
    return idx;
}

// construit une PDU BLE LL d'advertising et l'empile pour Wireshark
static void bleEnqueuePcap(const uint8_t* addr, bool rnd, int rssi, const uint8_t* pl, size_t pn) {
    if (!(g_pcapStream && pcap_queue && g_mode == MODE_BLE)) return;
    if (pn > 37) pn = 37;
    PcapFrame pf;
    int o = 0;
    pf.data[o++]=0xD6; pf.data[o++]=0xBE; pf.data[o++]=0x89; pf.data[o++]=0x8E;  // access addr 0x8E89BED6 (LE)
    pf.data[o++]= 0x00 | (rnd ? 0x40 : 0x00);   // PDU header b0 : ADV_IND + TxAdd(random)
    pf.data[o++]= (uint8_t)(6 + pn);            // PDU header b1 : longueur (AdvA + AD)
    for (int i = 0; i < 6; i++) pf.data[o++] = addr[5 - i];   // AdvA (ordre air = inverse de l'affichage)
    if (pn) { memcpy(pf.data + o, pl, pn); o += (int)pn; }
    pf.data[o++]=0; pf.data[o++]=0; pf.data[o++]=0;           // CRC factice (flags : non verifiee)
    pf.caplen = (uint16_t)o; pf.origlen = (uint16_t)o;
    pf.rssi = (int8_t)rssi; pf.channel = 37;                  // advertising (canal exact inconnu via l'API scan)
    if (xQueueSend(pcap_queue, &pf, 0) != pdTRUE) g_pcapDropped++;
}

// helper a parametres PRIMITIFS seulement (pas de type librairie dans la
// signature -> pas de probleme d'auto-prototype multi-fichier Arduino).
static void bleRecord(const uint8_t* a, uint8_t at, bool rnd, int r,
                      const char* name, uint16_t company) {
    if (g_bleMux) xSemaphoreTake(g_bleMux, portMAX_DELAY);
    int idx = bleFindDev(a);
    if (idx >= 0) {
        BleDev& dev = g_ble[idx];
        dev.rssi = dev.adv ? (dev.rssi * 0.7f + r * 0.3f) : r;
        dev.last_seen = millis();
        dev.adv++;
        dev.active = true;
        dev.addrType = at;
        dev.randomAddr = rnd;
        if (name && name[0]) { strncpy(dev.name, name, 20); dev.name[20] = 0; dev.haveName = true; }
        if (company != 0xFFFF) dev.company = company;
    }
    if (g_bleMux) xSemaphoreGive(g_bleMux);
    g_bleAdvTotal++; g_bleFpsWin++;
}

// l'extraction des champs se fait ici (methode de classe : non prototypee par Arduino)
class BleCb : public BLEAdvertisedDeviceCallbacks {
    void onResult(BLEAdvertisedDevice d) override {
        esp_bd_addr_t* na = d.getAddress().getNative();
        uint8_t a[6]; memcpy(a, *na, 6);
        int r = d.getRSSI();
        uint8_t at = (uint8_t)d.getAddressType();
        bool rnd = (at == BLE_ADDR_TYPE_RANDOM || at == BLE_ADDR_TYPE_RPA_RANDOM);
        char nm[21]; nm[0] = 0;
        if (d.haveName()) { std::string n = d.getName(); if (!n.empty()) { size_t k = n.size() > 20 ? 20 : n.size(); memcpy(nm, n.data(), k); nm[k] = 0; } }
        uint16_t company = 0xFFFF;
        if (d.haveManufacturerData()) { std::string m = d.getManufacturerData(); if (m.size() >= 2) company = (uint8_t)m[0] | ((uint8_t)m[1] << 8); }
        bleRecord(a, at, rnd, r, nm, company);
        bleEnqueuePcap(a, rnd, r, d.getPayload(), d.getPayloadLength());
    }
};

// Scan PASSIF CONTINU, pilote par callback (pas de tache dediee -> aucune course
// entre un start() bloquant et le deinit, qui faisait planter la bascule).
// Instance unique de callback (pas de 'new' a chaque entree -> pas de fuite).
static BleCb g_bleCb;

void bleStart() {
    if (g_bleMux) xSemaphoreTake(g_bleMux, portMAX_DELAY);
    g_bleCount = 0; memset(g_ble, 0, sizeof(g_ble));
    if (g_bleMux) xSemaphoreGive(g_bleMux);
    g_bleAdvTotal = 0; g_bleFps = 0; g_bleFpsWin = 0;

    if (!BLEDevice::getInitialized()) BLEDevice::init("");
    g_bleScan = BLEDevice::getScan();
    g_bleScan->setAdvertisedDeviceCallbacks(&g_bleCb, true);      // wantDuplicates : revoir les repeats
    g_bleScan->setActiveScan(false);                             // PASSIF : aucune emission (pas de scan request)
    g_bleScan->setInterval(100);
    g_bleScan->setWindow(99);                                    // ~100% du temps en ecoute
    g_bleScan->start(0, nullptr, false);                        // duree 0 = continu, non bloquant
}

void bleStop() {
    if (g_bleScan) { g_bleScan->stop(); g_bleScan->clearResults(); }
    // deinit(false) : garde la RAM du controleur BT -> re-init propre au prochain passage
    if (BLEDevice::getInitialized()) BLEDevice::deinit(false);
    g_bleScan = nullptr;
}

// ── bascule de mode (radio unique) ─────────────────────────────────────────
// re-entrance protegee : la bascule bloque ~1s, ne pas la relancer en plein milieu
static volatile bool g_switching = false;
void enterBle() {
    if (g_switching) return; g_switching = true;
    g_pcapStream = false;                // tout flux WiFi en cours s'arrete sur la bascule
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_OFF);                 // coupe le WiFi : la radio passe au BLE
    vTaskDelay(pdMS_TO_TICKS(60));       // laisse la radio se liberer
    g_pcapLink = 256;
    bleStart();
    g_mode = MODE_BLE;
    g_switching = false;
}
void exitBle() {
    if (g_switching) return; g_switching = true;
    g_pcapStream = false;
    bleStop();
    vTaskDelay(pdMS_TO_TICKS(60));
    g_pcapLink = 127;
    radarSnifferStart();                 // relance le WiFi promiscuous (file conservee)
    g_mode = MODE_WIFI;
    g_switching = false;
}
void syncMode() {
    bool wantBle = (g_view == RV_BLE);
    if (wantBle && g_mode == MODE_WIFI) enterBle();
    else if (!wantBle && g_mode == MODE_BLE) exitBle();
    // fenetre 1s pour les advertisements/s
    static uint32_t t0 = 0; uint32_t now = millis();
    if (now - t0 >= 1000) { g_bleFps = g_bleFpsWin; g_bleFpsWin = 0; t0 = now; }
}
