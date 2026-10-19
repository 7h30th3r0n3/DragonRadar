// ============================================================================
//  DragonRadar  -  Radar WiFi passif style Dragon Ball pour M5Stack StopWatch
//  ESP32-S3 / AMOLED rond 466x466. Sniffer 802.11 2.4GHz (mode promiscuous),
//  classification fine mgmt/ctrl/data, blips sur un scope radar vert phosphore.
//  Detection deauth/disassoc (alerte). 100% PASSIF (ecoute seule, aucune emission).
//
//  Nav : A=navigue  A-hold=lock canal  B=select  B-hold/PWR=back
//        swipe gauche/droite=change de vue (RADAR/TYPES/LIST)
// ============================================================================

#include <M5Unified.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <math.h>
#include <stdarg.h>
#include "radar_types.h"

static const float DEG2RAD = 0.017453292f, RAD2DEG = 57.29578f;

#define RADAR_MAX_DEV   64
#define DEV_TIMEOUT_MS  12000      // blip inactif
#define CHAN_MIN 1
#define CHAN_MAX 13

// ───────────────────────── etat global ────────────────────────────────
static QueueHandle_t radar_queue = nullptr;
static QueueHandle_t pcap_queue  = nullptr;        // trames completes pour le flux Wireshark
static SemaphoreHandle_t g_devMux = nullptr;       // protege g_dev/g_order (capture core0 <-> rendu core1)
volatile bool g_beepPending = false;               // bip demande par la tache capture, joue cote loop
volatile bool g_pcapStream = false;                // mode flux pcap USB-CDC (Wireshark) actif
volatile bool g_pcapHdrSent = false;               // en-tete pcap global envoye
RadarDev  g_dev[RADAR_MAX_DEV];
int       g_devCount = 0;
uint32_t  g_sub[3][16];            // compteurs par type/sous-type (granularite max)
uint32_t  g_totalFrames = 0;
uint32_t  g_attackCount = 0;
uint8_t   g_channel = 1;
bool      g_chanLock = false;
uint32_t  g_attackFlashUntil = 0;
uint32_t  g_fpsWin = 0, g_fps = 0, g_fpsT0 = 0;   // trames/s
volatile uint32_t g_dropped = 0;                  // trames perdues (file pleine) - ecrit par le callback
volatile uint32_t g_pcapDropped = 0;              // trames pcap perdues (file pcap pleine) vers Wireshark
volatile uint32_t g_interestUntil = 0;            // EAPOL/attaque recente -> prolonge le dwell du canal courant
bool      g_snifferOk = true;                     // false si la file RTOS n'a pas pu etre creee
bool      g_alertOn = false;                      // bip deauth : OFF par defaut, activable
uint32_t  g_chanFrames[14] = {}, g_chanAtk[14] = {};  // activite par canal 1..13
int       g_minRssi = -99;                        // filtre declutter : cache les plus faibles
bool      g_paused = false;                        // gel de la capture pour inspecter
bool      g_ctrlCapture = false;                   // capturer les trames control (ACK/CTS) : OFF = + de debit utile
volatile bool g_dropEncData = true;                // declutter ON par defaut : jette les data chiffrees (QoS), garde EAPOL/mgmt/beacons (toggle BtnA-hold dans CHANS)

// ─── mode BLE (radio unique : WiFi promiscuous OU scan BLE, jamais les deux) ───
volatile RadarMode g_mode = MODE_WIFI;
volatile uint16_t  g_pcapLink = 127;               // linktype du flux pcap courant : 127=radiotap(WiFi) 256=BLE-LL-PHDR
BleDev    g_ble[BLE_MAX_DEV];
int       g_bleCount = 0;
SemaphoreHandle_t g_bleMux = nullptr;
uint32_t  g_bleAdvTotal = 0;
uint32_t  g_bleFps = 0, g_bleFpsWin = 0;           // advertisements/s

// vues / input
RView g_view = RV_SPLASH, g_prevView = RV_RADAR;
int   g_sel = 0;          // position dans g_order (ancree sur une MAC, voir selRecover)
int   g_detailDev = -1;
uint8_t g_anchorMac[6] = {}; bool g_haveAnchor = false;   // identite de la selection
uint8_t g_detailMac[6] = {}; bool g_haveDetail = false;   // identite du device en DETAIL
uint32_t g_splashUntil = 0, g_lastInput = 0;

bool g_actNext=false, g_actPrev=false, g_actSelect=false, g_actBack=false, g_actAux=false, g_actLeft=false, g_actRight=false;
bool g_actUp=false, g_actDown=false;   // swipe vertical (chan en lock, sinon aim/scroll)
int  g_tapX=-1, g_tapY=-1;

// ordre d'affichage (par RSSI desc) des appareils actifs
int g_order[RADAR_MAX_DEV]; int g_orderCount = 0;
void rebuildOrder() {
    uint32_t now = millis();
    g_orderCount = 0;
    for (int i = 0; i < g_devCount; i++) {
        if (now - g_dev[i].last_seen > DEV_TIMEOUT_MS) { g_dev[i].active = false; continue; }
        g_dev[i].active = true;
        if (g_dev[i].rssi < g_minRssi) continue;   // declutter : toujours suivi, juste masque
        g_order[g_orderCount++] = i;
    }
    for (int a = 0; a < g_orderCount; a++)
        for (int b = a+1; b < g_orderCount; b++)
            if (g_dev[g_order[b]].rssi > g_dev[g_order[a]].rssi + 3) {
                int t = g_order[a]; g_order[a] = g_order[b]; g_order[b] = t;
            }
}

// ───────────────────────── classification ─────────────────────────────
const char* RADAR_SUB_MGMT[16] = {"AssocReq","AssocResp","ReassocReq","ReassocResp","ProbeReq","ProbeResp","TimAdv","-","Beacon","ATIM","Disassoc","Auth","Deauth","Action","ActNoAck","-"};
const char* RADAR_SUB_CTRL[16] = {"-","-","-","-","BeamRep","VHT/HE","-","CtrlWrap","BAckReq","BAck","PS-Poll","RTS","CTS","ACK","CF-End","CF-End+Ack"};
const char* RADAR_SUB_DATA[16] = {"Data","Data+CFAck","Data+CFPoll","Data+CFAP","Null","CFAck","CFPoll","CFAckPoll","QoSData","QoSD+CFAck","QoSD+CFPoll","QoSD+CFAP","QoSNull","-","QoS+CFPoll","QoS+CFAP"};
const char* radarSubName(uint8_t type, uint8_t sub) {
    if (type == 0) return RADAR_SUB_MGMT[sub & 15];
    if (type == 1) return RADAR_SUB_CTRL[sub & 15];
    if (type == 2) return RADAR_SUB_DATA[sub & 15];
    return "ext";
}
bool radarIsAttack(uint8_t type, uint8_t sub) { return type == 0 && (sub == 12 || sub == 10); } // deauth/disassoc
int  radarFamily(uint8_t type, uint8_t sub) {   // 0=mgmt 1=ctrl 2=data 3=attack
    if (radarIsAttack(type, sub)) return 3;
    return (type == 1) ? 1 : (type == 2) ? 2 : 0;
}

// ───────────────────────── sniffer ────────────────────────────────────
void radar_sniffer_cb(void* buf, wifi_promiscuous_pkt_type_t ptype) {
    const wifi_promiscuous_pkt_t* pkt = (const wifi_promiscuous_pkt_t*)buf;
    const uint8_t* p = pkt->payload;
    int len = pkt->rx_ctrl.sig_len;
    if (len < 10 || !radar_queue) return;
    uint16_t fc = p[0] | (p[1] << 8);
    uint8_t type = (fc >> 2) & 3, sub = (fc >> 4) & 0xF;
    // declutter optionnel : data chiffree (Protected=1) jetee ; EAPOL est en clair -> passe
    if (g_dropEncData && type == 2 && (fc & 0x4000)) return;
    RadarFrame f = {};
    f.rssi = pkt->rx_ctrl.rssi;
    f.channel = pkt->rx_ctrl.channel;
    f.type = type; f.subtype = sub;
    // ACK (sub 13) et CTS (sub 12) n'ont PAS d'addr2 : pas de device depuis le RA.
    bool hasTA = !(type == 1 && (sub == 12 || sub == 13));
    if (hasTA && len >= 16) { memcpy(f.src, p + 10, 6); f.hasSrc = true; }
    if (radarIsAttack(type, sub) && len >= 10) { memcpy(f.target, p + 4, 6); f.hasTarget = true; }
    // chiffrement : scanne la liste d'IE COMPLETE (le RSN tag 48 est souvent au-dela
    // de RF_RAW=96o -> ne peut pas etre vu depuis le slice differe). beacon/probe-resp.
    if (type == 0 && (sub == 8 || sub == 5) && len >= 36) {
        int scan = (len >= 4) ? len - 4 : len;   // ignore le FCS final
        uint8_t enc = 0;
        bool priv = (p[34] & 0x10);               // capability info : bit Privacy
        int i = 36;
        while (i + 2 <= scan) {
            uint8_t tag = p[i], tl = p[i + 1];
            if (i + 2 + tl > scan) break;
            if (tag == 48) { enc = 4; }            // RSN -> WPA2/WPA3
            else if (tag == 221 && tl >= 4 && enc < 4 &&
                     p[i+2]==0x00 && p[i+3]==0x50 && p[i+4]==0xF2 && p[i+5]==0x01) enc = 3;  // WPA
            i += 2 + tl;
        }
        if (enc == 0) enc = priv ? 2 : 1;          // Privacy sans RSN/WPA -> WEP ; sinon Open
        f.enc = enc;
    }
    // copie brute d'un debut de trame : parse (SSID/EAPOL) differe cote loop
    uint16_t n = (len < RF_RAW) ? (uint16_t)len : RF_RAW;
    memcpy(f.raw, p, n); f.rawLen = n;
    if (xQueueSend(radar_queue, &f, 0) != pdTRUE) g_dropped++;   // file pleine -> comptabilise

    // flux Wireshark : trame complete vers la file pcap.
    // esp-idf #886 : sig_len inclut les 4 octets de FCS -> on les retire (sinon
    // Wireshark dissecte le FCS comme un IE et marque "Malformed").
    if (g_pcapStream && pcap_queue) {
        uint16_t flen = (len >= 4) ? (uint16_t)(len - 4) : (uint16_t)len;
        PcapFrame pf;
        pf.origlen = flen;
        pf.caplen  = (flen < PCAP_CAP) ? flen : PCAP_CAP;
        pf.rssi = pkt->rx_ctrl.rssi; pf.channel = pkt->rx_ctrl.channel;
        memcpy(pf.data, p, pf.caplen);
        if (xQueueSend(pcap_queue, &pf, 0) != pdTRUE) g_pcapDropped++;   // compte les pertes pcap
    }
}

uint32_t macHash(const uint8_t* m) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) { h ^= m[i]; h *= 16777619u; }
    return h;
}
int radarFindDev(const uint8_t* mac) {
    for (int i = 0; i < g_devCount; i++) if (memcmp(g_dev[i].mac, mac, 6) == 0) return i;
    int idx = -1;
    if (g_devCount < RADAR_MAX_DEV) idx = g_devCount++;
    else {   // table pleine : evince le plus vieux non-attaque ; si tous attaque, le plus vieux tout court
        uint32_t oldest = 0xFFFFFFFF, oldestAnyT = 0xFFFFFFFF; int oldestAny = 0;
        for (int i = 0; i < g_devCount; i++) {
            if (g_dev[i].last_seen < oldestAnyT) { oldestAnyT = g_dev[i].last_seen; oldestAny = i; }
            if (!g_dev[i].attack && g_dev[i].last_seen <= oldest) { oldest = g_dev[i].last_seen; idx = i; }
        }
        if (idx < 0) idx = oldestAny;   // flood deauth : ne pas se bloquer sur le slot 0
    }
    memset(&g_dev[idx], 0, sizeof(RadarDev));
    memcpy(g_dev[idx].mac, mac, 6);
    g_dev[idx].angle = (macHash(mac) % 3600) / 10.0f;
    g_dev[idx].rssi = -99;
    return idx;
}
void radarTriggerAlert() {
    g_attackFlashUntil = millis() + 400;   // flash visuel
    if (g_alertOn) g_beepPending = true;   // bip joue cote loop/core1 (pas de M5.Speaker depuis core0)
}
void radarProcess(const RadarFrame& f) {
    g_totalFrames++; g_fpsWin++;
    g_sub[f.type > 2 ? 2 : f.type][f.subtype & 15]++;
    uint8_t ch = (f.channel >= 1 && f.channel <= 13) ? f.channel : 0;   // activite par canal
    g_chanFrames[ch]++;
    bool attack = radarIsAttack(f.type, f.subtype);
    if (attack) { g_attackCount++; g_chanAtk[ch]++; radarTriggerAlert(); g_interestUntil = millis() + 500; }   // compte meme sans emetteur
    if (!f.hasSrc) return;                                   // ACK/CTS : stats seules, pas de device
    int d = radarFindDev(f.src);
    if (d < 0) return;
    RadarDev& dev = g_dev[d];
    dev.rssi = dev.frames ? (dev.rssi * 0.7f + f.rssi * 0.3f) : f.rssi;   // lissage
    dev.channel = f.channel;
    dev.last_seen = millis();
    dev.frames++;
    dev.fam[radarFamily(f.type, f.subtype)]++;
    dev.lastType = f.type; dev.lastSub = f.subtype;
    dev.active = true;
    // ---- parse differe sur le slice brut ----
    const uint8_t* p = f.raw; int len = f.rawLen;
    if (f.enc) dev.enc = f.enc;   // chiffrement calcule dans le callback (trame complete)
    if (f.type == 0 && (f.subtype == 8 || f.subtype == 5)) {   // SSID + canal : depuis le slice (IE precoces)
        int i = 36;
        while (i + 2 <= len) {
            uint8_t tag = p[i], tl = p[i + 1];
            if (i + 2 + tl > len) break;
            if (tag == 0) {   // SSID
                if (tl == 0) dev.hidden = true;
                else { uint8_t k = tl > 32 ? 32 : tl; memcpy(dev.ssid, p + i + 2, k); dev.ssid[k] = 0; }
            } else if (tag == 3 && tl >= 1) {   // DS Param Set : vrai canal de l'AP
                uint8_t apc = p[i + 2];
                if (apc >= 1 && apc <= 14) dev.apChannel = apc;
            }
            i += 2 + tl;   // on continue : le DS Param (tag 3) vient apres le SSID
        }
    }
    if (f.type == 2) {   // data non protege : LLC/SNAP + EAPOL (88 8E)
        uint16_t fc = p[0] | (p[1] << 8);
        if (!(fc & 0x4000)) {
            int hl = 24;
            if ((fc & 0x0300) == 0x0300) hl += 6;   // 4 adresses (ToDS+FromDS)
            if (f.subtype & 8)           hl += 2;   // QoS Control
            if (fc & 0x8000)             hl += 4;   // HT Control (Order)
            if (len >= hl + 8) { const uint8_t* s = p + hl;
                if (s[0]==0xAA && s[1]==0xAA && s[2]==0x03 && s[6]==0x88 && s[7]==0x8E) {
                    dev.eapol = true; g_interestUntil = millis() + 500;   // rester pour choper le handshake
                    // s+8 = EAPOL hdr (ver,type,len) ; type 3 = EAPOL-Key ; s+12 = corps
                    if (len >= hl + 15 && s[9] == 3) {
                        uint16_t ki = (s[13] << 8) | s[14];   // Key Information
                        if (ki & 0x0008) {                    // KeyType=1 -> pairwise (ignore rekey groupe)
                            bool ack = ki & 0x0080, mic = ki & 0x0100, sec = ki & 0x0200;
                            int m;
                            if (ack && !mic)     m = 1;
                            else if (ack && mic) m = 3;
                            else if (!sec)       m = 2;       // !ack, mic
                            else                 m = 4;       // !ack, secure
                            dev.eapolMsgs |= (1 << (m - 1));
                        }
                    }
                }
            }
        }
    }
    if (attack) { dev.attack = true; if (f.hasTarget) { memcpy(dev.target, f.target, 6); dev.hasTarget = true; } }
}
// tache de capture (core 0) : draine la file en continu sous mutex, decouplee du
// rendu (core 1). La file n'a plus a absorber les ~30ms d'un pushSprite.
void radarCaptureTask(void* arg) {
    RadarFrame f;
    for (;;) {
        if (g_paused || !radar_queue) { vTaskDelay(pdMS_TO_TICKS(20)); continue; }
        if (xQueueReceive(radar_queue, &f, pdMS_TO_TICKS(50)) == pdTRUE) {
            xSemaphoreTake(g_devMux, portMAX_DELAY);
            radarProcess(f);
            int g = 220;            // vide la rafale sans relacher le mutex
            while (g-- > 0 && xQueueReceive(radar_queue, &f, 0) == pdTRUE) radarProcess(f);
            xSemaphoreGive(g_devMux);
        }
        uint32_t now = millis();
        if (now - g_fpsT0 >= 1000) { g_fps = g_fpsWin; g_fpsWin = 0; g_fpsT0 = now; }
    }
}

// ───────────────────────── flux pcap -> Wireshark (USB-CDC) ───────────
static inline void le16(uint8_t* b, uint16_t v) { b[0]=v; b[1]=v>>8; }
static inline void le32(uint8_t* b, uint32_t v) { b[0]=v; b[1]=v>>8; b[2]=v>>16; b[3]=v>>24; }
void pcapSendGlobalHeader() {   // en-tete pcap global ; linktype selon le mode (127 radiotap / 256 BLE-LL-PHDR)
    uint8_t gh[24];
    le32(gh+0, 0xa1b2c3d4); le16(gh+4, 2); le16(gh+6, 4);
    le32(gh+8, 0); le32(gh+12, 0); le32(gh+16, PCAP_CAP + 13); le32(gh+20, g_pcapLink);
    Serial.write(gh, 24);
}
void pcapWriteRecord(const PcapFrame& pf) {
    uint32_t ms = millis();
    static uint8_t buf[16 + 13 + PCAP_CAP];   // 1 seul Serial.write : moins de transactions USB-CDC
    le32(buf+0, ms/1000); le32(buf+4, (ms%1000)*1000);
    if (g_pcapLink == 256) {              // BLE : pseudo-entete 10o (LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR)
        uint8_t* ph = buf + 16;
        ph[0] = pf.channel;               // canal RF (37/38/39 pour l'advertising)
        ph[1] = (uint8_t)pf.rssi;         // signal dBm
        ph[2] = 0;                        // bruit (inconnu)
        ph[3] = 0;                        // access-address offenses
        le32(ph+4, 0x8E89BED6);           // reference access address (advertising)
        le16(ph+8, 0x0013);               // flags : dewhitened + sigpower valid + ref-AA valid
        le32(buf+8, 10 + pf.caplen); le32(buf+12, 10 + pf.origlen);
        memcpy(buf + 26, pf.data, pf.caplen);
        Serial.write(buf, 26 + pf.caplen);
        return;
    }
    le32(buf+8, 13 + pf.caplen); le32(buf+12, 13 + pf.origlen);
    uint8_t* rt = buf + 16;               // radiotap 13o : Channel + dBm antenna signal
    rt[0]=0; rt[1]=0; le16(rt+2, 13); le32(rt+4, 0x28);
    uint16_t ch = pf.channel >= 1 ? pf.channel : 1;
    le16(rt+8, 2412 + (ch-1)*5); le16(rt+10, 0x0080);
    rt[12] = (uint8_t)pf.rssi;
    memcpy(buf + 29, pf.data, pf.caplen);
    Serial.write(buf, 29 + pf.caplen);    // non-reentrant : appele seulement par pcapWriterTask
}
void pcapWriterTask(void* arg) {
    PcapFrame pf;
    for (;;) {
        if (!g_pcapStream || !pcap_queue) { vTaskDelay(pdMS_TO_TICKS(30)); continue; }
        if (!g_pcapHdrSent) { pcapSendGlobalHeader(); g_pcapHdrSent = true; }
        if (xQueueReceive(pcap_queue, &pf, pdMS_TO_TICKS(100)) == pdTRUE) pcapWriteRecord(pf);
    }
}
void pcapPollCmd() {   // commandes de l'extcap : S start, X stop, W=mode WiFi, B=mode BLE
    while (Serial.available()) {
        int c = Serial.read();
        if (c == 'S') { if (pcap_queue) xQueueReset(pcap_queue); g_pcapHdrSent = false; g_pcapStream = true; }
        else if (c == 'X') { g_pcapStream = false; }
        else if (c == 'W') { g_view = RV_RADAR; }   // force WiFi : la synchro de mode suit la vue
        else if (c == 'B') { g_view = RV_BLE; }     // force BLE
    }
}

// ───────────────────────── canaux ─────────────────────────────────────
// planning pondere : 1/6/11 (ou vivent la plupart des APs 2.4GHz) visites ~3x
// plus souvent que les canaux chevauchants.
static const uint8_t HOP_SCHED[] = {
    1,6,11, 2, 1,6,11, 3, 1,6,11, 4, 1,6,11, 5, 1,6,11, 7,
    1,6,11, 8, 1,6,11, 9, 1,6,11, 10, 1,6,11, 12, 1,6,11, 13 };
#define HOP_DWELL_MS   120         // >= intervalle beacon (~102ms) pour tous les voir
void radarHop() {
    static uint32_t last = 0; static int si = 0; static uint32_t framesAtEntry = 0;
    if (g_chanLock) return;
    uint32_t now = millis();
    // dwell adaptatif : prolonge sur un canal actif, file vite sur un canal muet
    uint32_t dwell = HOP_DWELL_MS;
    uint32_t seen = g_chanFrames[g_channel] - framesAtEntry;   // activite de CE canal
    if (seen > 25) dwell = HOP_DWELL_MS * 2; else if (seen == 0 && now - last > 60) dwell = 100;
    // EAPOL/attaque en cours ici : rester pour choper le handshake (plafond 1.5s)
    if ((int32_t)(g_interestUntil - now) > 0 && (now - last) < 1500) return;
    if (now - last < dwell) return;
    last = now;
    si = (si + 1) % (int)sizeof(HOP_SCHED);
    g_channel = HOP_SCHED[si];
    framesAtEntry = g_chanFrames[g_channel];   // base par-canal pour le dwell adaptatif
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
}
void radarSetFilter() {   // applique le masque promiscuous selon g_ctrlCapture
    wifi_promiscuous_filter_t filt = {};
    filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
    if (g_ctrlCapture) filt.filter_mask |= WIFI_PROMIS_FILTER_MASK_CTRL;
    esp_wifi_set_promiscuous_filter(&filt);
}
void radarSnifferStart() {
    WiFi.mode(WIFI_MODE_STA);
    WiFi.disconnect();
    esp_wifi_set_promiscuous(false);
    if (!radar_queue) radar_queue = xQueueCreate(256, sizeof(RadarFrame));   // garde la file au retour du mode BLE
    if (!radar_queue) { g_snifferOk = false; Serial.println("[RADAR] xQueueCreate FAIL"); return; }  // visible au lieu de 'canal muet'
    radarSetFilter();
    esp_wifi_set_promiscuous_rx_cb(radar_sniffer_cb);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
}

// ───────────────────────── input ──────────────────────────────────────
static int touchStartX=-1, touchStartY=-1; static bool touchDown=false; static uint32_t touchStartMs=0;
void pollInput() {
    g_actNext=g_actPrev=g_actSelect=g_actBack=g_actAux=g_actLeft=g_actRight=false;
    g_actUp=g_actDown=false;
    g_tapX=g_tapY=-1; bool any=false;
    if (M5.BtnA.wasClicked()) { g_actNext = true; any=true; }
    if (M5.BtnA.wasHold())    { g_actAux  = true; any=true; }
    if (M5.BtnB.wasClicked()) { g_actSelect = true; any=true; }
    if (M5.BtnB.wasHold())    { g_actBack = true; any=true; }
    if (M5.BtnPWR.wasClicked()){ g_actBack = true; any=true; }
    auto t = M5.Touch.getDetail();
    if (t.isPressed()) { if (!touchDown) { touchDown = true; touchStartX = t.x; touchStartY = t.y; touchStartMs = millis(); } }
    else if (touchDown) {
        touchDown = false; any=true;
        int dx = t.x - touchStartX, dy = t.y - touchStartY, adx = abs(dx), ady = abs(dy);
        uint32_t dur = millis() - touchStartMs;
        if (adx < 45 && ady < 45) { g_tapX = touchStartX; g_tapY = touchStartY; }
        else if (dur < 400) {
            if (ady > adx * 3 / 2) { if (dy < 0) g_actUp = true; else g_actDown = true; }
            else if (adx > ady * 3 / 2) { if (dx > 0) g_actRight = true; else g_actLeft = true; }
        }
    }
    if (any) g_lastInput = millis();
}

// ───────────────────────── app logic ──────────────────────────────────
void selAnchor() {   // fige l'identite (MAC) du device selectionne
    if (g_orderCount > 0) { memcpy(g_anchorMac, g_dev[g_order[g_sel]].mac, 6); g_haveAnchor = true; }
}
void cycleSel(int dir) {
    if (g_orderCount == 0) { g_sel = 0; return; }
    g_sel = (g_sel + dir + g_orderCount) % g_orderCount;
    selAnchor();
}
// apres rebuildOrder : remet g_sel sur le device ancre (il a pu changer de rang)
void selRecover() {
    if (g_haveAnchor)
        for (int oi = 0; oi < g_orderCount; oi++)
            if (!memcmp(g_dev[g_order[oi]].mac, g_anchorMac, 6)) { g_sel = oi; return; }
    if (g_sel >= g_orderCount) g_sel = g_orderCount > 0 ? g_orderCount - 1 : 0;
    if (g_sel < 0) g_sel = 0;
}
int detailFind() {   // index du device affiche en DETAIL, ou -1 s'il a disparu
    if (!g_haveDetail) return -1;
    for (int i = 0; i < g_devCount; i++) if (!memcmp(g_dev[i].mac, g_detailMac, 6)) return i;
    return -1;
}
void openDetail(RView from) {
    if (g_orderCount > 0) { memcpy(g_detailMac, g_dev[g_order[g_sel]].mac, 6); g_haveDetail = true; g_prevView = from; g_view = RV_DETAIL; }
}
// hit-test : index d'ordre du blip le plus proche de (tx,ty) sur le scope, ou -1
int radarHitTest(int tx, int ty) {
    const int rcx = 233, rcy = 244; const float R = 192;
    int best = -1; float bestd = 26 * 26;
    for (int oi = 0; oi < g_orderCount; oi++) {
        RadarDev& d = g_dev[g_order[oi]];
        float a = d.angle * DEG2RAD, frac = rssiToFrac(d.rssi);
        float bx = rcx + sinf(a) * frac * R, by = rcy - cosf(a) * frac * R;
        float dd = (bx - tx) * (bx - tx) + (by - ty) * (by - ty);
        if (dd < bestd) { bestd = dd; best = oi; }
    }
    return best;
}
// change le canal manuellement (verrouille dessus) ; borne 1..13
void chanStep(int dir) {
    int c = (int)g_channel + dir;
    if (c > CHAN_MAX) c = CHAN_MIN; if (c < CHAN_MIN) c = CHAN_MAX;
    g_channel = (uint8_t)c;
    g_chanLock = true;                          // selectionner un canal = se verrouiller dessus
    esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
}
// verrouille sur le VRAI canal du device selectionne (DS Param si connu, sinon RX)
void lockToDev() {
    if (g_orderCount == 0) return;
    RadarDev& d = g_dev[g_order[g_sel]];
    uint8_t c = d.apChannel ? d.apChannel : d.channel;
    if (c >= CHAN_MIN && c <= CHAN_MAX) {
        g_channel = c; g_chanLock = true;
        esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE);
    }
}
// canal cumulativement le plus actif (1..13) ; fallback = canal courant
uint8_t busiestChannel() {
    uint8_t best = g_channel; uint32_t mx = 0;
    for (int c = 1; c <= 13; c++) if (g_chanFrames[c] > mx) { mx = g_chanFrames[c]; best = c; }
    return best;
}
void appUpdate() {
    syncMode();   // la vue BLE pilote la radio (bascule WiFi<->BLE si besoin)
    // rebuild de l'ordre au plus 1x/40ms (sort O(n^2)) ; selection ancree sur la MAC (WiFi only)
    static uint32_t lastOrder = 0; uint32_t now = millis();
    if (g_mode == MODE_WIFI && !g_paused && now - lastOrder >= 40) {
        if (g_devMux) xSemaphoreTake(g_devMux, portMAX_DELAY);
        rebuildOrder(); selRecover();
        if (g_devMux) xSemaphoreGive(g_devMux);
        lastOrder = now;
    }

    switch (g_view) {
    case RV_SPLASH:
        if (millis() > g_splashUntil || g_actSelect || g_tapX >= 0) g_view = RV_RADAR;
        break;
    case RV_RADAR:
        if (g_actNext) cycleSel(+1);                 // BtnA : viser
        if (g_actAux)  {                              // BtnA-hold : lock/hop
            g_chanLock = !g_chanLock;
            if (g_chanLock) {                         // se poser sur un canal utile, pas au hasard
                if (g_haveAnchor && g_orderCount > 0) lockToDev();   // la cible visee
                else { g_channel = busiestChannel();
                       esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE); }
            }
        }
        if (g_actBack) { g_alertOn = !g_alertOn; }   // BtnB-hold/PWR : bip deauth on/off
        // swipe bas = suivant, haut = precedent ; si locke -> change de canal
        if (g_chanLock) { if (g_actUp) chanStep(+1); if (g_actDown) chanStep(-1); }
        else            { if (g_actDown) cycleSel(+1); if (g_actUp) cycleSel(-1); }
        if (g_actRight) g_view = RV_TYPES;
        if (g_actLeft)  g_view = RV_BLE;
        if (g_actSelect) openDetail(RV_RADAR);
        if (g_tapX >= 0) { int oi = radarHitTest(g_tapX, g_tapY); if (oi >= 0) { g_sel = oi; selAnchor(); openDetail(RV_RADAR); } }
        break;
    case RV_TYPES:
        if (g_actRight) g_view = RV_LIST;
        if (g_actLeft)  g_view = RV_RADAR;
        if (g_actBack)  g_view = RV_RADAR;
        break;
    case RV_LIST:
        if (g_actNext || g_actDown) cycleSel(+1);
        if (g_actUp) cycleSel(-1);
        if (g_actRight) g_view = RV_CHANS;
        if (g_actLeft)  g_view = RV_TYPES;
        if (g_actSelect || g_tapX >= 0) openDetail(RV_LIST);
        if (g_actBack)  g_view = RV_RADAR;
        break;
    case RV_CHANS:
        if (g_actRight) g_view = RV_BLE;
        if (g_actLeft)  g_view = RV_LIST;
        if (g_actBack)  g_view = RV_RADAR;
        if (g_actDown)  { g_minRssi -= 5; if (g_minRssi < -99) g_minRssi = -99; }  // montre plus faible
        if (g_actUp)    { g_minRssi += 5; if (g_minRssi > -40) g_minRssi = -40; }  // cache les faibles
        if (g_actSelect || g_tapX >= 0) g_paused = !g_paused;
        if (g_actNext)  { g_ctrlCapture = !g_ctrlCapture; radarSetFilter(); }       // BtnA : capture control on/off
        if (g_actAux)   { g_dropEncData = !g_dropEncData; }                          // BtnA-hold : jeter data chiffree
        break;
    case RV_BLE:   // scan BLE passif (la radio est passee en BLE via syncMode)
        if (g_actRight) g_view = RV_RADAR;
        if (g_actLeft)  g_view = RV_CHANS;
        if (g_actBack)  g_view = RV_RADAR;
        break;
    case RV_DETAIL:
        if (g_actBack) g_view = g_prevView;
        if (g_actSelect) lockToDev();   // BtnB : se verrouiller sur le vrai canal de cette AP
        // navigation = re-ancre le detail ; sans input, l'identite reste figee (device "perdu" si il expire)
        if (g_actNext || g_actDown) { cycleSel(+1); if (g_orderCount > 0) memcpy(g_detailMac, g_dev[g_order[g_sel]].mac, 6); }
        if (g_actUp)                { cycleSel(-1); if (g_orderCount > 0) memcpy(g_detailMac, g_dev[g_order[g_sel]].mac, 6); }
        break;
    }
}

// ───────────────────────── setup / loop ───────────────────────────────
void setup() {
    auto cfg = M5.config();
    cfg.internal_spk = true;
    cfg.clear_display = true;
    M5.begin(cfg);
    M5.Display.setRotation(0);
    M5.Display.setBrightness(190);
    M5.Speaker.begin();
    M5.Speaker.setVolume(140);
    Serial.setTxBufferSize(4096);   // HWCDC : moins de blocage sur les rafales pcap
    Serial.begin(115200);

    hudInit();
    hudBootMsg("WIFI SNIFFER");
    radarSnifferStart();
    g_devMux = xSemaphoreCreateMutex();
    g_bleMux = xSemaphoreCreateMutex();
    xTaskCreatePinnedToCore(radarCaptureTask, "radarCap", 4096, nullptr, 2, nullptr, 0);  // core 0
    pcap_queue = xQueueCreate(64, sizeof(PcapFrame));   // absorbe mieux les rafales (drop-enc reduit le debit)
    xTaskCreatePinnedToCore(pcapWriterTask, "pcapWr", 4096, nullptr, 1, nullptr, 0);       // core 0

    g_fpsT0 = millis(); g_lastInput = millis();
    g_view = RV_SPLASH; g_splashUntil = millis() + 2000;
}

void loop() {
    M5.update();
    pcapPollCmd();                             // commandes extcap (S/X/W/B)
    pollInput();
    if (g_mode == MODE_WIFI && !g_paused) radarHop();   // hop WiFi uniquement ; en BLE le scan tourne en tache
    if (g_beepPending) { g_beepPending = false; M5.Speaker.tone(2000, 60); }
    appUpdate();
    hudRender();            // ecran TOUJOURS allume (pas de mise en veille)
}
