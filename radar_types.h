// ============================================================================
//  radar_types.h  -  types partages DragonRadar (header inclus -> auto-proto OK)
// ============================================================================
#pragma once
#include <Arduino.h>

// trame capturee (file RTOS). Callback MINIMAL : il copie juste l'entete + un
// slice brut (RF_RAW octets) ; tout le parsing (SSID/EAPOL/hidden) se fait cote
// loop dans radarProcess, pour que le callback bloque le moins possible la tache
// WiFi (sinon le driver drope en amont).
#define RF_RAW 96   // >= offset du DS Param Set (tag 3) meme avec SSID 32 car + rates
struct RadarFrame {
    int8_t   rssi;
    uint8_t  channel;
    uint8_t  type;       // 0=mgmt 1=ctrl 2=data 3=ext
    uint8_t  subtype;    // 0..15
    bool     hasSrc;     // false pour ACK/CTS (pas d'emetteur) -> stats only, pas de device
    uint8_t  src[6];     // addr2 (emetteur reel) quand hasSrc
    bool     hasTarget;  // frame d'attaque : addr1 = cible
    uint8_t  target[6];
    uint16_t rawLen;     // octets valides dans raw
    uint8_t  raw[RF_RAW];// debut de trame pour parse differe
};

// trame complete pour le flux pcap vers Wireshark (mode stream USB-CDC)
#define PCAP_CAP 512     // couvre les beacons/probe-resp entiers (data frames tronquees, ok)
struct PcapFrame {
    uint16_t caplen;     // octets copies (<= PCAP_CAP)
    uint16_t origlen;    // longueur reelle de la trame
    int8_t   rssi;
    uint8_t  channel;
    uint8_t  data[PCAP_CAP];
};

// appareil suivi (blip)
struct RadarDev {
    uint8_t  mac[6];
    float    angle;          // deg, hash stable de la MAC
    float    rssi;           // lisse
    uint8_t  channel;        // canal RX (ou la radio etait posee a la reception)
    uint8_t  apChannel;      // vrai canal declare par l'AP (DS Param Set, 0 si inconnu)
    uint32_t last_seen;
    uint32_t frames;
    uint16_t fam[4];         // 0=mgmt 1=ctrl 2=data 3=attack
    uint8_t  lastType, lastSub;
    char     ssid[33];
    bool     attack;
    bool     active;
    bool     hidden;         // SSID masque
    bool     eapol;          // au moins un EAPOL-Key vu (= eapolMsgs != 0)
    uint8_t  eapolMsgs;      // bitmask 4-way : bit0=M1 bit1=M2 bit2=M3 bit3=M4
    uint8_t  enc;            // 0=inconnu 1=open 2=WEP 3=WPA 4=RSN(WPA2/3)
    bool     hasTarget;      // cible de la derniere attaque connue
    uint8_t  target[6];
};

enum RView : uint8_t { RV_SPLASH, RV_RADAR, RV_TYPES, RV_LIST, RV_CHANS, RV_DETAIL };

// classe de blip (couleur + forme distinctes) ; dans le header -> auto-proto OK
enum BlipCls : uint8_t { BC_BEACON, BC_PROBE, BC_DATA, BC_CTRL, BC_MGMT, BC_ATTACK };
