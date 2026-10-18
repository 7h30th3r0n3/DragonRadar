# DragonRadar

Passive 2.4GHz WiFi radar firmware for the M5Stack StopWatch (ESP32-S3, 466x466 round AMOLED), in a green phosphor Dragon Ball scouter style.

802.11 promiscuous sniffer that plots every nearby device as a blip on a radar scope: angle derived from the MAC, radius from signal strength, shape and color from the frame class (beacon, probe, data, control, management, attack). Fine grained frame type histogram, per channel activity view, manual channel lock and selection, min RSSI declutter, capture pause, stale blip fade, hidden SSID / EAPOL / random MAC flags, and deauth attack detection with an optional beep.

Strictly passive, no transmit.

## Files
- `DragonRadar.ino` sniffer, 802.11 classification, device tracking, channel hop and lock, input, main loop
- `radar_hud.ino` green phosphor UI (RADAR scope, TYPES histogram, LIST, CHANS activity, DETAIL)
- `radar_types.h` shared types

## Build
Arduino with M5Unified and M5GFX. Board M5Stack StampS3, 16MB flash, partition `app3M_fat9M_16MB`, OPI PSRAM.
