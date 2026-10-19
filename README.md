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

## Live capture in Wireshark

The firmware can stream every captured frame to Wireshark in real time over its USB serial, as a pcap stream with a radiotap header (RSSI and channel), while the radar keeps running and hopping. It uses the extcap in `tools/dragonradar-extcap.py` (Python standard library only, no pyserial).

```
chmod +x tools/dragonradar-extcap.py
# the personal extcap folder varies by build; find it with:
#   tshark -G folders | grep -i extcap
EXTCAP=$(tshark -G folders | awk -F'\t' '/Personal Extcap/{print $2}')
mkdir -p "$EXTCAP"
ln -s "$PWD/tools/dragonradar-extcap.py" "$EXTCAP/"
```
(on this machine that folder is `~/.local/lib/wireshark/extcap`, not `~/.config/wireshark/extcap`.)

Open Wireshark, pick "DragonRadar WiFi sniffer", set the serial port (default `/dev/ttyACM0`) in its options, and start. The extcap sends `S` to begin the stream and `X` to stop, so nothing else should hold the port. Frames appear live with full 802.11 dissection; a "REC pcap" marker shows on the watch while streaming.

Notes: the per frame capture is truncated to 512 bytes (full management frames, data payloads clipped). While streaming, do not print text on the same serial, and disable the stream before reflashing.
