// ============================================================================
//  radar_hud.ino  -  UI Dragon Radar (vert phosphore) sur AMOLED rond 466x466
//  Sprite 16bpp PSRAM. Scope radar + sweep tournant + blips + histogramme.
// ============================================================================

static M5Canvas  g_spr(&M5.Display);
static LovyanGFX* cv = nullptr;
static bool      g_useSprite = false;

static const int CX = 233, CY = 233, SCRW = 466, SCRH = 466;

static uint16_t C_BG, C_GRN, C_GRN2, C_GRNDIM, C_GRID, C_AMBER, C_RED, C_TXT, C_TXTDIM, C_WHITE;
static inline uint16_t rgb(uint8_t r, uint8_t g, uint8_t b) { return M5.Display.color565(r,g,b); }
void drawRssiBars(int x, int y, int rssi, uint16_t col);   // fwd

void txt(const lgfx::IFont* f, uint16_t color, int x, int y, textdatum_t datum, const char* s) {
    cv->setFont(f); cv->setTextSize(1); cv->setTextColor(color); cv->setTextDatum(datum);
    cv->drawString(s, x, y);
}
void txtf(const lgfx::IFont* f, uint16_t color, int x, int y, textdatum_t datum, const char* fmt, ...) {
    char buf[96]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    txt(f, color, x, y, datum, buf);
}
const char* clampName(const char* s, int maxpx, const lgfx::IFont* f) {
    static char out[40];
    cv->setFont(f); cv->setTextSize(1);
    strncpy(out, (s && s[0]) ? s : "?", sizeof(out) - 1); out[sizeof(out) - 1] = 0;
    int n = strlen(out);
    while (n > 1 && cv->textWidth(out) > maxpx) { out[--n] = 0; }
    return out;
}
// libelle court de la classe de chiffrement (RadarDev.enc)
const char* encName(uint8_t e) {
    switch (e) { case 1: return "OPEN"; case 2: return "WEP"; case 3: return "WPA"; case 4: return "WPA2"; default: return ""; }
}

// classes de blip : couleur ET forme distinctes (enum dans radar_types.h)
BlipCls blipClass(uint8_t type, uint8_t sub, bool attack) {
    if (attack || radarIsAttack(type, sub)) return BC_ATTACK;
    if (type == 1) return BC_CTRL;                     // control
    if (type == 2) return BC_DATA;                     // data
    if (sub == 8) return BC_BEACON;                    // beacon
    if (sub == 4 || sub == 5) return BC_PROBE;         // probe req/resp
    return BC_MGMT;                                     // assoc/auth/action/autres mgmt
}
uint16_t clsColor(BlipCls c) {
    switch (c) {
        case BC_BEACON: return rgb(0,255,120);         // vert : AP qui s'annonce
        case BC_PROBE:  return rgb(0,228,228);         // cyan : recherche de reseau
        case BC_DATA:   return rgb(90,150,255);        // bleu : trafic data
        case BC_CTRL:   return rgb(185,195,200);       // gris clair : control (contraste releve)
        case BC_MGMT:   return rgb(255,190,0);         // ambre : mgmt sensible
        default:        return rgb(255,60,48);         // rouge : attaque
    }
}
// marqueur par classe : cercle plein / anneau / carre / croix / triangle / cercle
void drawMarker(int x, int y, int r, BlipCls c, uint16_t col) {
    if (r < 2) r = 2;
    switch (c) {
        case BC_BEACON: cv->fillSmoothCircle(x, y, r, col); break;                       // cercle plein
        case BC_PROBE:  cv->drawCircle(x, y, r, col); cv->drawCircle(x, y, r > 3 ? r-2 : 1, col); break; // anneau double
        case BC_DATA:   cv->fillRect(x - r, y - r, 2*r + 1, 2*r + 1, col); break;        // carre
        case BC_CTRL:   cv->drawWideLine(x - r, y, x + r, y, 2.0f, col); cv->drawWideLine(x, y - r, x, y + r, 2.0f, col); break; // croix epaisse
        case BC_MGMT:   cv->fillTriangle(x, y - r - 1, x - r - 1, y + r, x + r + 1, y + r, col); break;      // triangle
        case BC_ATTACK: cv->fillTriangle(x, y - r - 1, x - r - 1, y, x + r + 1, y, col);                    // losange (haz)
                        cv->fillTriangle(x, y + r + 1, x - r - 1, y, x + r + 1, y, col); break;
        default:        cv->fillSmoothCircle(x, y, r, col); break;
    }
}
// couleur seule (utilisee par l'histogramme TYPES)
uint16_t blipColor(uint8_t type, uint8_t sub) {
    return clsColor(blipClass(type, sub, radarIsAttack(type, sub)));
}
float rssiToFrac(float rssi) {
    float f = (rssi + 35.0f) / (-60.0f);   // -35 fort -> 0 (centre), -95 faible -> 1 (bord)
    if (f < 0.10f) f = 0.10f; if (f > 0.95f) f = 0.95f;
    return f;
}
// attenue une couleur 565 vers le noir (fade phosphore des blips qui vieillissent)
uint16_t fadeCol(uint16_t c, float f) {
    if (f > 1) f = 1; if (f < 0) f = 0;
    uint8_t r = ((c >> 11) & 31) * f, g = ((c >> 5) & 63) * f, b = (c & 31) * f;
    return (r << 11) | (g << 5) | b;
}

// ───────────────────────── frame + helpers ────────────────────────────
void hudFrame() {
    cv->fillScreen(C_BG);
    cv->drawCircle(CX, CY, 231, rgb(0,40,24));
    cv->drawCircle(CX, CY, 222, C_GRID);
}
// pied de page anti-clipping : place assez haut pour que la corde du cercle
// laisse ~290px, et tronque si vraiment trop long. y=SCRH-44 -> largeur ~250px.
void footer(const char* s) {
    // y=422 : demi-corde du cercle ~136px -> clamp 260 (±130) pour ne pas mordre le bord
    txt(&fonts::Font2, C_TXTDIM, CX, SCRH - 44, middle_center, clampName(s, 260, &fonts::Font2));
}
void hudBootMsg(const char* s) {
    if (!cv) return;
    hudFrame();
    txt(&fonts::FreeSansBold9pt7b, C_GRN, CX, CY, middle_center, s);
    if (g_useSprite) g_spr.pushSprite(0, 0);
}
// bandeau superieur type scouter
void radarHeader(const char* view) {
    // ligne 1 (y=22, rangee la plus etroite ~±98px) : garder court, pas de compteur drop ici
    if (!g_snifferOk) txt(&fonts::Font2, C_RED, CX, 22, middle_center, "SNIFFER FAIL (queue)");
    else txtf(&fonts::Font2, g_chanLock ? C_AMBER : C_GRN, CX, 22, middle_center,
         "CH %02d %s   %lu f/s", g_channel, g_chanLock ? "LOCK" : "hop", (unsigned long)g_fps);
    if (g_paused) txtf(&fonts::Font2, C_AMBER, CX, 40, middle_center, "|| PAUSED   dev:%d   atk:%lu", g_orderCount, (unsigned long)g_attackCount);
    else          txtf(&fonts::Font2, C_TXTDIM, CX, 40, middle_center, "%s   dev:%d   atk:%lu", view, g_orderCount, (unsigned long)g_attackCount);
    // ligne 3 (y=54, ~±146px) : flux pcap + pertes pcap ; sinon pertes capture
    if (g_pcapStream)   txtf(&fonts::Font0, C_RED,   CX, 54, middle_center, "REC pcap -> USB  pcapdrop%lu", (unsigned long)g_pcapDropped);
    else if (g_dropped) txtf(&fonts::Font0, C_AMBER, CX, 54, middle_center, "drop %lu", (unsigned long)g_dropped);
}

// ───────────────────────── SPLASH ─────────────────────────────────────
void drawSplash() {
    uint32_t now = millis();
    float t = (now % 1400) / 1400.0f;
    hudFrame();
    for (int k = 0; k < 3; k++) {
        float p = fmodf(t + k / 3.0f, 1.0f);
        cv->drawCircle(CX, CY, (int)(30 + p * 180), rgb(0, (uint8_t)(200*(1-p)), (uint8_t)(110*(1-p))));
    }
    txt(&fonts::FreeSansBold12pt7b, C_GRN, CX, CY - 8, middle_center, "DRAGON");
    txt(&fonts::Font2, C_TXTDIM, CX, CY + 14, middle_center, "WIFI RADAR");
    txt(&fonts::Font2, C_TXTDIM, CX, SCRH - 60, middle_center, "2.4GHz PASSIVE SNIFFER");
}

// ───────────────────────── RADAR (scope) ──────────────────────────────
void drawRadar() {
    uint32_t now = millis();
    hudFrame();
    const int rcx = 233, rcy = 244, R = 192;

    // anneaux + reticule
    for (int k = 1; k <= 4; k++) cv->drawCircle(rcx, rcy, R * k / 4, rgb(0, 60, 36));
    cv->drawLine(rcx - R, rcy, rcx + R, rcy, rgb(0, 50, 30));
    cv->drawLine(rcx, rcy - R, rcx, rcy + R, rgb(0, 50, 30));

    // balayage tournant (trainee degradee)
    float sw = (now % 2600) / 2600.0f * 360.0f;
    for (int td = 0; td <= 70; td += 3) {
        float a = (sw - td) * DEG2RAD;
        uint8_t g = (uint8_t)(150 * (1.0f - td / 70.0f));
        cv->drawLine(rcx, rcy, rcx + sinf(a) * R, rcy - cosf(a) * R, rgb(0, g, g * 70 / 150));
    }
    float aLead = sw * DEG2RAD;
    cv->drawWideLine(rcx, rcy, rcx + sinf(aLead) * R, rcy - cosf(aLead) * R, 2.2f, C_GRN);

    // blips
    for (int oi = 0; oi < g_orderCount; oi++) {
        int idx = g_order[oi]; RadarDev& d = g_dev[idx];
        float frac = rssiToFrac(d.rssi);
        float a = d.angle * DEG2RAD;
        int bx = rcx + sinf(a) * (frac * R);
        int by = rcy - cosf(a) * (frac * R);
        float delta = fmodf(sw - d.angle + 360.0f, 360.0f);     // depuis le dernier passage du sweep
        float inten = delta < 120.0f ? (1.0f - delta / 120.0f) : 0.0f;
        BlipCls bc = blipClass(d.lastType, d.lastSub, d.attack);
        uint16_t col = clsColor(bc);
        bool sel = (oi == g_sel);
        if (bc == BC_ATTACK) {   // attaque: rouge clignotant permanent (pas de fade)
            uint8_t b = (now / 150) % 2 ? 255 : 90;
            col = rgb(b, 40, 36);
        } else {                 // fade phosphore : plus l'appareil est vu recemment, plus c'est vif
            float age = (float)(now - d.last_seen) / DEV_TIMEOUT_MS;
            float fade = 1.0f - age * 0.75f; if (fade < 0.25f) fade = 0.25f;
            col = fadeCol(col, fade);
        }
        int rr = 3 + (int)(inten * 4) + (sel ? 2 : 0);
        drawMarker(bx, by, rr, bc, col);
        if (inten > 0.5f || sel || bc == BC_ATTACK) cv->drawCircle(bx, by, rr + 2, col);
        if (sel) {
            cv->drawCircle(bx, by, 11, C_WHITE);
            char mac[10]; snprintf(mac, 10, "%02X%02X%02X", d.mac[3], d.mac[4], d.mac[5]);
            txt(&fonts::Font2, C_WHITE, bx, by - 16, middle_center, clampName(d.ssid[0] ? d.ssid : mac, 130, &fonts::Font2));
        } else if (oi < 10 && inten > 0.5f) {   // label uniquement quand balaye (declutter)
            char mc[8];
            const char* lbl;
            if (d.ssid[0]) lbl = clampName(d.ssid, 66, &fonts::Font0);
            else { snprintf(mc, 8, "%02X%02X", d.mac[4], d.mac[5]); lbl = mc; }
            txt(&fonts::Font0, col, bx, by + rr + 7, middle_center, lbl);
        }
    }
    // centre (moi)
    cv->fillSmoothCircle(rcx, rcy, 4, C_WHITE);

    radarHeader("RADAR");
    // regle des canaux 1..13 quand verrouille (le canal selectionne surligne)
    if (g_chanLock) {
        int x0 = 94, x1 = 372, yb = 66;
        for (int ch = 1; ch <= 13; ch++) {
            int x = x0 + (x1 - x0) * (ch - 1) / 12;
            bool cur = (ch == g_channel);
            cv->drawLine(x, yb - (cur ? 7 : 3), x, yb + (cur ? 7 : 3), cur ? C_AMBER : rgb(0, 95, 56));
            if (cur) txtf(&fonts::Font0, C_AMBER, x, yb - 14, middle_center, "%d", ch);
        }
    }
    txt(&fonts::Font0, g_alertOn ? C_GRN : C_TXTDIM, CX, SCRH - 62, middle_center, g_alertOn ? "deauth beep ON (B-hold)" : "deauth beep off (B-hold)");
    footer(g_chanLock ? "updn:ch  Ahold:hop  <>vue" : "A:aim  Ahold:lock  <>vue");

    if (now < g_attackFlashUntil) {
        cv->drawArc(rcx, rcy, R - 3, R, 0, 360, C_RED);
        cv->drawArc(rcx, rcy, R - 6, R - 3, 0, 360, C_RED);
        txt(&fonts::FreeSansBold9pt7b, C_RED, CX, 62, middle_center, "! DEAUTH !");
    }
}

// ───────────────────────── TYPES (histogramme granulaire) ─────────────
void drawTypes() {
    hudFrame();
    radarHeader("TYPES");
    // collecte des sous-types non nuls
    struct Row { uint8_t t, s; uint32_t n; };
    static Row rows[48]; int nr = 0;
    for (int t = 0; t < 3; t++) for (int s = 0; s < 16; s++) if (g_sub[t][s]) rows[nr++] = { (uint8_t)t, (uint8_t)s, g_sub[t][s] };
    for (int a = 0; a < nr; a++) for (int b = a+1; b < nr; b++) if (rows[b].n > rows[a].n) { Row z = rows[a]; rows[a] = rows[b]; rows[b] = z; }
    uint32_t mx = nr ? rows[0].n : 1;
    int y = 64, shown = 0;
    for (int i = 0; i < nr && shown < 11; i++, shown++) {
        BlipCls bc = blipClass(rows[i].t, rows[i].s, radarIsAttack(rows[i].t, rows[i].s));
        uint16_t col = clsColor(bc);
        drawMarker(78, y + 7, 5, bc, col);            // swatch = meme forme que sur le radar
        int bw = (int)(170.0f * rows[i].n / mx); if (bw > 170) bw = 170;
        cv->fillRect(176, y + 2, bw, 10, col);
        txt(&fonts::Font2, C_TXT, 96, y + 6, middle_left, radarSubName(rows[i].t, rows[i].s));
        txtf(&fonts::Font2, C_TXTDIM, 388, y + 6, middle_right, "%lu", (unsigned long)rows[i].n);
        y += 24;
    }
    if (nr == 0) txt(&fonts::Font2, C_TXTDIM, CX, CY, middle_center, "listening...");
    else if (nr > 11) txtf(&fonts::Font2, C_TXTDIM, CX, y + 2, middle_center, "+%d more", nr - 11);
    footer("<> vue   PWR:radar");
}

// ───────────────────────── LIST ───────────────────────────────────────
void drawList() {
    hudFrame();
    radarHeader("LIST");
    if (g_orderCount == 0) { txt(&fonts::Font2, C_TXTDIM, CX, CY, middle_center, "no devices"); footer("<> vue"); return; }
    int top = max(0, g_sel - 3);
    int y = 70, shown = 0;
    for (int oi = top; oi < g_orderCount && shown < 6; oi++, shown++) {
        int idx = g_order[oi]; RadarDev& d = g_dev[idx]; bool sel = (oi == g_sel);
        if (sel) { cv->fillSmoothRoundRect(74, y, 318, 38, 6, rgb(0,40,24)); cv->drawRoundRect(74, y, 318, 38, 6, C_GRN); }
        char mac[10]; snprintf(mac, 10, "%02X:%02X:%02X", d.mac[3], d.mac[4], d.mac[5]);
        const char* nm = d.ssid[0] ? d.ssid : mac;
        txt(&fonts::Font2, d.attack ? C_RED : C_TXT, 86, y + 11, middle_left, clampName(nm, 190, &fonts::Font2));
        drawRssiBars(348, y + 8, (int)d.rssi, sel ? C_GRN : C_GRN2);
        // sous-ligne : canal + sous-type (+ HS si handshake vu)
        if (d.eapolMsgs) {
            char sub2[72];
            snprintf(sub2, sizeof sub2, "ch%d %s  HS%d/4", d.channel, radarSubName(d.lastType, d.lastSub), __builtin_popcount(d.eapolMsgs));
            txt(&fonts::Font2, C_TXTDIM, 86, y + 27, middle_left, clampName(sub2, 250, &fonts::Font2));
        } else {
            txtf(&fonts::Font2, C_TXTDIM, 86, y + 27, middle_left, "ch%d %s", d.channel, radarSubName(d.lastType, d.lastSub));
        }
        // badge chiffrement a droite (OPEN surligne = cible actionnable)
        if (d.enc) txt(&fonts::Font0, d.enc == 1 ? C_AMBER : C_TXTDIM, 388, y + 27, middle_right, encName(d.enc));
        y += 40;
    }
    footer("A/updn scroll  <>vue");
}
void drawRssiBars(int x, int y, int rssi, uint16_t col);  // fwd (defini plus bas)

// ───────────────────────── DETAIL ─────────────────────────────────────
void drawDetail() {
    hudFrame();
    radarHeader("DETAIL");
    int di = detailFind();
    if (di < 0) {
        txt(&fonts::FreeSansBold9pt7b, C_TXTDIM, CX, CY - 10, middle_center, "device lost");
        txt(&fonts::Font2, C_TXTDIM, CX, CY + 14, middle_center, "(timed out)");
        footer("updn:dev  PWR:back"); return;
    }
    RadarDev& d = g_dev[di];
    bool stale = !d.active || (millis() - d.last_seen > DEV_TIMEOUT_MS);
    char mac[18]; snprintf(mac, 18, "%02X:%02X:%02X:%02X:%02X:%02X", d.mac[0],d.mac[1],d.mac[2],d.mac[3],d.mac[4],d.mac[5]);
    int y = 86, lh = 28;
    const char* title = d.ssid[0] ? d.ssid : (d.hidden ? "(hidden)" : "(no ssid)");
    txt(&fonts::FreeSansBold12pt7b, d.attack ? C_RED : C_GRN, CX, 68, middle_center, clampName(title, 300, &fonts::FreeSansBold12pt7b));
    if (stale) txt(&fonts::Font0, C_AMBER, CX, 52, middle_center, "STALE - last values");
    txtf(&fonts::Font2, C_TXTDIM, CX, y, middle_center, "%s", mac); y += lh;
    if (d.mac[0] & 0x02) txt(&fonts::Font2, C_AMBER, CX, y, middle_center, "(random / private MAC)");
    else txtf(&fonts::Font2, C_TXTDIM, CX, y, middle_center, "OUI %02X:%02X:%02X", d.mac[0], d.mac[1], d.mac[2]);
    y += lh;
    if (d.apChannel && d.apChannel != d.channel)
        txtf(&fonts::Font2, C_TXT, CX, y, middle_center, "ch %d (rx %d)   %.0f dBm", d.apChannel, d.channel, d.rssi);
    else
        txtf(&fonts::Font2, C_TXT, CX, y, middle_center, "ch %d   %.0f dBm", d.apChannel ? d.apChannel : d.channel, d.rssi);
    y += lh;
    txtf(&fonts::Font2, C_TXT, CX, y, middle_center, "last: %s", radarSubName(d.lastType, d.lastSub)); y += lh;
    txtf(&fonts::Font2, C_TXT, CX, y, middle_center, "mgmt %u  ctrl %u  data %u", d.fam[0], d.fam[1], d.fam[2]); y += lh;
    // ligne securite : chiffrement (OPEN surligne) + progression du handshake
    if (d.enc || d.eapolMsgs) {
        uint16_t ecol = (d.enc == 1) ? C_AMBER : C_TXT;           // OPEN = cible actionnable
        if (d.eapolMsgs) {
            int hs = __builtin_popcount(d.eapolMsgs);
            bool crack = (d.eapolMsgs & 0x03) == 0x03;            // M1+M2 -> suffisant pour hashcat
            txtf(&fonts::Font2, crack ? C_AMBER : ecol, CX, y, middle_center,
                 "%s   HS %d/4%s", d.enc ? encName(d.enc) : "enc?", hs, crack ? "  crackable" : "");
        } else {
            txtf(&fonts::Font2, ecol, CX, y, middle_center, "%s", encName(d.enc));
        }
        y += lh;
    }
    if (d.hidden) { txt(&fonts::Font2, C_AMBER, CX, y, middle_center, "[hidden SSID]"); y += lh; }
    if (d.attack) {
        txtf(&fonts::Font2, C_RED, CX, y, middle_center, "ATTACK frames: %u", d.fam[3]); y += lh;
        if (d.hasTarget) { txtf(&fonts::Font2, C_RED, CX, y, middle_center, "target %02X:%02X:%02X:%02X:%02X:%02X",
             d.target[0],d.target[1],d.target[2],d.target[3],d.target[4],d.target[5]); y += lh; }
    }
    txtf(&fonts::Font2, C_TXTDIM, CX, y, middle_center, "total %lu   seen %lus", (unsigned long)d.frames, (millis() - d.last_seen)/1000);
    footer("B:lock ch  updn:dev  PWR:back");
}

// barres RSSI
void drawRssiBars(int x, int y, int rssi, uint16_t col) {
    int bars = 0;
    if (rssi > -55) bars = 5; else if (rssi > -65) bars = 4;
    else if (rssi > -75) bars = 3; else if (rssi > -85) bars = 2; else if (rssi > -95) bars = 1;
    for (int i = 0; i < 5; i++) { int h = 4 + i * 2; cv->fillRect(x + i * 6, y + (12 - h), 4, h, (i < bars) ? col : C_GRID); }
}

// ───────────────────────── CHANS (activite par canal + reglages) ──────
void drawChans() {
    hudFrame();
    radarHeader("CHANS");
    txt(&fonts::Font2, C_TXT, CX, 66, middle_center, "activity / channel");
    uint32_t mx = 1;
    for (int c = 1; c <= 13; c++) if (g_chanFrames[c] > mx) mx = g_chanFrames[c];
    const int x0 = 72, x1 = 394, baseY = 300, maxH = 176;
    cv->drawLine(x0 - 6, baseY, x1 + 6, baseY, C_GRID);
    for (int c = 1; c <= 13; c++) {
        int x = x0 + (x1 - x0) * (c - 1) / 12;
        int h  = (int)((float)g_chanFrames[c] / mx * maxH);
        int ah = (int)((float)g_chanAtk[c]    / mx * maxH);
        bool cur = (c == g_channel);
        if (h > 0) cv->fillRect(x - 9, baseY - h, 18, h, cur ? C_GRN : rgb(0,150,80));
        if (ah > 0) cv->fillRect(x - 9, baseY - ah, 18, ah, C_RED);   // part attaque en rouge
        txtf(&fonts::Font0, cur ? C_AMBER : C_TXTDIM, x, baseY + 11, middle_center, "%d", c);
    }
    txtf(&fonts::Font2, g_minRssi > -99 ? C_AMBER : C_TXTDIM, CX, 322, middle_center, "min RSSI filter: %d dBm", g_minRssi);
    txtf(&fonts::Font0, g_ctrlCapture ? C_AMBER : C_TXTDIM, CX, 344, middle_center, "control frames (ACK/CTS): %s  (A)", g_ctrlCapture ? "ON" : "off");
    txtf(&fonts::Font0, g_dropEncData ? C_AMBER : C_TXTDIM, CX, 362, middle_center, "drop encrypted data: %s  (A-hold)", g_dropEncData ? "ON" : "off");
    footer(g_paused ? "updn:RSSI B:resume A:ctrl Ah:enc" : "updn:RSSI B:pause A:ctrl Ah:enc");
}

// ───────────────────────── BLE (scan passif) ──────────────────────────
// quelques company IDs frequents (Bluetooth SIG) -> nom court, sinon hex
const char* bleCompany(uint16_t c) {
    switch (c) {
        case 0x004C: return "Apple";
        case 0x0075: return "Samsung";
        case 0x0006: return "Microsoft";
        case 0x00E0: return "Google";
        case 0x0087: return "Garmin";
        case 0x0157: return "Huawei";
        case 0x038F: return "Xiaomi";
        case 0x0059: return "Nordic";
        case 0x0499: return "Ruuvi";
        case 0x0001: return "Ericsson";
        case 0xFFFF: return "";
        default:     return nullptr;
    }
}
// libelle court d'un device BLE : nom, sinon company, sinon fin d'adresse
static const char* bleLabel(const BleDev& d, char* buf, int n) {
    if (d.haveName && d.name[0]) { strncpy(buf, d.name, n - 1); buf[n-1] = 0; return buf; }
    const char* cn = bleCompany(d.company);
    if (cn && cn[0]) { strncpy(buf, cn, n - 1); buf[n-1] = 0; return buf; }
    if (d.company != 0xFFFF) snprintf(buf, n, "id%04X", d.company);
    else snprintf(buf, n, "%02X%02X", d.addr[4], d.addr[5]);
    return buf;
}
void drawBle() {
    uint32_t now = millis();
    hudFrame();
    const int rcx = 233, rcy = 244, R = 192;

    // anneaux + reticule
    for (int k = 1; k <= 4; k++) cv->drawCircle(rcx, rcy, R * k / 4, rgb(0, 60, 36));
    cv->drawLine(rcx - R, rcy, rcx + R, rcy, rgb(0, 50, 30));
    cv->drawLine(rcx, rcy - R, rcx, rcy + R, rgb(0, 50, 30));

    // balayage tournant (trainee degradee, teinte cyan BLE)
    float sw = (now % 2600) / 2600.0f * 360.0f;
    for (int td = 0; td <= 70; td += 3) {
        float a = (sw - td) * DEG2RAD;
        uint8_t g = (uint8_t)(150 * (1.0f - td / 70.0f));
        cv->drawLine(rcx, rcy, rcx + sinf(a) * R, rcy - cosf(a) * R, rgb(0, g, g));
    }
    float aLead = sw * DEG2RAD;
    cv->drawWideLine(rcx, rcy, rcx + sinf(aLead) * R, rcy - cosf(aLead) * R, 2.2f, rgb(0,228,228));

    // blips : cyan = adresse aleatoire (vie privee), vert = adresse publique
    if (g_bleMux) xSemaphoreTake(g_bleMux, portMAX_DELAY);
    int labeled = 0;
    for (int i = 0; i < g_bleCount; i++) {
        BleDev& d = g_ble[i];
        if (!d.active || now - d.last_seen > 12000) continue;
        float a = d.angle * DEG2RAD, frac = rssiToFrac(d.rssi);
        int bx = rcx + (int)(sinf(a) * frac * R), by = rcy - (int)(cosf(a) * frac * R);
        float delta = fmodf(sw - d.angle + 360.0f, 360.0f);     // depuis le passage du sweep
        float inten = delta < 120.0f ? (1.0f - delta / 120.0f) : 0.0f;
        float age = (float)(now - d.last_seen) / 12000.0f;
        float fade = 1.0f - age * 0.75f; if (fade < 0.25f) fade = 0.25f;
        uint16_t base = d.randomAddr ? rgb(0,228,228) : rgb(0,255,120);
        uint16_t col = fadeCol(base, fade);
        int rr = 3 + (int)(inten * 4);
        cv->fillCircle(bx, by, rr, col);
        if (inten > 0.5f) cv->drawCircle(bx, by, rr + 2, col);
        if (d.company == 0x004C) cv->drawCircle(bx, by, rr + 4, fadeCol(base, 0.5f));  // halo Apple (tres courant)
        // label (nom) quand balaye, declutter : max ~8 labels
        if (inten > 0.5f && labeled < 8) {
            char lb[22]; bleLabel(d, lb, sizeof lb);
            txt(&fonts::Font0, col, bx, by + rr + 7, middle_center, clampName(lb, 90, &fonts::Font0));
            labeled++;
        }
    }
    if (g_bleMux) xSemaphoreGive(g_bleMux);
    cv->fillSmoothCircle(rcx, rcy, 4, C_WHITE);   // centre (moi)

    // en-tete (comme le radar WiFi)
    txt(&fonts::Font2, C_WHITE, CX, 22, middle_center, "BLE SCAN");
    txtf(&fonts::Font2, C_TXTDIM, CX, 40, middle_center, "dev:%d   %lu adv/s", g_bleCount, (unsigned long)g_bleFps);
    if (g_pcapStream) txtf(&fonts::Font0, C_RED, CX, 54, middle_center, "REC pcap -> USB  pcapdrop%lu", (unsigned long)g_pcapDropped);

    footer("<>vue   cyan=random  vert=public");
}

// ───────────────────────── init / render ──────────────────────────────
void hudInit() {
    C_BG=rgb(2,8,4); C_GRN=rgb(0,255,120); C_GRN2=rgb(0,170,90); C_GRNDIM=rgb(0,90,54);
    C_GRID=rgb(0,55,32); C_AMBER=rgb(255,190,0); C_RED=rgb(255,60,48);
    C_TXT=rgb(170,255,200); C_TXTDIM=rgb(125,185,145); C_WHITE=rgb(235,255,240);
    g_spr.setPsram(true); g_spr.setColorDepth(16);
    g_useSprite = g_spr.createSprite(SCRW, SCRH);
    if (!g_useSprite) { g_spr.setColorDepth(8); g_useSprite = g_spr.createSprite(SCRW, SCRH); }
    cv = g_useSprite ? (LovyanGFX*)&g_spr : (LovyanGFX*)&M5.Display;
    Serial.printf("[HUD] sprite=%s psram=%u\n", g_useSprite ? "OK" : "FAIL", ESP.getFreePsram());
}
static uint32_t g_lastDraw = 0;
void hudRender() {
    uint32_t now = millis();
    if (now - g_lastDraw < 45) return;
    g_lastDraw = now;
    switch (g_view) {
        case RV_SPLASH: drawSplash(); break;
        case RV_RADAR:  drawRadar();  break;
        case RV_TYPES:  drawTypes();  break;
        case RV_LIST:   drawList();   break;
        case RV_CHANS:  drawChans();  break;
        case RV_BLE:    drawBle();    break;
        case RV_DETAIL: drawDetail(); break;
    }
    if (g_useSprite) g_spr.pushSprite(0, 0);
}
