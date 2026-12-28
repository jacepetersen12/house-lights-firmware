#include "wled.h"

#include <esp_now.h>
#include <esp_wifi.h>

/*
 * A WiZ remote on the wall: every button switches to a look, chosen by how often it's
 * pressed. Has nothing to do with remote control over the internet, and works without
 * an account, or a router.
 *
 * There are two kinds. With the owner's own firmware (github.com/jacepetersen12/wled-wizmote-expanded):
 *
 *   code  1  Off      33  brighter
 *   code  3  On       35  dimmer
 *   code 37  moon: very dim, until On, Off or a look is picked
 *   codes 12..18  button 1: pressed 1 to 6 times, held
 *   codes  5..11  button 2
 *   codes 26..32  button 3
 *   codes 19..25  button 4
 *
 * One straight from the shop knows single presses only, and gives the same codes other meanings:
 * 1 On, 2 Off, 3 moon, 9 brighter, 8 dimmer, 16..19 buttons 1 to 4 (as in WLED's remote.cpp).
 * Its On starts with 0x91, everything else from either kind with 0x81.
 *
 * They send every press on every Wi-Fi channel, several times over, with a number that says
 * which ones belong together. The controller only has to listen on the channel it's on.
 *
 * Pairing: the app sends the setting "pair", and the next remote that presses On is the one,
 * for a minute. Changing settings, from the network or from away, goes through
 * house_lights_remote.cpp or WLED's own /json/cfg.
 *
 * WLED can listen too, but sets aside about 14 KB for it. This takes next to nothing.
 * WLED's own is switched off (WLED_DISABLE_ESPNOW): there can be only one.
 *
 * Settings are kept under the name the older add-on used, so a controller or a backup
 * that has them just goes on. Without any, nothing here runs.
 */
void houseLightsTellApps(); // house_lights_remote.cpp

class HouseLightsButtons : public Usermod {
  private:
    static constexpr uint8_t BUTTONS = 4, WAYS = 7;
    static constexpr uint8_t MOON = 5;            // brightness
    static constexpr uint32_t RETRY_MS = 2000;
    static constexpr uint32_t PAIR_MS = 60000;
    static constexpr uint8_t OFF = 1, ON = 3, BRIGHTER = 33, DIMMER = 35, NIGHT = 37;
    static constexpr const char *NAME = "WizMoteExpanded";

    // ---- settings ----
    bool    enabled = false;
    uint8_t remote[6] = {};
    bool    fromShop = false;
    uint8_t looks[BUTTONS][WAYS] = {};            // 0: nothing

    // ---- the Wi-Fi task hands presses to loop() ----
    struct Press { uint8_t from[6], start, code; };
    QueueHandle_t presses = nullptr;
    volatile bool pairing = false;                // set by settings, ended by loop()
    uint32_t lastNumber = 0;                      // Wi-Fi task only
    bool     anyNumber = false;                   // Wi-Fi task only
    volatile uint32_t otherRemotes = 0;

    // ---- loop() only ----
    bool     listening = false;
    uint32_t lastTry = 0;
    int16_t  beforeMoon = -1;
    uint32_t count = 0, lastPress = 0;
    uint8_t  lastCode = 0;
    uint32_t pairSince = 0, paired = 0;
    bool     wasPairing = false;

    static HouseLightsButtons *self;

    static const char *way(uint8_t w) {
      static const char *const names[WAYS] = { "1x", "2x", "3x", "4x", "5x", "6x", "Long" };
      return names[w];
    }

    static bool find(uint8_t code, uint8_t &button, uint8_t &w) {
      static const uint8_t first[BUTTONS] = { 12, 5, 26, 19 };
      for (button = 0; button < BUTTONS; button++) {
        if (code < first[button] || code >= first[button] + WAYS) continue;
        w = code - first[button];
        return true;
      }
      return false;
    }

    // ------------------------------------------------------------- listening

    /** In the Wi-Fi task: be quick, and leave the lights to loop(). */
    static void onReceive(const uint8_t *from, const uint8_t *data, int len) {
      if (len != 13 || (data[0] != 0x81 && data[0] != 0x91)) return;
      if (memcmp(from, self->remote, 6) && !self->pairing) {
        self->otherRemotes = self->otherRemotes + 1;
        return;
      }
      const uint32_t number = data[1] | data[2] << 8 | data[3] << 16 | (uint32_t)data[4] << 24;
      if (self->anyNumber && number == self->lastNumber) return; // the same press again
      self->anyNumber = true;
      self->lastNumber = number;
      Press p;
      memcpy(p.from, from, 6);
      p.start = data[0];
      p.code = data[6];
      xQueueSend(self->presses, &p, 0);
    }

    bool hasRemote() const {
      for (uint8_t b : remote) if (b) return true;
      return false;
    }
    bool isSet() const { return enabled && hasRemote(); }

    /** Only while Wi-Fi is on, so it has to start anew after every restart of Wi-Fi. */
    void listen() {
      if (!isSet() && !pairing) return stop();
      if (listening || WiFi.getMode() == WIFI_MODE_NULL) return;
      if (lastTry && millis() - lastTry < RETRY_MS) return;
      lastTry = millis();
      if (!presses) presses = xQueueCreate(4, sizeof(Press));
      if (!presses || esp_now_init() != ESP_OK) return;
      listening = esp_now_register_recv_cb(onReceive) == ESP_OK;
      if (!listening) esp_now_deinit();
    }

    // --------------------------------------------------------------- pairing

    /** The apps see how it's going in WLED's info. */
    static void tellApps() {
      if (!interfaceUpdateCallMode) interfaceUpdateCallMode = CALL_MODE_WS_SEND;
      houseLightsTellApps();
    }

    uint32_t pairLeft() const {
      const uint32_t gone = millis() - pairSince;
      return pairing && gone < PAIR_MS ? (PAIR_MS - gone + 999) / 1000 : 0;
    }

    void tendPairing() {
      if (pairing && !pairLeft()) pairing = false;
      if (pairing != wasPairing) tellApps();
      wasPairing = pairing;
    }

    /** The looks on its buttons stay, for someone with a new remote in place of the old one. */
    void pairWith(const Press &p) {
      memcpy(remote, p.from, 6);
      fromShop = p.start == 0x91;
      enabled = true;
      pairing = false;
      paired++;
      configNeedsWrite = true;
    }

    /** What a remote from the shop means, in the other kind's codes. */
    static uint8_t shopCode(uint8_t code) {
      static const uint8_t same[][2] = { { 1, ON }, { 2, OFF }, { 3, NIGHT }, { 9, BRIGHTER }, { 8, DIMMER }, { 16, 12 }, { 17, 5 }, { 18, 26 }, { 19, 19 } };
      for (auto &s : same) if (s[0] == code) return s[1];
      return 0;
    }

    void take(const Press &p) {
      if (pairing && (p.start == 0x91 || p.code == ON)) pairWith(p);
      if (memcmp(p.from, remote, 6) || !enabled) return;
      // Paired with its moon button, which looks like the other kind's On.
      if (!fromShop && (p.start == 0x91 || p.code == 2)) fromShop = configNeedsWrite = true;
      press(fromShop ? shopCode(p.code) : p.code);
      tellApps();
    }

    // -------------------------------------------------------------- the lights

    /** Someone who changed the brightness in the app has left the moon behind. */
    bool isMoon() const { return beforeMoon >= 0 && bri == MOON; }
    void endMoon() {
      if (isMoon()) bri = beforeMoon;
      beforeMoon = -1;
    }

    void step(bool up) {
      static const uint8_t steps[] = { 6, 9, 14, 22, 33, 50, 75, 113, 170, 255 }; // as in WLED
      if (isMoon()) return;
      if (up) {
        for (uint8_t s : steps) if (s > bri) { bri = s; break; }
      } else {
        for (int i = sizeof(steps) - 1; i >= 0; i--) if (steps[i] < bri) { bri = steps[i]; break; }
      }
      stateUpdated(CALL_MODE_BUTTON);
    }

    void press(uint8_t code) {
      count++;
      lastCode = code;
      lastPress = millis();
      switch (code) {
        case OFF:
        case ON:
          endMoon();
          if ((bri > 0) != (code == ON)) toggleOnOff();
          stateUpdated(CALL_MODE_BUTTON);
          return;
        case BRIGHTER: step(true); return;
        case DIMMER: step(false); return;
        case NIGHT:
          if (isMoon()) return;
          beforeMoon = bri;
          bri = MOON;
          stateUpdated(CALL_MODE_BUTTON);
          return;
      }
      uint8_t button, w;
      if (!find(code, button, w) || !looks[button][w]) return;
      endMoon();
      applyPreset(looks[button][w], CALL_MODE_BUTTON_PRESET);
    }

  public:
    HouseLightsButtons() { self = this; }

    void setup() override {}

    void loop() override {
      listen();
      Press p;
      if (presses && xQueueReceive(presses, &p, 0) == pdTRUE) take(p);
      tendPairing();
    }

    /** Wi-Fi is about to be switched off, which has to come after this. */
    static void stop() {
      if (!self->listening) return;
      self->listening = false;
      esp_now_unregister_recv_cb();
      esp_now_deinit();
    }

    // ---------------------------------------------------------------- settings

    void addToConfig(JsonObject &root) override {
      bool any = hasRemote();
      for (auto &b : looks) for (uint8_t look : b) any |= look;
      if (!any) return; // never set up
      JsonObject mine = root.createNestedObject(NAME);
      mine["enabled"] = enabled;
      char text[13];
      for (int i = 0; i < 6; i++) sprintf(text + i * 2, "%02x", remote[i]);
      mine["remoteMac"] = String(text);
      if (fromShop) mine["shop"] = true;
      for (int b = 0; b < BUTTONS; b++) {
        JsonObject o = mine.createNestedObject(String("Button ") + (b + 1));
        for (int w = 0; w < WAYS; w++) o[way(w)] = looks[b][w];
      }
    }

    /** What isn't mentioned stays as it is. An address of zeros: no remote. */
    bool readFromConfig(JsonObject &root) override {
      JsonObject mine = root[NAME];
      if (mine.isNull()) return true;
      enabled = mine["enabled"] | enabled;
      fromShop = mine["shop"] | fromShop;
      if (mine["pair"].is<bool>()) {
        pairSince = millis();
        pairing = mine["pair"].as<bool>();
      }
      const char *text = mine["remoteMac"] | "";
      uint8_t address[6];
      int digits = 0;
      for (; *text && digits <= 12; text++) {
        if (*text == ':' || *text == '-') continue;
        if (!isxdigit((unsigned char)*text)) digits = 99;
        else if (digits < 12) address[digits / 2] = (digits % 2 ? address[digits / 2] << 4 : 0) | hex2int(*text);
        digits++;
      }
      if (digits == 12) memcpy(remote, address, 6);
      for (int b = 0; b < BUTTONS; b++) {
        JsonObject o = mine[String("Button ") + (b + 1)];
        for (int w = 0; w < WAYS; w++) looks[b][w] = o[way(w)] | looks[b][w];
      }
      return true;
    }

    /** For the app, see src/remote/protocol.ts, and a line on WLED's own Info page. */
    void addToJsonInfo(JsonObject &root) override {
      if (!isSet() && !pairing) return;
      uint8_t button = 0, w = 0;
      const bool known = find(lastCode, button, w);
      JsonObject mine = root.createNestedObject(F("HouseLightsButtons"));
      mine["set"] = isSet();
      mine["paired"] = paired;
      mine["n"] = count;
      if (pairing) mine["pair"] = pairLeft();
      if (count) {
        mine["button"] = known ? button + 1 : 0;
        mine["way"] = known ? way(w) : lastCode == ON ? "On" : lastCode == OFF ? "Off" : lastCode == NIGHT ? "Moon" : lastCode == BRIGHTER ? "Up" : lastCode == DIMMER ? "Down" : "";
      }
      JsonObject user = root["u"];
      if (user.isNull()) user = root.createNestedObject("u");
      char text[48];
      if (!listening) strcpy(text, "Not listening");
      else if (pairing) strcpy(text, "Waiting for a new one");
      else if (!count) snprintf(text, sizeof(text), otherRemotes ? "No button yet, but another remote" : "No button yet");
      else if (known) snprintf(text, sizeof(text), "Button %u, %s (%u s ago)", button + 1, way(w), (unsigned)((millis() - lastPress) / 1000));
      else snprintf(text, sizeof(text), "Code %u (%u s ago)", lastCode, (unsigned)((millis() - lastPress) / 1000));
      user.createNestedArray(F("WiZ remote")).add(String(text));
    }
};

HouseLightsButtons *HouseLightsButtons::self = nullptr;

/** WLED switches Wi-Fi off and on again after a drop. platformio_override.ini puts this in front. */
extern "C" esp_err_t __real_esp_wifi_stop(void);
extern "C" esp_err_t __wrap_esp_wifi_stop(void) {
  HouseLightsButtons::stop();
  return __real_esp_wifi_stop();
}

static HouseLightsButtons house_lights_buttons;
REGISTER_USERMOD(house_lights_buttons);
