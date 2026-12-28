#include "wled.h"

#include <esp_system.h>

/*
 * After a power cut or a restart, the lights go back to what they were doing: on or off,
 * the look, its changes, or the playlist. Always on, with nothing to set up. Has nothing to
 * do with remote control.
 *
 * What the lights do is saved 10 seconds after it last changed, in /resume.json. When
 * starting, that is applied before the first light comes on, instead of WLED's start-up look.
 * The start-up look still shows when nothing is saved, or when the controller restarted by
 * itself twice in a row: a look that crashes it must not come back forever. (WLED answers
 * five quick crashes with old settings, and then the previous firmware.)
 *
 * Not saved:
 * - Live data from a computer.
 * - The single light that shows while the app maps the lights.
 * - What WLED itself does when memory runs out: it stops effects and removes parts.
 *
 * WLED never catches up on a schedule. With a power cut from 10 PM to 6 AM, lights that go off
 * at 11 PM would come back on and stay on. So the time is saved too, and once the clock is set
 * again, the last schedule that was missed still runs.
 */
class HouseLightsResume : public Usermod {
  private:
    static constexpr const char *FILE_NAME = "/resume.json";
    static constexpr int VERSION_SAVED = 2;       // 1 was the owner's older add-on; its file is too old to show
    static constexpr uint32_t SETTLE_MS = 10000, RETRY_MS = 5000, STEADY_MS = 120000;
    static constexpr uint32_t ODD_MS = 3000;
    static constexpr int DAYS_BACK = 7;           // schedules repeat every week
    static constexpr time_t DAY = 86400;
    static constexpr uint32_t TRACE_MAGIC = 0x484C5331;

    enum class Start : uint8_t { Nothing, Back, Playlist, Crashes };

    // Survives a crash, not a power cut.
    struct Trace { uint32_t magic, crashes; };
    static Trace trace;

    // The web server's task reports changes too.
    volatile bool     dirty = false, touched = false, updating = false;
    volatile uint32_t lastChange = 0;

    Start    start = Start::Nothing;
    int16_t  playlistBack = -1;                   // the one we started again
    time_t   savedAt = 0;                         // in local time, 0 when the clock wasn't set
    bool     caughtUp = false;
    bool     unstamped = false;                   // saved before the clock was set
    uint32_t savedHash = 0, lastSave = 0, retryAt = 0, lastLook = 0;
    bool     anySave = false, waiting = false;

    // Changes nobody asked for
    volatile uint32_t known = 0;                  // the parts and effects after the last change
    uint16_t knownLights = 0;
    uint32_t oddSince = 0;
    bool     odd = false;
    volatile bool     damaged = false;
    volatile uint32_t damagedAs = 0;

    struct Hash : public Print {
      uint32_t value = 2166136261UL;
      size_t write(uint8_t c) override { value = (value ^ c) * 16777619UL; return 1; }
      void add(uint32_t v) { for (int i = 0; i < 4; i++) write(v >> (8 * i)); }
    };

    /** The parts of the string and their effects; `all`: with colors and settings. */
    static uint32_t shape(bool all) {
      Hash h;
      for (size_t i = 0; i < strip.getSegmentsNum(); i++) {
        const Segment &s = strip.getSegment(i);
        if (!s.isActive()) continue;
        h.add(s.start | (uint32_t)s.stop << 16);
        h.add(s.mode);
        if (!all) continue;
        for (int c = 0; c < 3; c++) h.add(s.colors[c]);
        h.add(s.palette | s.speed << 8 | s.intensity << 16 | (uint32_t)s.on << 24);
        h.add(s.grouping | s.spacing << 8 | (uint32_t)s.offset << 16);
      }
      return h.value;
    }

    /** The app names its own parts "Mapping abc123 (light)": src/mapping/spotlight.ts. */
    static bool mapping() {
      for (size_t i = 0; i < strip.getSegmentsNum(); i++) {
        const Segment &s = strip.getSegment(i);
        if (s.isActive() && s.name && !strncmp_P(s.name, PSTR("Mapping "), 8) && strlen(s.name) > 16 && s.name[14] == ' ' && s.name[15] == '(') return true;
      }
      return false;
    }

    static bool clockSet() { return toki.getTimeSource() >= TOKI_TS_BAD; }

    static bool isCrash(esp_reset_reason_t reason) {
      return reason == ESP_RST_PANIC || reason == ESP_RST_INT_WDT || reason == ESP_RST_TASK_WDT || reason == ESP_RST_WDT
          || reason == ESP_RST_BROWNOUT; // a look that needs more power than there is
    }

    // ---- saving ----

    /** False: try again later. */
    bool save() {
      const bool playing = currentPlaylist > 0 && bri && !damaged;
      if (!requestJSONBufferLock()) return false;
      time_t at = 0;
      if (clockSet()) {
        updateLocalTime();
        at = localTime - (time_t)((millis() - lastChange) / 1000);
      }
      JsonObject root;
      if (damaged) {
        // Only on, off and brightness are what someone wants. The rest stays as it was saved.
        if (!readObjectFromFile(FILE_NAME, nullptr, pDoc) || (pDoc->as<JsonObject>()["rs"]["v"] | 0) != VERSION_SAVED) {
          releaseJSONBufferLock();
          return true;
        }
        root = pDoc->as<JsonObject>();
        root["on"] = bri > 0;
        root["bri"] = briLast;
      } else {
        pDoc->clear();
        root = pDoc->to<JsonObject>();
        // A playlist changes the lights all the time. Only which one it is counts, so there's nothing to write for that.
        if (playing) root["on"] = true;
        else {
          serializeState(root, true, true, true);
          // A paused effect can't be paused again at the same picture: it would stay dark.
          for (JsonObject s : root["seg"].as<JsonArray>()) s.remove("frz");
        }
        JsonObject rs = root.createNestedObject("rs");
        rs["v"] = VERSION_SAVED;
        if (!playing) rs["ps"] = currentPreset;
        rs["pl"] = currentPlaylist;
        rs["n"] = strip.getLengthTotal();
      }
      root["rs"].remove("t");
      Hash h;
      serializeJson(*pDoc, h);
      h.write(at > 0);
      bool ok = true;
      if (!anySave || h.value != savedHash) {
        root["rs"]["t"] = (uint32_t)at;
        const size_t size = measureJson(*pDoc);
        File f = WLED_FS.open(FILE_NAME, "w");
        ok = f && !pDoc->overflowed() && serializeJson(*pDoc, f) == size;
        if (f) f.close();
        if (ok) {
          savedHash = h.value;
          anySave = true;
          lastSave = millis();
        }
      }
      releaseJSONBufferLock();
      if (ok) unstamped = !at;
      return ok;
    }

    /** Notices when the lights changed without anybody changing them. */
    void watch() {
      if (strip.isSuspended()) return;
      const uint32_t now = shape(false);
      const uint16_t lights = strip.getLengthTotal();
      if (lights != knownLights) { // more or fewer lights, in the settings
        if (knownLights) { dirty = true; lastChange = millis(); }
        knownLights = lights;
        known = now;
        odd = false;
      } else if (now == known) odd = false;
      else if (!odd) { odd = true; oddSince = millis(); }
      else if (millis() - oddSince >= ODD_MS) {
        damagedAs = shape(true);
        damaged = true;
        known = now;
        odd = false;
      }
    }

    // ---- starting ----

    bool comeBack() {
      if (!WLED_FS.exists(FILE_NAME) || !requestJSONBufferLock()) return false;
      const bool read = readObjectFromFile(FILE_NAME, nullptr, pDoc);
      JsonObject root = pDoc->as<JsonObject>();
      JsonObject rs = root["rs"];
      const int preset = rs["ps"] | 0, playlist = rs["pl"] | -1;
      const bool on = root["on"] | false;
      if (!read || (rs["v"] | 0) != VERSION_SAVED || (rs["n"] | 0) != strip.getLengthTotal()) {
        releaseJSONBufferLock();
        return false;
      }
      savedAt = rs["t"] | 0;
      unstamped = !savedAt;
      if (on && playlist > 0 && playlist < 251) {
        releaseJSONBufferLock();
        String name;
        if (!getPresetName(playlist, name)) return false; // deleted since
        playlistBack = playlist;
        applyPreset(playlist, CALL_MODE_INIT); // in place of the start-up look
        start = Start::Playlist;
        return true;
      }
      root.remove("rs");
      applyPreset(0, CALL_MODE_INIT); // no start-up look
      deserializeState(root, CALL_MODE_INIT);
      releaseJSONBufferLock();
      if (preset > 0 && preset < 251) currentPreset = preset; // so the app shows which look it is
      start = Start::Back;
      return true;
    }

    // ---- schedules that were missed ----

    static bool runsOn(const Timer &t, time_t day) {
      const time_t now = localTime;
      localTime = day; // what WLED's own functions look at
      const bool yes = ((t.weekdays >> weekdayMondayFirst()) & 1) && isTodayInDateRange(t.monthStart, t.dayStart, t.monthEnd, t.dayEnd);
      localTime = now;
      return yes;
    }

    /** The look of the last schedule after `since`, 0 for none. As WLED's checkTimers(). */
    static uint8_t missed(time_t since, time_t now) {
      const time_t today = now - now % DAY;
      time_t latest = since;
      uint8_t look = 0;
      for (const Timer &t : timers) {
        if (!t.isEnabled()) continue;
        for (int back = 0; back <= DAYS_BACK; back++) {
          const time_t day = today - back * DAY;
          time_t at;
          if (t.isSunrise() || t.isSunset()) {
            const time_t sun = t.isSunrise() ? sunrise : sunset;
            if (!sun) break;
            at = day + ((sun + t.minute * 60) % DAY) / 60 * 60;
            // The sun was a few minutes off on other days. Better to miss one than to run it twice.
            if (at <= since + back * 180) continue;
          } else if (t.hour == 24) { // every hour
            at = back ? day + 23 * 3600 + t.minute * 60 : now - ((now - t.minute * 60) % 3600);
          } else at = day + t.hour * 3600 + t.minute * 60;
          if (at > now) continue;
          if (at < day || at <= since) { if (at <= since) break; continue; }
          if (!runsOn(t, at)) continue;
          if (at >= latest) { latest = at; look = t.preset; }
          break; // earlier days don't matter
        }
      }
      return look;
    }

    void catchUp() {
      caughtUp = true;
      if (touched || !savedAt || (start != Start::Back && start != Start::Playlist)) return;
      updateLocalTime();
      const uint8_t look = missed(savedAt, localTime);
      if (look) applyPreset(look);
    }

  public:
    void setup() override {
      const bool crashed = isCrash(esp_reset_reason());
      trace.crashes = !crashed ? 0 : trace.magic == TRACE_MAGIC ? trace.crashes + 1 : 1;
      trace.magic = TRACE_MAGIC;
      if (trace.crashes >= 2) start = Start::Crashes;
      else comeBack();
      known = shape(false);
      knownLights = strip.getLengthTotal();
    }

    void loop() override {
      const uint32_t now = millis();
      if (now - lastLook < 500) return;
      lastLook = now;
      if (trace.crashes && now > STEADY_MS) trace.crashes = 0;
      if (updating) return;
      watch();
      if (!caughtUp && clockSet()) catchUp();
      if (unstamped && clockSet()) dirty = true; // now the time is known too
      if (!dirty || realtimeMode || now - lastChange < SETTLE_MS || (waiting && (int32_t)(now - retryAt) < 0) || mapping()) return;
      // Writing while the lights are being sent makes them flicker. Long strings are nearly always busy, so not forever.
      const uint32_t until = millis() + strip.getFrameTime();
      while (strip.isUpdating() && (int32_t)(until - millis()) > 0) delay(1);
      dirty = false;
      waiting = !save();
      if (waiting) {
        dirty = true;
        retryAt = millis() + RETRY_MS;
      }
    }

    void onStateChange(uint8_t mode) override {
      if (mode == CALL_MODE_INIT) return;
      known = shape(false);
      if (damaged && shape(true) != damagedAs) damaged = false; // someone picked something again
      if (!(playlistBack > 0 && currentPlaylist == playlistBack && bri)) touched = true;
      lastChange = millis();
      dirty = true;
    }

    void onUpdateBegin(bool begins) override { updating = begins; }

    void addToJsonInfo(JsonObject &root) override {
      static const char *const texts[] = { "Start-up look", "As before", "As before (playlist)", "Start-up look, after two crashes" };
      JsonObject user = root["u"];
      if (user.isNull()) user = root.createNestedObject("u");
      String text = texts[(int)start];
      if (anySave) text += String(F(", saved ")) + (millis() - lastSave) / 1000 + F(" s ago");
      user.createNestedArray(F("At the last start")).add(text);
    }
};

RTC_NOINIT_ATTR HouseLightsResume::Trace HouseLightsResume::trace;

static HouseLightsResume house_lights_resume;
REGISTER_USERMOD(house_lights_resume);
