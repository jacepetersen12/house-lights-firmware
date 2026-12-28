#include "wled.h"

#ifndef ARDUINO_ARCH_ESP32
  #error "House Lights remote control needs an ESP32: an ESP8266 doesn't have the memory for a secure connection."
#endif

#include <Preferences.h>
#include <esp_system.h>
#include <mqtt_client.h>
#include <mbedtls/cipher.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/pem.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include "amazon_roots.h"

extern "C" int houseLightsSmallTls(void); // small_tls.c

/*
 * Remote control for the House Lights app: one secure connection to AWS IoT
 * Core, quiet until the app is open somewhere. What is said over it, and how a
 * controller joins an account, is described in src/remote/protocol.ts.
 *
 * Who runs where:
 *  - loop() (WLED's own task) is the only one that touches the lights and
 *    WLED's JSON buffer. It never waits for the network.
 *  - `worker` does everything slow: making keys, connecting, sending.
 *  - the MQTT library's task receives, and passes messages on to loop().
 *  - the web server's task answers /houselights.
 * They hand each other work through queues; `guard` protects what they share.
 *
 * Without an account nothing of this runs: no task, no connection, no memory.
 *
 * The lights come first. Under 14 KB in one piece for 15 seconds, WLED starts
 * switching effects off, then segments, then Wi-Fi. So the worker connects only
 * with room to spare, hangs up when it gets tight, and after trouble waits
 * longer before each new try: see tend().
 */

// The website's pages may talk to a controller on their visitor's network.
#ifndef HOUSE_LIGHTS_SITE
  #define HOUSE_LIGHTS_SITE "https://new-project-iota-navy.vercel.app"
#endif
// HOUSE_LIGHTS_DEV: also accept a broker with its own certificate authority (the
// stand-in on a developer's PC). Never in a build for customers.

// Must match src/remote/protocol.ts.
static constexpr uint32_t WATCH_MS       = 20000;
static constexpr uint32_t LIVE_MS        = 100;
static constexpr uint32_t LIVE_REPEAT_MS = 2000;
static constexpr size_t   FILE_PART      = 2048;
static constexpr size_t   FILE_HEADER    = 8;

static constexpr uint32_t STATE_MS       = 400;   // changes in quick succession become one message
static constexpr size_t   MAX_COMMAND    = 4096;
static constexpr size_t   MAX_LIVE_LEDS  = 1690;  // more wouldn't fit in 5 KB, and that's what one message costs
static constexpr size_t   FEW_LIVE_LEDS  = 512;   // when memory is getting tight
static constexpr size_t   MAX_BODY       = 8192;  // a certificate, or a long list of schedules
static constexpr const char *BUTTON_SETTINGS = "WizMoteExpanded"; // what house_lights_buttons.cpp keeps its settings under

// Memory, in bytes. "Block" is the largest free piece, which is what WLED watches too.
// Connecting takes up to 45 KB for a moment, staying connected 20 KB. Measured in an emulator (npm run
// test:small-tls), not yet on a controller: /houselights reports the numbers to check them against.
static constexpr size_t   ROOM_FREE      = 60 * 1024; // needed before connecting
static constexpr size_t   ROOM_BLOCK     = 20 * 1024;
static constexpr size_t   LOW_BLOCK      = 16 * 1024; // hang up if it stays under this
static constexpr size_t   CRITICAL_BLOCK = 8 * 1024;  // ... right away under this
static constexpr size_t   SPARE_BLOCK    = 12 * 1024; // what a message has to leave free

static constexpr uint32_t TEND_MS        = 250;
static constexpr uint32_t LOW_MS         = 3000;   // hanging up can take 10 s more, and WLED acts after 15
static constexpr uint32_t LOW_JOINING_MS = 8000;   // while connecting it's tight for a moment
static constexpr uint32_t CRITICAL_MS    = 500;
static constexpr uint32_t STUCK_MS       = 15000;  // the lights haven't moved on for this long
static constexpr uint32_t NO_ROOM_MS     = 60000;  // looking whether there's room costs nothing
static constexpr uint32_t STEADY_MS      = 900000; // connected this long: past trouble is forgotten
static constexpr uint32_t MINUTE_MS      = 60000;
static constexpr uint8_t  WAIT_MINUTES[] = { 1, 5, 30, 120, 240 }; // after trouble, longer each time
static constexpr uint8_t  MAX_TROUBLE    = sizeof(WAIT_MINUTES);

// Survives a restart, but not losing power. Tells whether the controller went down while connected.
static constexpr uint32_t TRACE_MAGIC = 0x484C5231;
RTC_NOINIT_ATTR static struct { uint32_t magic, connected; } trace;

class HouseLightsRemote : public Usermod {
  private:
    enum class Topic : uint8_t { Out, Live, File, Online };
    enum class Do : uint8_t { Prepare, Connect, Disconnect, Forget, Publish };
    /** Why it stays off the internet for now. */
    enum class Why : uint8_t { None, Memory, Crash };
    struct Job     { Do what; Topic topic; uint8_t *data; size_t len; };
    struct Message { char *data; size_t len; };

    /** What makes this controller part of an account. Kept in NVS, which WLED's file pages can't read. */
    struct Account {
      String id, key, certificate, host, ca;
      uint16_t port = 0;
      bool valid() const { return id.length() && key.length() && certificate.length() && host.length() && port; }
    };

    SemaphoreHandle_t guard = nullptr;
    QueueHandle_t jobs  = nullptr;   // to the worker
    QueueHandle_t inbox = nullptr;   // to loop()
    TaskHandle_t  worker = nullptr;

    // ---- shared, under `guard` ----
    Account account;
    Account joining;                 // handed from the web server to the worker
    String  pendingKey, pendingCsr;  // a new key waiting for its certificate
    uint8_t pendingPublic[128];
    size_t  pendingPublicLen = 0;
    char    problem[64] = "";
    Why     why = Why::None;
    bool    waiting = false;         // there's a next try, at `retryAt`
    uint32_t retryAt = 0;

    // ---- worker only ----
    esp_mqtt_client_handle_t client = nullptr;
    String inTopic, onlineTopic;     // the MQTT library's task reads these; they change only while there is no client
    uint8_t  trouble = 0;            // how often it went wrong lately; kept in NVS
    bool     held = false;           // an update is running
    bool     low = false;
    uint32_t lowSince = 0, onlineSince = 0, lastTend = 0;

    volatile bool online = false;
    volatile bool overrun = false;   // a command didn't fit or came too fast
    volatile bool dropped = false;   // the connection ended, or never came about
    volatile bool droppedByMemory = false;
    volatile size_t freeBlock = 0;   // as of the last look, at most TEND_MS ago: looking takes the heap's lock
    volatile uint32_t lastLoop = 0;

    // ---- MQTT task only ----
    char  *incoming = nullptr;
    size_t incomingLen = 0;

    // ---- loop() only ----
    bool     ready = false;
    volatile bool changed = false;   // also set by whichever task changed the lights
    bool     stateWanted = false;
    uint32_t watchUntil = 0, liveUntil = 0;
    uint32_t lastState = 0, lastLive = 0, lastLiveSent = 0, lastHash = 0;
    struct Output { uint16_t start, len; uint8_t order; bool reversed; };
    std::vector<Output> usual;       // the outputs to go back to, while other ones are set for the moment
    uint32_t holdUntil = 0;          // how long that moment lasts, unless the app asks for more
    uint32_t heldOutputs = 0;        // what was set for it, to notice when someone changes them; 0: not looked yet
    bool     paused = false;         // WLED isn't drawing until its new outputs are there
    struct { char name; uint16_t request; } wanted[4];
    uint8_t  wantedCount = 0;
    struct {
      bool        active = false;
      uint16_t    request = 0, part = 0, parts = 0;
      size_t      size = 0;
      const char *text = nullptr;    // from memory...
      char       *owned = nullptr;   // ...which may be ours to free
      File        file;              // or from the file system
    } sending;

    static bool before(uint32_t t) { return (int32_t)(t - millis()) > 0; }
    /** Also right when another task has set `t` just now, after `now` was read. */
    static bool longer(uint32_t now, uint32_t t, uint32_t ms) { return (int32_t)(now - t) > (int32_t)ms; }

    void lock()   { xSemaphoreTake(guard, portMAX_DELAY); }
    void unlock() { xSemaphoreGive(guard); }

    void setProblem(const char *text) {
      lock();
      strlcpy(problem, text, sizeof(problem));
      unlock();
    }

    /**
     * Memory for a message, unless that would leave the lights and the app on
     * this network short of it. Something always has to give, and it's this.
     */
    uint8_t *take(size_t len, size_t spare = SPARE_BLOCK) {
      return freeBlock >= len + spare ? (uint8_t*)malloc(len) : nullptr;
    }

    // ------------------------------------------------------------------ worker

    /** Give the worker something to do. Takes over `data`. False if it's too busy. */
    bool post(Do what, Topic topic = Topic::Out, uint8_t *data = nullptr, size_t len = 0) {
      // Called from loop() and from the web server: only one of them may start it.
      lock();
      if (!worker && xTaskCreate(workerTask, "houselights", 8192, this, 1, &worker) != pdPASS) worker = nullptr;
      unlock();
      Job job { what, topic, data, len };
      if (worker && xQueueSend(jobs, &job, 0) == pdTRUE) return true;
      free(data);
      return false;
    }

    static void workerTask(void *self) { static_cast<HouseLightsRemote*>(self)->work(); }

    void work() {
      Job job;
      for (;;) {
        if (xQueueReceive(jobs, &job, pdMS_TO_TICKS(TEND_MS)) == pdTRUE) {
          switch (job.what) {
            case Do::Prepare:    prepareKey(); break;
            // Wi-Fi coming back is no reason to cut a wait short: running out of memory restarts Wi-Fi too.
            case Do::Connect:    held = false; if (adoptJoining() || !resting()) connect(); break;
            case Do::Disconnect: held = true; disconnect(); break;
            case Do::Forget:     disconnect(); forget(); break;
            case Do::Publish:
              publish(job.topic, job.data, job.len);
              free(job.data);
              // The MQTT library can't listen while it's sending. On a slow line that's all the time, and
              // commands would never get through.
              delay(2);
              break;
          }
        }
        tend();
      }
    }

    /** Four times a second: is there still enough memory, and is it time for another try? */
    void tend() {
      const uint32_t now = millis();
      if (now - lastTend < TEND_MS) return;
      lastTend = now;
      freeBlock = getContiguousFreeHeap();
      if (!client) {
        if (waiting && !held && !before(retryAt)) connect();
        return;
      }
      // Without memory everything else waits for some; hanging up is what can get it going again.
      if (longer(now, lastLoop, STUCK_MS)) return giveUp(Why::Crash, "Hung up: the lights had stopped");

      if (freeBlock >= LOW_BLOCK) low = false;
      else if (!low) {
        low = true;
        lowSince = now;
      } else if (now - lowSince >= (freeBlock < CRITICAL_BLOCK ? CRITICAL_MS : online ? LOW_MS : LOW_JOINING_MS)) {
        return giveUp(Why::Memory, "Hung up: running out of memory");
      }

      if (dropped) {
        if (droppedByMemory) return giveUp(Why::Memory, "Not enough free memory to connect");
        disconnect();
        // Not all at once after an outage at AWS.
        return tryAgainIn(8000 + esp_random() % 12000);
      }
      if (online && trouble && longer(now, onlineSince, STEADY_MS)) saveTrouble(0);
    }

    void tryAgainIn(uint32_t ms, Why reason = Why::None) {
      lock();
      why = reason;
      retryAt = millis() + ms;
      waiting = true;
      unlock();
    }

    /** Staying off the internet on purpose. */
    bool resting() const { return waiting && why != Why::None && before(retryAt); }

    /** It goes wrong with remote control on, so leave the lights alone with it, longer each time. */
    void giveUp(Why reason, const char *text) {
      disconnect();
      setProblem(text);
      saveTrouble(trouble + (reason == Why::Crash ? 2 : 1));
      tryAgainIn(WAIT_MINUTES[trouble - 1] * MINUTE_MS, reason);
    }

    void saveTrouble(uint8_t count) {
      count = min(count, MAX_TROUBLE);
      if (count == trouble) return; // spares the flash memory
      trouble = count;
      Preferences store;
      if (!store.begin("houselights", false)) return;
      if (count) store.putUChar("trouble", count);
      else store.remove("trouble");
      store.end();
    }

    void publish(Topic topic, const uint8_t *data, size_t len) {
      if (!client || !online) return;
      static const char *const names[] = { "out", "live", "file", "online" };
      char name[48];
      lock();
      snprintf(name, sizeof(name), "hl/%s/%s", account.id.c_str(), names[(uint8_t)topic]);
      unlock();
      esp_mqtt_client_publish(client, name, (const char*)data, len, 0, 0);
    }

    /** A new P-256 key and a certificate request for it. */
    void prepareKey() {
      mbedtls_pk_context pk;
      mbedtls_x509write_csr csr;
      mbedtls_entropy_context entropy;
      mbedtls_ctr_drbg_context rng;
      mbedtls_pk_init(&pk);
      mbedtls_x509write_csr_init(&csr);
      mbedtls_entropy_init(&entropy);
      mbedtls_ctr_drbg_init(&rng);

      constexpr size_t SIZE = 1024;
      unsigned char *text = (unsigned char*)malloc(SIZE);
      uint8_t der[128];
      int derLen = 0;
      String key, request;
      // The hardware's random numbers are only truly random while Wi-Fi is on, which it is: the request came over it.
      int err = text ? 0 : MBEDTLS_ERR_PK_ALLOC_FAILED;
      if (!err) err = mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy, (const unsigned char*)"house-lights", 12);
      if (!err) err = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
      if (!err) err = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_ctr_drbg_random, &rng);
      if (!err) err = mbedtls_pk_write_key_pem(&pk, text, SIZE);
      if (!err) key = (const char*)text;
      if (!err) {
        mbedtls_x509write_csr_set_md_alg(&csr, MBEDTLS_MD_SHA256);
        mbedtls_x509write_csr_set_key(&csr, &pk);
        err = mbedtls_x509write_csr_set_subject_name(&csr, "CN=House Lights controller");
      }
      if (!err) err = mbedtls_x509write_csr_pem(&csr, text, SIZE, mbedtls_ctr_drbg_random, &rng);
      if (!err) request = (const char*)text;
      if (!err) {
        derLen = mbedtls_pk_write_pubkey_der(&pk, der, sizeof(der)); // written at the end of the buffer
        if (derLen <= 0) err = derLen;
      }
      if (text) {
        mbedtls_platform_zeroize(text, SIZE);
        free(text);
      }
      mbedtls_ctr_drbg_free(&rng);
      mbedtls_entropy_free(&entropy);
      mbedtls_x509write_csr_free(&csr);
      mbedtls_pk_free(&pk);

      if (err) {
        char why[40];
        snprintf(why, sizeof(why), "Making a key failed (-0x%04X)", (unsigned)-err);
        setProblem(why);
        return;
      }
      lock();
      pendingKey = key;
      pendingCsr = request;
      pendingPublicLen = derLen;
      memcpy(pendingPublic, der + sizeof(der) - derLen, derLen);
      problem[0] = 0;
      unlock();
    }

    /** After a successful join: leave the old account and save the new one. False if there was none. */
    bool adoptJoining() {
      lock();
      const bool any = joining.valid();
      unlock();
      if (!any) return false;
      disconnect();
      lock();
      account = joining;
      joining = Account();
      problem[0] = 0;
      why = Why::None;
      unlock();
      trouble = 0; // someone is standing next to it and wants to try
      // Only this task changes `account`, so reading it here needs no lock.
      Preferences store;
      bool saved = store.begin("houselights", false);
      if (saved) {
        store.clear();
        saved = store.putString("key", account.key) && store.putString("cert", account.certificate) &&
                store.putString("host", account.host) && store.putUShort("port", account.port);
        if (saved && account.ca.length()) saved = store.putString("ca", account.ca);
        // Last: without an id, what's there doesn't count.
        saved = saved && store.putString("id", account.id);
        store.end();
      }
      if (!saved) setProblem("Couldn't save the account; it's lost after a restart");
      return true;
    }

    void load() {
      Preferences store;
      if (!store.begin("houselights", true)) return; // never used
      account.id          = store.getString("id", "");
      account.key         = store.getString("key", "");
      account.certificate = store.getString("cert", "");
      account.host        = store.getString("host", "");
      account.port        = store.getUShort("port", 0);
      account.ca          = store.isKey("ca") ? store.getString("ca", "") : String();
      trouble             = min(store.getUChar("trouble", 0), MAX_TROUBLE);
      store.end();
      if (!account.valid()) account = Account();
    }

    void forget() {
      lock();
      account = Account();
      pendingKey = pendingCsr = String();
      pendingPublicLen = 0;
      problem[0] = 0;
      why = Why::None;
      waiting = false;
      unlock();
      trouble = 0;
      Preferences store;
      if (store.begin("houselights", false)) {
        store.clear();
        store.end();
      }
    }

    void connect() {
      if (client || !account.valid()) return;
      if (getFreeHeapSize() < ROOM_FREE || getContiguousFreeHeap() < ROOM_BLOCK) {
        setProblem("Not enough free memory to connect");
        return tryAgainIn(NO_ROOM_MS, Why::Memory);
      }
      if (!houseLightsSmallTls()) return; // never; it's here for the linker
      lock();
      why = Why::None;
      waiting = false;
      unlock();
      inTopic     = String("hl/") + account.id + "/in";
      onlineTopic = String("hl/") + account.id + "/online";

      esp_mqtt_client_config_t c = {};
      c.host            = account.host.c_str();
      c.port            = account.port;
      c.transport       = MQTT_TRANSPORT_OVER_SSL;
      c.client_id       = account.id.c_str();
      c.cert_pem        = AMAZON_ROOTS;
      #ifdef HOUSE_LIGHTS_DEV
      if (account.ca.length()) {
        c.cert_pem = account.ca.c_str();
        c.skip_cert_common_name_check = true; // its host is an IP address, which this mbedTLS can't check
      }
      #endif
      c.client_cert_pem = account.certificate.c_str();
      c.client_key_pem  = account.key.c_str();
      c.keepalive       = 30;                   // pings are free, and routers forget quiet connections
      c.lwt_topic       = onlineTopic.c_str();
      c.lwt_msg         = "0";
      c.lwt_msg_len     = 1;
      c.lwt_qos         = 1;
      c.lwt_retain      = 1;
      c.buffer_size     = 1024;                 // longer messages go through in pieces
      c.out_buffer_size = 1024;
      c.disable_auto_reconnect = true;          // it wouldn't look at the memory first; tend() does
      c.reconnect_timeout_ms   = 1000;          // stopping it after a drop takes half of this

      dropped = droppedByMemory = low = false;
      client = esp_mqtt_client_init(&c);
      if (!client) return giveUp(Why::Memory, "Not enough free memory to connect");
      esp_mqtt_client_register_event(client, (esp_mqtt_event_id_t)ESP_EVENT_ANY_ID, onEvent, this);
      trace.connected = 1;
      if (esp_mqtt_client_start(client) != ESP_OK) giveUp(Why::Memory, "Not enough free memory to connect");
    }

    void disconnect() {
      if (!client) return;
      // The broker only announces lost connections, so say it before hanging up. Without the
      // memory to keep a copy until it's confirmed, once has to do.
      if (online && esp_mqtt_client_publish(client, onlineTopic.c_str(), "0", 1, 1, 1) < 0) {
        esp_mqtt_client_publish(client, onlineTopic.c_str(), "0", 1, 0, 1);
      }
      online = false;
      esp_mqtt_client_stop(client);
      esp_mqtt_client_destroy(client);
      client = nullptr;
      free(incoming); // its task is gone
      incoming = nullptr;
      dropped = droppedByMemory = low = false;
      trace.connected = 0;
    }

    // --------------------------------------------------------------- MQTT task

    static void onEvent(void *self, esp_event_base_t, int32_t id, void *data) {
      static_cast<HouseLightsRemote*>(self)->onMqtt((esp_mqtt_event_id_t)id, (esp_mqtt_event_handle_t)data);
    }

    void onMqtt(esp_mqtt_event_id_t id, esp_mqtt_event_handle_t e) {
      switch (id) {
        case MQTT_EVENT_CONNECTED:
          esp_mqtt_client_subscribe(e->client, inTopic.c_str(), 0);
          esp_mqtt_client_publish(e->client, onlineTopic.c_str(), "1", 1, 1, 1);
          setProblem("");
          onlineSince = millis();
          online = true;
          break;
        case MQTT_EVENT_DISCONNECTED:
          online = false;
          dropped = true; // last: what caused it came before this
          break;
        case MQTT_EVENT_ERROR: {
          const esp_mqtt_error_codes_t *x = e->error_handle;
          if (!x) break;
          char text[64];
          if (x->error_type == MQTT_ERROR_TYPE_CONNECTION_REFUSED) snprintf(text, sizeof(text), "Refused (%d)", (int)x->connect_return_code);
          else snprintf(text, sizeof(text), "No connection (0x%x, tls 0x%x)", (unsigned)x->esp_tls_last_esp_err, (unsigned)x->esp_tls_stack_err);
          setProblem(text);
          if (x->error_type == MQTT_ERROR_TYPE_TCP_TRANSPORT) droppedByMemory = isOutOfMemory(x->esp_tls_stack_err);
          break;
        }
        case MQTT_EVENT_DATA:
          onData(e);
          break;
        default:
          break;
      }
    }

    /** mbedTLS's errors: a part that failed, in the high bits, and sometimes the calculation underneath, in the low ones. */
    static bool isOutOfMemory(int err) {
      if (err < 0) err = -err;
      if ((err & 0x7F) == -MBEDTLS_ERR_MPI_ALLOC_FAILED) return true;
      switch (-(err & ~0x7F)) {
        case MBEDTLS_ERR_SSL_ALLOC_FAILED:
        case MBEDTLS_ERR_X509_ALLOC_FAILED:
        case MBEDTLS_ERR_PK_ALLOC_FAILED:
        case MBEDTLS_ERR_ECP_ALLOC_FAILED:
        case MBEDTLS_ERR_MD_ALLOC_FAILED:
        case MBEDTLS_ERR_CIPHER_ALLOC_FAILED:
        case MBEDTLS_ERR_PEM_ALLOC_FAILED:
          return true;
        default:
          return false;
      }
    }

    /** Only one topic is ever subscribed to, so everything here is a command. Long ones come in pieces. */
    void onData(esp_mqtt_event_handle_t e) {
      if (e->current_data_offset == 0) {
        free(incoming);
        incoming = nullptr;
        if (e->total_data_len <= 0) return;
        if ((size_t)e->total_data_len <= MAX_COMMAND) incoming = (char*)take(e->total_data_len);
        if (!incoming) { overrun = true; return; }
        incomingLen = e->total_data_len;
      }
      if (!incoming || e->current_data_offset + e->data_len > (int)incomingLen) return;
      memcpy(incoming + e->current_data_offset, e->data, e->data_len);
      if (e->current_data_offset + e->data_len < (int)incomingLen) return;
      Message m { incoming, incomingLen };
      incoming = nullptr;
      if (xQueueSend(inbox, &m, 0) != pdTRUE) {
        free(m.data);
        overrun = true;
      }
    }

    // ------------------------------------------------------------------ loop()

    bool roomToSend(UBaseType_t waiting) { return uxQueueMessagesWaiting(jobs) < waiting; }

    void sendError(int code) {
      char *text = (char*)malloc(16);
      if (!text) return;
      const int len = snprintf(text, 16, "{\"error\":%d}", code);
      post(Do::Publish, Topic::Out, (uint8_t*)text, len);
    }

    void handleCommand() {
      if (overrun) {
        overrun = false;
        sendError(ERR_NOBUF);
      }
      Message m;
      if (xQueuePeek(inbox, &m, 0) != pdTRUE) return;
      if (!requestJSONBufferLock(JSON_LOCK_UNKNOWN, false)) return; // in use; next time round
      xQueueReceive(inbox, &m, 0);

      bool bad = false, denied = false;
      DeserializationError err = deserializeJson(*pDoc, m.data, m.len);
      JsonObject root = pDoc->as<JsonObject>();
      if (err || root.isNull()) {
        bad = true;
      } else if (root.containsKey("watch")) {
        watchUntil = millis() + WATCH_MS;
        if (root["live"]) liveUntil = watchUntil;
        if (root.containsKey("hold")) holdUntil = root["hold"] ? watchUntil : millis();
      } else if (root.containsKey("file")) {
        const char *name = root["file"] | "";
        const char which = !strcmp(name, "eff") ? 'e' : !strcmp(name, "pal") ? 'p' : !strcmp(name, "presets") ? 's' : !strcmp(name, "cfg") ? 'c' : 0;
        if (which && wantedCount < 4) wanted[wantedCount++] = { which, root["r"] | (uint16_t)0 };
      } else if (root.containsKey("cfg")) {
        // Nothing else in the message counts, so settings can't ride along with a saved preset.
        if (!correctPIN && strlen(settingsPIN)) denied = true;
        else {
          JsonArray ins = root["cfg"]["hw"]["led"]["ins"];
          if (!ins.isNull()) denied = !changeOutputs(ins, root["hold"]);
          applyConfig(root, false);
        }
      } else if (root["v"] && root.size() == 1) {
        stateWanted = true;
      } else if (deserializeState(root)) {
        stateWanted = true;
      }
      releaseJSONBufferLock();
      free(m.data); // only now: the parsed command points into it
      if (bad) sendError(ERR_JSON);
      if (denied) sendError(ERR_DENIED);
    }

    // ---------------------------------------------------------------- settings

    /**
     * Change the timers, the clock and the WiZ remote (house_lights_buttons.cpp)
     * and, for apps on this network, the LED outputs. Anything else in `cfg` is
     * ignored. Needs WLED's JSON buffer, and `root` in it.
     */
    static void applyConfig(JsonObject root, bool outputsToo) {
      JsonObject cfg = root["cfg"];
      JsonObject clean = root.createNestedObject("clean");
      if (!cfg["timers"]["ins"].isNull()) clean["timers"]["ins"] = cfg["timers"]["ins"];
      if (!cfg["if"]["ntp"].isNull()) clean["if"]["ntp"] = cfg["if"]["ntp"];
      if (!cfg["um"][BUTTON_SETTINGS].isNull()) clean["um"][BUTTON_SETTINGS] = cfg["um"][BUTTON_SETTINGS];
      if (outputsToo && !cfg["hw"]["led"]["ins"].isNull()) {
        clean["hw"]["led"]["ins"]   = cfg["hw"]["led"]["ins"];
        clean["hw"]["led"]["total"] = cfg["hw"]["led"]["total"];
      }
      if (!clean.size()) return;
      // WLED sets these back to their defaults when a message leaves them out.
      clean["hw"]["led"]["rgbwm"] = Bus::getGlobalAWMode();
      clean["hw"]["led"]["fps"]   = strip.getTargetFps();
      clean["light"]["gc"]["bri"] = gammaCorrectBri ? gammaCorrectVal : 1.0f;
      clean["light"]["gc"]["col"] = gammaCorrectCol ? gammaCorrectVal : 1.0f;
      if (deserializeConfig(clean)) configNeedsWrite = true;
    }

    static Output outputOf(const Bus *b) { return { b->getStart(), b->getLength(), b->getColorOrder(), b->isReversed() }; }

    /** Changes when any output does. Never 0. */
    static uint32_t outputsNow() {
      uint32_t hash = 2166136261u;
      for (size_t i = 0; i < BusManager::getNumBusses(); i++) {
        const Output o = outputOf(BusManager::getBus(i));
        for (uint32_t v : { (uint32_t)o.start << 16 | o.len, (uint32_t)o.order << 1 | o.reversed }) hash = (hash ^ v) * 16777619u;
      }
      return hash | 1;
    }

    /** The outputs as they are, except for this. WLED sets them up again later in this round of its loop, and saves them. */
    void setOutputs(const std::vector<Output> &to) {
      for (size_t i = 0; i < to.size(); i++) {
        const Bus *b = BusManager::getBus(i);
        uint8_t pins[OUTPUT_MAX_PINS] = {255, 255, 255, 255, 255};
        b->getPins(pins);
        busConfigs.emplace_back(b->getType() | b->isOffRefreshRequired() << 7, pins, to[i].start, to[i].len, to[i].order, to[i].reversed,
          b->skippedLeds(), b->getAutoWhiteMode(), b->getFrequency(), b->getLEDCurrent(), b->getMaxCurrent(), b->getDriverType(), b->getCustomText());
      }
      // LEDs past an output's new end get no more colors and keep the last one: that has to be black, so nothing draws until then.
      strip.suspend();
      paused = true;
      BusManager::blank();
      BusManager::show();
      doInitBusses = true;
      changed = true; // whoever is watching sees the lights' number change
    }

    /**
     * From away: only where each output starts, its length, color order and
     * direction. The pins just say which one is meant: a wrong pin or LED type
     * can do harm, and nobody there would see it. `hold`: not for good, but for
     * as long as the app keeps asking. False: refused, and nothing has changed.
     */
    bool changeOutputs(JsonArray ins, bool hold) {
      const size_t count = BusManager::getNumBusses();
      if (doInitBusses || !busConfigs.empty() || ins.size() != count) return false;
      std::vector<Output> now, next;
      for (size_t i = 0; i < count; i++) {
        const Bus *b = BusManager::getBus(i);
        JsonObject o = ins[i];
        uint8_t pins[OUTPUT_MAX_PINS];
        const size_t used = b->getPins(pins);
        if (o["pin"].size() != used) return false;
        for (size_t p = 0; p < used; p++) if ((o["pin"][p] | -1) != pins[p]) return false;
        const int start = o["start"] | -1, len = o["len"] | 0;
        if (start < 0 || len < 1 || len > MAX_LEDS_PER_BUS || start + len > MAX_LEDS) return false;
        now.push_back(outputOf(b));
        next.push_back({ (uint16_t)start, (uint16_t)len, o["order"].as<uint8_t>(), o["rev"].as<bool>() });
      }
      if (!hold) usual.clear();
      else if (usual.empty()) usual = now;
      holdUntil = millis() + WATCH_MS;
      heldOutputs = 0;
      setOutputs(next);
      return true;
    }

    void letGo() {
      setOutputs(usual);
      usual.clear();
    }

    /** Back to the usual outputs when the app stops asking, or when all those lights take too much memory. */
    void checkHold() {
      if (usual.empty() || doInitBusses) return;
      const uint32_t now = outputsNow();
      if (!heldOutputs) heldOutputs = now;
      if (now != heldOutputs) usual.clear(); // set by someone else meanwhile: then that's how it stays
      else if (!before(holdUntil) || freeBlock < LOW_BLOCK) letGo();
    }

    /** From the web server, for pages WLED itself doesn't take settings from. Returns the answer. */
    static int onConfig(const char *text) {
      if (!requestJSONBufferLock(JSON_LOCK_SERVER)) return 503;
      int code = 400;
      if (!deserializeJson(*pDoc, text)) {
        applyConfig(pDoc->as<JsonObject>(), true);
        code = 200;
      }
      releaseJSONBufferLock();
      return code;
    }

    void sendState() {
      if (!stateWanted && !(changed && before(watchUntil))) return;
      if (doInitBusses) return; // in a moment there are other lights
      if (millis() - lastState < (stateWanted ? 50 : STATE_MS) || !roomToSend(4)) return;
      if (!requestJSONBufferLock(JSON_LOCK_UNKNOWN, false)) return;
      changed = false; // before reading the state, so a change from now on counts again
      JsonObject state = pDoc->createNestedObject("state");
      serializeState(state);
      JsonObject info = pDoc->createNestedObject("info");
      serializeInfo(info);
      const size_t len = measureJson(*pDoc);
      char *text = (char*)take(len + 1);
      if (text) serializeJson(*pDoc, text, len + 1);
      releaseJSONBufferLock();
      lastState = millis();
      stateWanted = false;
      if (text) post(Do::Publish, Topic::Out, (uint8_t*)text, len);
      else sendError(ERR_NOBUF);
    }

    /**
     * The same frames as WLED's own live view (sendLiveLedsWs), except for 2D panels: a house has none. After
     * the colors come the last 16 bits of the time the lights showed them, so the app can play them evenly.
     */
    void sendLive() {
      if (!before(liveUntil) || millis() - lastLive < LIVE_MS || !roomToSend(1)) return;
      lastLive = millis();
      const size_t used = strip.getLengthTotal();
      if (!used) return;
      const size_t every = (used - 1) / (freeBlock < 2 * LOW_BLOCK ? FEW_LIVE_LEDS : MAX_LIVE_LEDS) + 1;
      const size_t count = used / every;
      const size_t len = 2 + count * 3 + 2;
      // The first thing to go when memory gets tight: commands and the state matter more.
      uint8_t *frame = take(len, LOW_BLOCK);
      if (!frame) return;
      frame[0] = 'L';
      frame[1] = 1;
      uint32_t hash = 2166136261u;
      size_t pos = 2;
      for (size_t k = 0; k < count; k++) {
        const uint32_t c = strip.getPixelColor(k * every);
        const uint8_t w = W(c);
        const uint8_t rgb[3] = { qadd8(w, R(c)), qadd8(w, G(c)), qadd8(w, B(c)) };
        for (uint8_t v : rgb) {
          if (!bri) v = 0;
          frame[pos++] = v;
          hash = (hash ^ v) * 16777619u;
        }
      }
      // Lights that stand still aren't shown again and again: then it's now.
      const uint32_t shown = strip.getLastShow();
      const uint16_t made = lastLive - shown < LIVE_MS ? shown : lastLive;
      frame[pos++] = made;
      frame[pos++] = made >> 8;
      // Every message costs money: skip what hasn't changed, but show we're still here.
      if (hash == lastHash && millis() - lastLiveSent < LIVE_REPEAT_MS) {
        free(frame);
        return;
      }
      if (!post(Do::Publish, Topic::Live, frame, len)) return;
      lastHash = hash;
      lastLiveSent = millis();
    }

    bool openFile(char name) {
      // Both are put together in memory first. The app asks again, or says it didn't work.
      if ((name == 'e' || name == 'c') && freeBlock < SPARE_BLOCK + 2 * FILE_PART) return false;
      switch (name) {
        case 'p':
          sending.text = JSON_palette_names;
          sending.size = strlen_P(JSON_palette_names);
          return true;
        case 'e': {
          if (!requestJSONBufferLock(JSON_LOCK_UNKNOWN, false)) return false;
          serializeModeNames(pDoc->to<JsonArray>());
          sending.size = measureJson(*pDoc);
          sending.owned = (char*)take(sending.size + 1);
          if (sending.owned) serializeJson(*pDoc, sending.owned, sending.size + 1);
          else sending.size = 0;
          sending.text = sending.owned;
          releaseJSONBufferLock();
          return true;
        }
        case 'c': {
          if (!requestJSONBufferLock(JSON_LOCK_UNKNOWN, false)) return false;
          serializeConfig(pDoc->to<JsonObject>());
          // Only what handleCommand takes from away; the rest names the Wi-Fi and more.
          for (JsonObject o : (*pDoc)["hw"]["led"]["ins"].as<JsonArray>()) o.remove("text"); // may be an address on the network
          String timers, clock, buttons, leds, orders;
          serializeJson((*pDoc)["timers"], timers);
          serializeJson((*pDoc)["if"]["ntp"], clock);
          serializeJson((*pDoc)["um"][BUTTON_SETTINGS], buttons); // "null" without any
          serializeJson((*pDoc)["hw"]["led"], leds);
          serializeJson((*pDoc)["hw"]["com"], orders);
          String text = F("{\"vid\":");
          text += VERSION;
          text += F(",\"timers\":");
          text += timers;
          text += F(",\"if\":{\"ntp\":");
          text += clock;
          text += F("},\"hw\":{\"led\":");
          text += leds;
          text += F(",\"com\":");
          text += orders;
          text += F("},\"um\":{\"");
          text += BUTTON_SETTINGS;
          text += F("\":");
          text += buttons;
          text += F("}}");
          releaseJSONBufferLock();
          sending.size = text.length();
          sending.owned = strdup(text.c_str());
          if (!sending.owned) sending.size = 0;
          sending.text = sending.owned;
          return true;
        }
        default:
          sending.file = WLED_FS.open(getPresetsFileName(), "r");
          sending.size = sending.file ? sending.file.size() : 0;
          return true;
      }
    }

    /** One part at a time, and only when the last ones have gone out, so a long list doesn't fill the memory. */
    void sendFile() {
      if (!sending.active) {
        if (!wantedCount || !openFile(wanted[0].name)) return;
        sending.active = true;
        sending.request = wanted[0].request;
        sending.part = 0;
        sending.parts = sending.size ? (sending.size - 1) / FILE_PART + 1 : 1;
        for (uint8_t i = 1; i < wantedCount; i++) wanted[i - 1] = wanted[i];
        wantedCount--;
      }
      if (!roomToSend(2)) return;
      const size_t at  = (size_t)sending.part * FILE_PART;
      const size_t len = min(FILE_PART, sending.size - at);
      uint8_t *b = take(FILE_HEADER + len);
      if (!b) return; // try again when there's memory
      const uint16_t head[3] = { sending.request, sending.part, sending.parts };
      b[0] = 'F';
      b[1] = 1;
      for (int i = 0; i < 3; i++) { b[2 + i * 2] = head[i] >> 8; b[3 + i * 2] = head[i] & 0xFF; }
      if (sending.text) memcpy_P(b + FILE_HEADER, sending.text + at, len);
      else if (len) {
        // If it was changed meanwhile, the app gets text it can't read and says so.
        const size_t got = sending.file.read(b + FILE_HEADER, len);
        if (got < len) memset(b + FILE_HEADER + got, ' ', len - got);
      }
      post(Do::Publish, Topic::File, b, FILE_HEADER + len);
      if (++sending.part >= sending.parts) closeFile();
    }

    void closeFile() {
      if (sending.file) sending.file.close();
      free(sending.owned);
      sending.owned = nullptr;
      sending.text = nullptr;
      sending.active = false;
    }

    /** Offline: nobody is waiting for any of this any more. */
    void dropEverything() {
      Message m;
      while (xQueueReceive(inbox, &m, 0) == pdTRUE) free(m.data);
      if (sending.active) closeFile();
      wantedCount = 0;
      watchUntil = liveUntil = holdUntil = millis();
      changed = false;
      stateWanted = false;
    }

    // -------------------------------------------------------------- web server

    void describe(JsonObject o) {
      lock();
      // 2: can change settings, 3: says when it's staying off the internet, 4: the WiZ remote, 5: times in the live view, 6: the outputs from away
      o["v"] = 6;
      o["id"] = account.id; // a String is copied into the document
      o["s"] = !account.valid() ? "off" : online ? "online" : why != Why::None ? "waiting" : "connecting";
      if (why != Why::None) o["w"] = why == Why::Memory ? "memory" : "crash";
      if (problem[0]) o["e"] = String(problem);
      unlock();
    }

    /** For finding out what's wrong. The app shows none of it. */
    void describeHealth(JsonObject o) {
      o["free"]  = getFreeHeapSize();
      o["block"] = getContiguousFreeHeap();
      o["least"] = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
      const esp_reset_reason_t reason = esp_reset_reason();
      o["start"] = isCrash(reason) ? "crash" : reason == ESP_RST_POWERON ? "power" : reason == ESP_RST_BROWNOUT ? "brownout" : "restart";
      lock();
      if (waiting) o["again"] = before(retryAt) ? (retryAt - millis()) / 1000 : 0;
      unlock();
      o["trouble"] = trouble;
    }

    static bool isCrash(esp_reset_reason_t reason) {
      return reason == ESP_RST_PANIC || reason == ESP_RST_INT_WDT || reason == ESP_RST_TASK_WDT || reason == ESP_RST_WDT;
    }

    static bool fromHere(AsyncWebServerRequest *request) {
      if (isTrustedSource(request)) return true;
      const AsyncWebHeader *origin = request->getHeader(F("Origin"));
      return origin && origin->value().equals(HOUSE_LIGHTS_SITE);
    }

    static void answer(AsyncWebServerRequest *request, int code) {
      request->send(code, F("application/json"), code == 200 ? F("{\"success\":true}") : F("{\"error\":1}"));
    }

    void onStatus(AsyncWebServerRequest *request) {
      DynamicJsonDocument doc(2048);
      describe(doc.to<JsonObject>());
      describeHealth(doc.as<JsonObject>());
      lock();
      if (pendingCsr.length()) doc["csr"] = pendingCsr;
      unlock();
      String text;
      serializeJson(doc, text);
      request->send(200, F("application/json"), text);
    }

    void onCommand(AsyncWebServerRequest *request) {
      if (!fromHere(request)) return answer(request, 403);
      if (!correctPIN && strlen(settingsPIN)) return answer(request, 401);
      char *text = (char*)request->_tempObject;
      if (!text) return answer(request, request->contentLength() && request->contentLength() <= MAX_BODY ? 503 : 400);
      if (!strncmp(text, "{\"cfg\":", 7)) return answer(request, onConfig(text));
      DynamicJsonDocument doc(1024); // the texts stay where they are
      if (deserializeJson(doc, text)) return answer(request, 400);

      if (doc["prepare"]) {
        lock();
        pendingKey = pendingCsr = String();
        pendingPublicLen = 0;
        unlock();
        return answer(request, post(Do::Prepare) ? 200 : 503);
      }
      if (doc["forget"]) return answer(request, post(Do::Forget) ? 200 : 503);

      Account a;
      a.id          = doc["join"]["id"] | "";
      a.certificate = doc["join"]["certificate"] | "";
      a.host        = doc["join"]["host"] | "";
      a.port        = doc["join"]["port"] | 0;
      #ifdef HOUSE_LIGHTS_DEV
      a.ca          = doc["join"]["ca"] | "";
      #endif
      // The id becomes part of a topic name.
      bool ok = a.id.length() == 29 && a.id.startsWith("hl-") && isForPendingKey(a.certificate);
      if (ok) {
        lock();
        a.key = pendingKey;
        ok = a.valid();
        if (ok) {
          joining = a;
          pendingKey = pendingCsr = String();
          pendingPublicLen = 0;
        }
        unlock();
      }
      if (!ok) return answer(request, 400);
      answer(request, post(Do::Connect) ? 200 : 503);
    }

    bool isForPendingKey(const String &certificate) {
      mbedtls_x509_crt crt;
      mbedtls_x509_crt_init(&crt);
      uint8_t der[128];
      bool same = false;
      if (mbedtls_x509_crt_parse(&crt, (const unsigned char*)certificate.c_str(), certificate.length() + 1) == 0) {
        const int len = mbedtls_pk_write_pubkey_der(&crt.pk, der, sizeof(der));
        lock();
        same = len > 0 && (size_t)len == pendingPublicLen && !memcmp(der + sizeof(der) - len, pendingPublic, len);
        unlock();
      }
      mbedtls_x509_crt_free(&crt);
      return same;
    }

    static void collectBody(AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t total) {
      if (total > MAX_BODY) return;
      if (index == 0 && !request->_tempObject) {
        if (getContiguousFreeHeap() < total + CRITICAL_BLOCK) return;
        request->_tempObject = calloc(total + 1, 1); // freed along with the request
      }
      if (request->_tempObject && index + len <= total) memcpy((uint8_t*)request->_tempObject + index, data, len);
    }

  public:
    void setup() override {
      guard = xSemaphoreCreateMutex();
      jobs  = xQueueCreate(8, sizeof(Job));
      inbox = xQueueCreate(8, sizeof(Message));
      if (!guard || !jobs || !inbox) return;
      load();
      startCarefully();
      lastLoop = millis();
      server.on("/houselights", HTTP_GET, [this](AsyncWebServerRequest *r) { onStatus(r); });
      server.on("/houselights", HTTP_POST, [this](AsyncWebServerRequest *r) { onCommand(r); }, nullptr, collectBody);
      ready = true;
    }

    /** After going down while connected, start without it: nobody should have to unplug the lights again and again. */
    void startCarefully() {
      const bool crashed = trace.magic == TRACE_MAGIC && trace.connected && isCrash(esp_reset_reason());
      trace = { TRACE_MAGIC, 0 };
      if (!account.valid()) return;
      if (crashed) {
        saveTrouble(trouble + 2);
        setProblem("Restarted by itself while connected");
        tryAgainIn(WAIT_MINUTES[trouble - 1] * MINUTE_MS, Why::Crash);
      } else if (trouble) {
        // Unplugged, or restarted on purpose: memory is fresh, so don't make them wait long.
        setProblem("Had trouble while connected before the restart");
        tryAgainIn(min(WAIT_MINUTES[trouble - 1], WAIT_MINUTES[1]) * MINUTE_MS, Why::Crash);
      }
    }

    /** Wi-Fi is up. After a drop the connection comes back by itself; this is for the first time. */
    void connected() override {
      if (!ready) return;
      lock();
      const bool any = account.valid();
      unlock();
      if (any) post(Do::Connect);
    }

    void loop() override {
      lastLoop = millis();
      if (paused && !doInitBusses) {
        paused = false;
        // WLED cuts off what's past the last LED, but not for the first segment, and would draw that past the end of its memory.
        Segment &first = strip.getSegment(0);
        const uint16_t end = strip.getLengthTotal();
        if (first.stop > end) first.setGeometry(first.start, end, first.grouping, first.spacing, first.offset);
        strip.resume();
      }
      if (!ready || (!worker && usual.empty())) return;
      if (!online) dropEverything();
      checkHold();
      if (!online) return;
      handleCommand();
      sendState();
      sendLive();
      sendFile();
    }

    /**
     * WLED is about to save its settings. Not while the outputs are only set
     * for the moment: after losing power they have to be the usual ones. It
     * asks again every round, so whatever else has changed is saved after.
     */
    bool maySave() {
      if (usual.empty()) return true;
      if (doReboot && !doInitBusses) letGo(); // WLED waits with that until these are saved
      return false;
    }

    void onStateChange(uint8_t) override { changed = true; }
    void tellApps() { changed = true; }

    /** An update needs the memory more. */
    void onUpdateBegin(bool begin) override {
      if (ready && worker) post(begin ? Do::Disconnect : Do::Connect);
    }

    void addToJsonInfo(JsonObject &root) override {
      if (!ready) return;
      JsonObject mine = root.createNestedObject("HouseLights");
      describe(mine);
      // A line on WLED's own Info page.
      JsonObject user = root["u"];
      if (user.isNull()) user = root.createNestedObject("u");
      const char *s = mine["s"] | "off";
      const char *w = mine["w"] | "";
      user.createNestedArray(F("Remote control")).add(!strcmp(s, "online") ? F("On") : !strcmp(s, "off") ? F("Not set up")
        : !strcmp(w, "memory") ? F("Waiting: not enough memory") : *w ? F("Waiting after trouble") : F("Connecting"));
    }
};

static HouseLightsRemote house_lights_remote;

/** For house_lights_buttons.cpp: something in WLED's info has changed. */
void houseLightsTellApps() { house_lights_remote.tellApps(); }

// serializeConfigToFS(): see the "--wrap" in platformio_override.ini.
extern "C" void __real__Z19serializeConfigToFSv();
extern "C" void __wrap__Z19serializeConfigToFSv() {
  if (house_lights_remote.maySave()) __real__Z19serializeConfigToFSv();
}

REGISTER_USERMOD(house_lights_remote);
