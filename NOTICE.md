# Whose work this is

The add-ons in `house-lights-remote/` and the patch were written for the House Lights app. Together with WLED they're under the European Union Public
Licence, version 1.2 or later: `LICENSE`.

What goes into the built firmware, each with its full license where the build downloads it from:

| Part | By | License |
|---|---|---|
| [WLED](https://github.com/wled/WLED) 16.1.0, commit 3104d5c | Christian Schwinne and the WLED contributors | EUPL 1.2 or later |
| Effects' particle system, in WLED | Damian Schneider (DedeHai) | EUPL 1.2 or later |
| `fastled_slim`, in WLED, from [FastLED](https://github.com/FastLED/FastLED) | the FastLED contributors, changed by Damian Schneider | MIT |
| [ArduinoJson](https://arduinojson.org), in WLED | Benoît Blanchon | MIT |
| Toki, in WLED | Christian Schwinne | MIT |
| Time, in WLED | Michael Margolis | LGPL 2.1 or later |
| Timezone, in WLED | Jack Christensen | CC BY-SA 3.0 |
| E1.31 input, in WLED | Shelby Merrick, Daniel Kulp and others | see its files in WLED |
| [NeoPixelBus](https://github.com/Makuna/NeoPixelBus) | Michael C. Miller | LGPL 3 |
| [ESPAsyncWebServer](https://github.com/Aircoookie/ESPAsyncWebServer), WLED's copy | Hristo Gochkov and others | LGPL 3 |
| [AsyncTCP](https://github.com/ESP32Async/AsyncTCP) | Hristo Gochkov and others | LGPL 3 |
| [esp-mdns-fix](https://github.com/willmmiles/esp-mdns-fix) | Espressif, changed by Will Miles | Apache 2.0 |
| [Arduino for the ESP32](https://github.com/espressif/arduino-esp32) | Espressif and others | LGPL 2.1 or later |
| [ESP-IDF](https://github.com/espressif/esp-idf), with [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) and FreeRTOS | Espressif, the Mbed TLS contributors, Amazon | Apache 2.0; MIT for FreeRTOS |

`amazon_roots.h` holds two of [Amazon's public root certificates](https://www.amazontrust.com/repository/).

WLED's palettes and their credits are the ones in WLED's own downloads: see `palettes.cpp` in WLED.
