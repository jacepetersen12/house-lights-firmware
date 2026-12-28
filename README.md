# House Lights firmware

[WLED](https://github.com/wled/WLED) 16.1.0 for the original ESP32, with three add-ons for the House Lights app. Not made by the WLED project.

This is the source of `HouseLights-6.bin`, the file the app offers for light controllers. It's all in here, except for WLED itself and the toolkit,
which the steps below download.

- `house-lights-remote/`: the add-on (a WLED "usermod").
  - `house_lights_remote.cpp`: using the lights over the internet, with `small_tls.c`, which keeps the secure connection small.
  - `house_lights_buttons.cpp`: a WiZ remote on the wall.
  - `house_lights_resume.cpp`: after a power cut, the lights go back to what they were showing.
- `platformio_override.ini`: how it's built, and which of WLED's features are left out to make room.
- `wled-v16.1.0.patch`: the changes to WLED itself.

## Building it

Needs [PlatformIO](https://platformio.org/install/cli), which downloads the ESP32 toolkit.

1. Get WLED at tag `v16.1.0`.
2. Copy `house-lights-remote` to `usermods/house_lights_remote`, and `platformio_override.ini` next to WLED's `platformio.ini`.
3. In WLED's folder: `git apply wled-v16.1.0.patch`.
4. `pio run -e house_lights`. The result is in `build_output/release`.

If it stops with `No module named 'intelhex'`: `python -m pip install intelhex`, with PlatformIO's own Python.

## Installing it

Only for an original ESP32 (not S2, S3, C3 or ESP8266) with 4 MB or more, on WLED 0.15.3 up to 16.1. **First save a backup** of the presets and the configuration: Config → Security & Updates.

Then use the manual update on the same page, with "Ignore firmware validation" ticked. WLED asks for that because this build has another name than its own, and the tick
also turns off its check for the wrong chip or version, so look at those first.

**Going back to standard WLED erases everything on the controller.** WLED also goes back by itself if a new version keeps crashing.

## License

European Union Public Licence, version 1.2 or later: `LICENSE`. Whose work is in it: `NOTICE.md`. It comes without any warranty.
