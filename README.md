# Home V / Virtavo — Home Assistant Integration

> Angepasste Version von [ajeanney/Ha-Home-V-Virtavo](https://github.com/ajeanney/Ha-Home-V-Virtavo) (MIT).
> Änderungen: Standbild funktioniert auch bei H.265-Kameras (aus mehreren Frames gebaut),
> neuer Schalter **Dauerstream** für Kameras mit Netzteil (Video läuft dauerhaft statt nur bei Bewegung),
> Fehler bei der Standbild-Umwandlung werden geloggt.
>
> **0.3.0:**
> - **Kameras mit Netzteil:** Bricht der Videostrom ab oder hängt er, verbindet sich die Integration selbst neu.
>   Vorher blieb sie mit „Dauerstream“ für immer auf „wach“, und es kam kein Bild mehr.
> - **Zwei Linsen:** Die Integration erkennt selbst, ob die Kamera zwei Linsen hat.
>   Linse 2 bekommt dann eine eigene Kamera-Entität „Linse 2“ mit eigenem Stream und Standbild.
>   Im Log steht dazu eine Zeile „Lens check …“.
> - **Linse 2 suchen:** Ein Knopf, der verschiedene Video-Anfragen an die Kamera ausprobiert, bis ein zweites Bild gleichzeitig kommt.
>   Was dabei herauskommt, steht als Benachrichtigung in Home Assistant. Eine gefundene Anfrage wird gespeichert.
> - **Kameras, die zwischen zwei Linsen umschalten:** Die Suche vergleicht nach jeder Anfrage das Bild.
>   So findet sie die Anfragen, die auf die andere Linse umschalten. Gewechselt wird dann mit der Auswahl **Aktive Linse**.
> - **H.264-Kameras:** Normale Bilder wurden für H.265-Schlüsselbilder gehalten.
>   Dadurch klappten Entschlüsselung und Standbild nicht. Das ist behoben.

[![hacs_badge](https://img.shields.io/badge/HACS-Custom-orange.svg)](https://github.com/hacs/integration)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Bring Virtavo / Home V (ipc365) battery-powered Wi-Fi cameras into Home Assistant, with a live stream that survives the camera sleeping, motion detection, and the battery and charging state.

These cameras are sold under various brand names and all use the ipc365 cloud platform with the CCDDEEFF binary protocol.

## Features

- **Live video stream** — MPEG-TS stream source compatible with Frigate, go2rtc, and HA's native stream component
- **Idle stream** — continuous still-frame output when the camera is asleep, so Frigate never loses the stream
- **Motion detection** — binary sensor triggered by camera PIR / AI alerts (person, car, animal)
- **Camera wake** — button entity to manually wake the camera on demand
- **Wake on motion** — switch to enable/disable automatic camera wake on motion events
- **Motion timeout** — number entity to control how long the camera stays awake after motion (10–600 s)
- **Battery level** — sensor with dynamic icon based on charge level
- **Charging state** — binary sensor for USB charging detection
- **Camera awake** — binary sensor showing whether the camera is currently streaming

## Requirements

- A Virtavo / Home V / ipc365-based camera with cloud account
- Home Assistant 2024.1+
- `ffmpeg` installed in your HA environment (included in HAOS and HA Docker images)
- `pycryptodome` (installed automatically)

## Installation

### HACS (recommended)

1. Open HACS in Home Assistant
2. Click the three-dot menu → **Custom repositories**
3. Add this repository URL with category **Integration**
4. Search for "Home V / Virtavo" and install
5. Restart Home Assistant

### Manual

1. Copy the `custom_components/home_v/` folder into your Home Assistant `config/custom_components/` directory
2. Restart Home Assistant

## Configuration

1. Go to **Settings → Devices & Services → Add Integration**
2. Search for **Home V / Virtavo**
3. Enter your ipc365 account credentials (e.g. `#virtavo#user@example.com`)
4. Select the camera to add
5. The integration will create all entities automatically

### Session token (optional)

If you want the integration to coexist with the phone app without disconnecting it, provide the session token from the app. Without it, the integration will create its own session and the phone app may get logged out.

## Entities

| Entity | Type | Description |
|---|---|---|
| Camera | `camera` | Live view + stream source |
| Motion | `binary_sensor` | Motion / PIR / AI detection |
| Camera Awake | `binary_sensor` | Whether the camera is actively streaming |
| Charging | `binary_sensor` | USB charging state |
| Battery | `sensor` | Battery percentage (0–100%) |
| Wake Camera | `button` | Manually wake the camera |
| Wake on Motion | `switch` | Enable/disable auto-wake on motion |
| Motion Timeout | `number` | Seconds the camera stays awake after motion |

## How It Works

The integration connects to the ipc365 cloud servers using the reverse-engineered CCDDEEFF binary protocol over TCP/UDP. Video frames (H264, encrypted with a custom DES variant) are received via a UDP relay, decrypted, and muxed into MPEG-TS with ffmpeg for consumption by HA's stream component or external tools like Frigate.

When the camera is asleep, an idle stream (still frame at 15 fps) is output so that downstream consumers (Frigate, go2rtc) maintain a valid connection and can immediately display live video when the camera wakes up.

## License

[MIT](LICENSE)
