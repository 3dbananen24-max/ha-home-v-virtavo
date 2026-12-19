"""Camera platform for Home V / Virtavo integration."""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from typing import Any

from homeassistant.components.camera import Camera, CameraEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import CONF_DEVICE_UUID, DOMAIN
from .coordinator import HomeVCoordinator

_LOGGER = logging.getLogger(__name__)


def _get_stream_host() -> str:
    """Return a hostname/IP reachable from other containers.

    Uses socket.gethostname() which, in Docker, returns the container hostname
    (resolvable via Docker DNS from other containers on the same network).
    On bare-metal installs it returns the machine hostname (usually LAN-resolvable).
    """
    return socket.gethostname()


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Home V camera from a config entry."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    # Lens 2 is only available once a dual-lens camera was detected
    async_add_entities([HomeVCamera(coordinator, entry, 0), HomeVCamera(coordinator, entry, 1)])


class HomeVCamera(Camera):
    """Representation of a Virtavo / Home V camera."""

    _attr_has_entity_name = True
    _attr_name = "Camera"
    _attr_supported_features = CameraEntityFeature.STREAM

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry, lens: int = 0) -> None:
        """Initialize the camera (lens 0 = main lens, lens 1 = second lens)."""
        super().__init__()
        self._coordinator = coordinator
        self._entry = entry
        self._lens = lens
        if lens == 0:
            self._attr_unique_id = f"{coordinator.device_uuid}_camera"
        else:
            self._attr_unique_id = f"{coordinator.device_uuid}_camera_lens{lens + 1}"
            self._attr_name = f"Linse {lens + 1}"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, coordinator.device_uuid)},
            "name": f"Virtavo {coordinator.device_uuid}",
            "manufacturer": "Virtavo / Home V",
            "model": "ipc365 Camera",
        }
        self._unsub_update: Any = None
        self._last_grab: float = 0.0
        self._last_grab_image: bytes | None = None

    async def async_added_to_hass(self) -> None:
        """Register update callback when entity is added."""
        self._unsub_update = self._coordinator.register_update_callback(
            self._handle_coordinator_update
        )

    async def async_will_remove_from_hass(self) -> None:
        """Unregister callback when entity is removed."""
        if self._unsub_update:
            self._unsub_update()

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self.async_write_ha_state()

    @property
    def available(self) -> bool:
        """Return True if the camera is available."""
        if self._lens > 0 and not self._coordinator.dual_lens:
            return False
        return self._coordinator.available

    @property
    def is_streaming(self) -> bool:
        """Return True if the camera is actively streaming."""
        return self._coordinator.camera_awake

    async def stream_source(self) -> str | None:
        """Return MPEG-TS stream URL for HA stream / Frigate."""
        port = self._coordinator.lens_stream_port(self._lens)
        if not port:
            return None
        # Use hostname so Docker DNS resolves it from other containers
        host = _get_stream_host()
        return f"tcp://{host}:{port}"

    @property
    def motion_detection_enabled(self) -> bool:
        """Return True — motion detection is always enabled."""
        return True

    async def async_camera_image(
        self, width: int | None = None, height: int | None = None
    ) -> bytes | None:
        """Return the latest camera image (JPEG snapshot).

        Falls back to grabbing a frame from the local MPEG-TS stream
        (always H264 from our own muxer) when no snapshot is available.
        """
        image = self._coordinator.lens_image(self._lens)
        if image:
            return image
        now = time.monotonic()
        if self._last_grab and now - self._last_grab < 5 and self._last_grab_image:
            return self._last_grab_image
        port = self._coordinator.lens_stream_port(self._lens)
        if not port:
            return None
        self._last_grab = now
        try:
            proc = await asyncio.create_subprocess_exec(
                "ffmpeg", "-hide_banner", "-loglevel", "error",
                "-i", f"tcp://127.0.0.1:{port}",
                "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg",
                "-q:v", "5", "pipe:1",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                out, err = await asyncio.wait_for(proc.communicate(), timeout=15)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                _LOGGER.debug("Snapshot from stream (lens %d) timed out", self._lens + 1)
                return self._last_grab_image
            if out:
                self._last_grab_image = out
                return out
            _LOGGER.warning("Snapshot from stream failed: %s", err.decode(errors="ignore")[-300:])
        except Exception as e:  # noqa: BLE001
            _LOGGER.warning("Snapshot from stream error: %s", e)
        return self._last_grab_image

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return extra state attributes."""
        attrs: dict[str, Any] = {}
        if self._coordinator.motion_type:
            attrs["motion_type"] = self._coordinator.motion_type
        if self._coordinator.device_id:
            attrs["device_id"] = self._coordinator.device_id
        attrs["lens"] = self._lens + 1
        attrs["dual_lens"] = self._coordinator.dual_lens
        return attrs
