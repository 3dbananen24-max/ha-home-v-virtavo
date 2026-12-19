"""Button platform for Home V / Virtavo — manual camera wake."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .coordinator import HomeVCoordinator

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Home V wake button from a config entry."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([HomeVWakeButton(coordinator, entry), HomeVSearchLens2Button(coordinator, entry)])


class HomeVWakeButton(ButtonEntity):
    """Button to manually wake the Virtavo camera."""

    _attr_has_entity_name = True
    _attr_name = "Wake Camera"
    _attr_icon = "mdi:cctv"

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        """Initialize the wake button."""
        self._coordinator = coordinator
        self._entry = entry
        self._attr_unique_id = f"{coordinator.device_uuid}_wake"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, coordinator.device_uuid)},
            "name": f"Virtavo {coordinator.device_uuid}",
            "manufacturer": "Virtavo / Home V",
            "model": "ipc365 Camera",
        }
        self._unsub_update: Any = None

    async def async_added_to_hass(self) -> None:
        """Register update callback when entity is added."""
        self._unsub_update = self._coordinator.register_update_callback(
            self._handle_update
        )

    async def async_will_remove_from_hass(self) -> None:
        """Unregister callback when entity is removed."""
        if self._unsub_update:
            self._unsub_update()

    @callback
    def _handle_update(self) -> None:
        """Handle coordinator state update."""
        self.async_write_ha_state()

    @property
    def available(self) -> bool:
        """Return True if the camera is available."""
        return self._coordinator.available

    async def async_press(self) -> None:
        """Handle the button press — wake the camera."""
        await self.hass.async_add_executor_job(self._coordinator.wake_camera)


class HomeVSearchLens2Button(HomeVWakeButton):
    """Button that tries video-request variants to find a second lens."""

    _attr_name = "Linse 2 suchen"
    _attr_icon = "mdi:camera-switch"

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        """Initialize the search button."""
        super().__init__(coordinator, entry)
        self._attr_unique_id = f"{coordinator.device_uuid}_search_lens2"

    async def async_press(self) -> None:
        """Start the lens-2 search."""
        await self.hass.async_add_executor_job(self._coordinator.search_lens2)
