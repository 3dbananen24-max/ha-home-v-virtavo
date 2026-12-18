"""Switch platform for Home V / Virtavo — motion wake control."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity

from .const import DOMAIN
from .coordinator import HomeVCoordinator

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Home V switches from a config entry."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([
        HomeVMotionWakeSwitch(coordinator, entry),
        HomeVAlwaysOnSwitch(coordinator, entry),
    ])


class HomeVMotionWakeSwitch(SwitchEntity):
    """Switch to control whether motion detection wakes the camera."""

    _attr_has_entity_name = True
    _attr_name = "Wake on Motion"
    _attr_icon = "mdi:motion-sensor"

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        """Initialize the motion wake switch."""
        self._coordinator = coordinator
        self._entry = entry
        self._attr_unique_id = f"{coordinator.device_uuid}_motion_wake"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, coordinator.device_uuid)},
            "name": f"Virtavo {coordinator.device_uuid}",
            "manufacturer": "Virtavo / Home V",
            "model": "ipc365 Battery Camera",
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
        """Return True if the entity is available."""
        return self._coordinator.available

    @property
    def is_on(self) -> bool:
        """Return True if motion wake is enabled."""
        return self._coordinator.motion_wake_enabled

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Enable wake on motion."""
        self._coordinator.set_motion_wake_enabled(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Disable wake on motion."""
        self._coordinator.set_motion_wake_enabled(False)


class HomeVAlwaysOnSwitch(HomeVMotionWakeSwitch, RestoreEntity):
    """Switch for permanent streaming (cameras with power supply)."""

    _attr_name = "Dauerstream"
    _attr_icon = "mdi:video"

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        """Initialize the always-on switch."""
        super().__init__(coordinator, entry)
        self._attr_unique_id = f"{coordinator.device_uuid}_always_on"

    async def async_added_to_hass(self) -> None:
        """Restore the last state after a restart."""
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last is not None and last.state == "on":
            self._coordinator.set_always_on(True)

    @property
    def is_on(self) -> bool:
        """Return True if permanent streaming is enabled."""
        return self._coordinator.always_on

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Enable permanent streaming."""
        self._coordinator.set_always_on(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Disable permanent streaming."""
        self._coordinator.set_always_on(False)
