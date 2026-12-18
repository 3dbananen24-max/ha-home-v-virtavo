"""Number platform for Home V / Virtavo — motion timeout control."""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.number import NumberEntity, NumberMode
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import UnitOfTime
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
    """Set up Home V number entities from a config entry."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([HomeVMotionTimeoutNumber(coordinator, entry)])


class HomeVMotionTimeoutNumber(NumberEntity):
    """Number entity to control how long the camera stays awake after motion."""

    _attr_has_entity_name = True
    _attr_name = "Motion Timeout"
    _attr_icon = "mdi:timer-outline"
    _attr_native_min_value = 10
    _attr_native_max_value = 600
    _attr_native_step = 10
    _attr_native_unit_of_measurement = UnitOfTime.SECONDS
    _attr_mode = NumberMode.SLIDER

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        """Initialize the motion timeout number."""
        self._coordinator = coordinator
        self._entry = entry
        self._attr_unique_id = f"{coordinator.device_uuid}_motion_timeout"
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
    def native_value(self) -> float:
        """Return the current motion timeout value."""
        return float(self._coordinator.motion_timeout)

    async def async_set_native_value(self, value: float) -> None:
        """Set the motion timeout value."""
        self._coordinator.set_motion_timeout(int(value))
