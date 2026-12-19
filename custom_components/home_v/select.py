"""Select platform for Home V / Virtavo — which lens the picture shows."""

from __future__ import annotations

from typing import Any

from homeassistant.components.select import SelectEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN
from .coordinator import HomeVCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the lens select."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([HomeVLensSelect(coordinator, entry)])


class HomeVLensSelect(SelectEntity):
    """Choose the lens of a camera that switches between two lenses."""

    _attr_has_entity_name = True
    _attr_name = "Aktive Linse"
    _attr_icon = "mdi:camera-switch-outline"

    def __init__(self, coordinator: HomeVCoordinator, entry: ConfigEntry) -> None:
        self._coordinator = coordinator
        self._attr_unique_id = f"{coordinator.device_uuid}_active_lens"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, coordinator.device_uuid)},
            "name": f"Virtavo {coordinator.device_uuid}",
            "manufacturer": "Virtavo / Home V",
            "model": "ipc365 Camera",
        }
        self._unsub: Any = None

    async def async_added_to_hass(self) -> None:
        self._unsub = self._coordinator.register_update_callback(self._handle_update)

    async def async_will_remove_from_hass(self) -> None:
        if self._unsub:
            self._unsub()

    @callback
    def _handle_update(self) -> None:
        self.async_write_ha_state()

    @property
    def available(self) -> bool:
        """Only usable once the lens search found the switch requests."""
        return self._coordinator.available and len(self._coordinator.lens_options) >= 2

    @property
    def options(self) -> list[str]:
        return [f"Linse {i + 1}" for i in (self._coordinator.lens_options or [0, 1])]

    @property
    def current_option(self) -> str | None:
        return f"Linse {self._coordinator.active_lens + 1}"

    async def async_select_option(self, option: str) -> None:
        lens = int(option.split()[-1]) - 1
        await self.hass.async_add_executor_job(self._coordinator.set_active_lens, lens)
