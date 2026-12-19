"""The Home V / Virtavo camera integration."""

from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import DOMAIN
from .coordinator import HomeVCoordinator

_LOGGER = logging.getLogger(__name__)

PLATFORMS = ["camera", "binary_sensor", "button", "sensor", "number", "switch", "select"]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Home V / Virtavo from a config entry."""
    hass.data.setdefault(DOMAIN, {})

    coordinator = HomeVCoordinator(hass, dict(entry.data))
    hass.data[DOMAIN][entry.entry_id] = coordinator

    def _persist(values: dict) -> None:
        hass.config_entries.async_update_entry(entry, data={**entry.data, **values})

    coordinator.set_persist_callback(_persist)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    await coordinator.async_start()

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    coordinator: HomeVCoordinator = hass.data[DOMAIN][entry.entry_id]
    await coordinator.async_stop()

    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        hass.data[DOMAIN].pop(entry.entry_id)

    return unload_ok
