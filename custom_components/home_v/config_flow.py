"""Config flow for Home V / Virtavo integration."""

from __future__ import annotations

import hashlib
import logging
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.core import HomeAssistant

from .const import (
    CONF_ACCOUNT,
    CONF_DEVICE_ID,
    CONF_DEVICE_UUID,
    CONF_MOTION_TIMEOUT,
    CONF_PASSWORD,
    CONF_SESSION_TOKEN,
    DEFAULT_MOTION_TIMEOUT,
    DOMAIN,
)
from .protocol import HomeVProtocol

_LOGGER = logging.getLogger(__name__)

STEP_USER_DATA_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_ACCOUNT): str,
        vol.Required(CONF_PASSWORD): str,
        vol.Optional(CONF_SESSION_TOKEN, default=""): str,
    }
)


class HomeVConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Home V / Virtavo."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the config flow."""
        self._account: str = ""
        self._password: str = ""
        self._password_md5: str = ""
        self._session_token: str = ""
        self._devices: list[dict] = []

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 1: Collect account credentials."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._account = user_input[CONF_ACCOUNT].strip()
            self._password = user_input[CONF_PASSWORD]
            self._password_md5 = hashlib.md5(
                self._password.encode()
            ).hexdigest()
            self._session_token = user_input.get(CONF_SESSION_TOKEN, "").strip()

            # Login and discover devices
            protocol = HomeVProtocol(
                account=self._account,
                password=self._password,
            )

            try:
                devices = await self.hass.async_add_executor_job(
                    protocol.discover_devices
                )
            except PermissionError:
                errors["base"] = "invalid_auth"
            except (ConnectionError, OSError):
                errors["base"] = "cannot_connect"
            except Exception:
                _LOGGER.exception("Unexpected exception during device discovery")
                errors["base"] = "unknown"
            else:
                if not devices:
                    errors["base"] = "no_devices"
                else:
                    self._devices = devices
                    return await self.async_step_select_camera()

        return self.async_show_form(
            step_id="user", data_schema=STEP_USER_DATA_SCHEMA, errors=errors
        )

    async def async_step_select_camera(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2: Select a camera from discovered devices."""
        errors: dict[str, str] = {}

        if user_input is not None:
            selected = user_input["camera"]

            # Find the selected device
            device = None
            for dev in self._devices:
                if str(dev["device_id"]) == selected:
                    device = dev
                    break

            if device is None:
                errors["base"] = "unknown"
            else:
                device_uuid = device["uuid"].upper()

                # Prevent duplicate entries for the same camera
                await self.async_set_unique_id(device_uuid)
                self._abort_if_unique_id_configured()

                data = {
                    CONF_ACCOUNT: self._account,
                    CONF_PASSWORD: self._password_md5,
                    CONF_DEVICE_UUID: device_uuid,
                    CONF_DEVICE_ID: device["device_id"],
                    CONF_MOTION_TIMEOUT: DEFAULT_MOTION_TIMEOUT,
                }
                if self._session_token:
                    data[CONF_SESSION_TOKEN] = self._session_token

                return self.async_create_entry(
                    title=f"Virtavo {device.get('name', device_uuid)}",
                    data=data,
                )

        # Build selection list: label = "name (uuid)" or "uuid"
        camera_options = {
            str(dev["device_id"]): (
                f"{dev['name']} ({dev['uuid']})"
                if dev.get("name") and dev["name"] != dev["uuid"]
                else dev["uuid"]
            )
            for dev in self._devices
        }

        schema = vol.Schema(
            {
                vol.Required("camera"): vol.In(camera_options),
            }
        )

        return self.async_show_form(
            step_id="select_camera", data_schema=schema, errors=errors
        )


class CannotConnect(Exception):
    """Error to indicate we cannot connect."""


class InvalidAuth(Exception):
    """Error to indicate there is invalid auth."""
