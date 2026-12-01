"""The ORVIBO HomeMate integration."""
from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant, ServiceCall
from homeassistant.exceptions import HomeAssistantError
import voluptuous as vol

from .const import (
    ATTR_LOCK_ID,
    ATTR_WAIT,
    DEFAULT_UNLOCK_WAIT,
    DOMAIN,
    MAX_UNLOCK_WAIT,
    SERVICE_UNLOCK,
)
from .coordinator import HomeMateCoordinator
from .homemate import STATUS_DEVICE_OFFLINE, HomeMateControlError, HomeMateError

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.EVENT]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up ORVIBO HomeMate from a config entry."""
    coordinator = HomeMateCoordinator(hass, entry)
    try:
        await coordinator.async_setup()
    except Exception as err:  # noqa: BLE001
        _LOGGER.error("Failed to connect to ORVIBO HomeMate: %s", err)
        raise

    await coordinator.async_config_entry_first_refresh()

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    _register_services(hass)
    return True


UNLOCK_SCHEMA = vol.Schema({
    vol.Optional(ATTR_LOCK_ID): str,
    vol.Optional(ATTR_WAIT, default=DEFAULT_UNLOCK_WAIT): vol.All(
        vol.Coerce(int), vol.Range(min=0, max=MAX_UNLOCK_WAIT)),
})


def _register_services(hass: HomeAssistant) -> None:
    if hass.services.has_service(DOMAIN, SERVICE_UNLOCK):
        return

    async def _unlock(call: ServiceCall) -> None:
        lock_id = call.data.get(ATTR_LOCK_ID)
        coordinators: list[HomeMateCoordinator] = list(hass.data.get(DOMAIN, {}).values())
        if lock_id:
            coordinators = [c for c in coordinators
                            if lock_id in c.locks
                            or any(lock_id in (l.uid, l.name) for l in c.locks.values())]
        if len(coordinators) != 1:
            raise HomeAssistantError(
                "Specify lock_id: no ORVIBO lock matched, or more than one did")
        wait = call.data.get(ATTR_WAIT, DEFAULT_UNLOCK_WAIT)
        try:
            await coordinators[0].async_unlock(lock_id, wait)
        except HomeMateControlError as err:
            if err.status == STATUS_DEVICE_OFFLINE:
                raise HomeAssistantError(
                    f"The lock stayed asleep for {wait} s. Touch the keypad to wake it, "
                    "then press Unlock again.") from err
            raise HomeAssistantError(f"ORVIBO unlock failed: {err}") from err
        except HomeMateError as err:
            raise HomeAssistantError(f"ORVIBO unlock failed: {err}") from err

    hass.services.async_register(DOMAIN, SERVICE_UNLOCK, _unlock, schema=UNLOCK_SCHEMA)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        coordinator: HomeMateCoordinator = hass.data[DOMAIN].pop(entry.entry_id)
        await coordinator.async_shutdown()
        if not hass.data[DOMAIN]:
            hass.services.async_remove(DOMAIN, SERVICE_UNLOCK)
    return unload_ok
