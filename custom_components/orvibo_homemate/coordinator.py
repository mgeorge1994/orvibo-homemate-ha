"""Cloud polling coordinator for ORVIBO HomeMate access logs."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import (
    CONF_HOST,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_SCAN_INTERVAL,
    CONF_USERNAME,
    DEFAULT_SCAN_INTERVAL,
    EVENT_ACCESS,
    LOCK_DEVICE_TYPES,
)
from .homemate import (
    AccessRecord,
    Device,
    HomeMateClient,
    HomeMateError,
    build_ssl_context,
    decode_lock_status,
)

_LOGGER = logging.getLogger(__name__)

MAX_KEEP = 50  # recent records to retain per lock

# After a cloud push about the lock, fetch at these offsets (seconds). The push
# can arrive a moment before the record is stored, so two quick follow-ups make
# sure the event reaches HA within ~3 s without waiting for the next poll.
PUSH_FETCH_AT = (0.0, 1.0, 3.0)
# Reconnect delays after the socket drops (pushes only arrive while connected).
RECONNECT_BACKOFF = (2, 5, 15, 30, 60)


def _is_lock(device: Device) -> bool:
    if device.device_type in LOCK_DEVICE_TYPES:
        return True
    name = (device.name or "").lower()
    model = (device.model or "").lower()
    return "lock" in name or "lock" in model or "s2" in name


class HomeMateCoordinator(DataUpdateCoordinator[dict[str, dict]]):
    """Owns the ORVIBO cloud session and polls each lock's access records."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        interval = entry.options.get(CONF_SCAN_INTERVAL) or DEFAULT_SCAN_INTERVAL
        super().__init__(
            hass,
            _LOGGER,
            name="orvibo_homemate",
            update_interval=timedelta(seconds=interval),
        )
        self.entry = entry
        self.client: HomeMateClient | None = None
        self.locks: dict[str, Device] = {}
        self._seen_seq: dict[str, int] = {}     # device_id -> highest sequence seen
        self._records: dict[str, list[AccessRecord]] = {}
        self._primed = False
        self._lock_listeners: list[Callable[[Device], None]] = []
        # Serialises fetches (poll + push) so a record is never fired twice.
        self._update_lock = asyncio.Lock()
        self._push_task: asyncio.Task | None = None
        self._push_again = False
        self._reconnect_task: asyncio.Task | None = None
        self._stopping = False

    # -- entity wiring -------------------------------------------------
    def register_lock_listener(self, cb: Callable[[Device], None]) -> None:
        """Platforms call this; cb(lock) runs for existing and future locks."""
        self._lock_listeners.append(cb)
        for lock in self.locks.values():
            cb(lock)

    def _add_lock(self, device: Device) -> None:
        if device.device_id in self.locks:
            return
        self.locks[device.device_id] = device
        for cb in list(self._lock_listeners):
            cb(device)

    # -- setup ---------------------------------------------------------
    async def async_setup(self) -> None:
        # Build the TLS context off the event loop (load_cert_chain blocks).
        ctx = await self.hass.async_add_executor_job(build_ssl_context, False)
        self.client = HomeMateClient(
            self.entry.data[CONF_USERNAME],
            self.entry.data[CONF_PASSWORD],
            host=self.entry.data.get(CONF_HOST),
            port=self.entry.data.get(CONF_PORT),
            ssl_context=ctx,
        )
        self.client.add_status_listener(self._on_push)
        self.client.add_disconnect_listener(self._on_disconnect)
        await self.client.connect()
        for dev in await self.client.get_devices():
            _LOGGER.info("ORVIBO device: name=%r type=%s model=%s id=%s",
                         dev.name, dev.device_type, dev.model, dev.device_id)
            if _is_lock(dev):
                self._add_lock(dev)
        if not self.locks:
            _LOGGER.warning("No ORVIBO lock found in the account")

    async def _async_update_data(self) -> dict[str, dict]:
        async with self._update_lock:
            return await self._fetch()

    async def _fetch(self) -> dict[str, dict]:
        assert self.client is not None
        try:
            if not self.client.connected:
                await self.client.connect()
                if not self.locks:
                    for dev in await self.client.get_devices():
                        if _is_lock(dev):
                            self._add_lock(dev)
            data: dict[str, dict] = {}
            # Last-reported lock state (handle / deadbolt / door) from the sync.
            try:
                statuses = await self.client.get_device_status()
            except HomeMateError as err:
                _LOGGER.debug("deviceStatus sync failed: %s", err)
                statuses = {}
            for device_id, lock in self.locks.items():
                records = await self.client.get_records(lock.uid, device_id)
                records.sort(key=lambda r: r.sequence)  # oldest -> newest

                prev = self._seen_seq.get(device_id, 0)
                new_records = [r for r in records if r.sequence > prev]
                if records:
                    self._seen_seq[device_id] = max(prev, max(r.sequence for r in records))

                # Keep a rolling recent list (newest first).
                merged = {r.sequence: r for r in self._records.get(device_id, [])}
                merged.update({r.sequence: r for r in records})
                recent = sorted(merged.values(), key=lambda r: r.sequence,
                                reverse=True)[:MAX_KEEP]
                self._records[device_id] = recent

                # Fire bus events for genuinely new records, but not on the
                # first poll (that would replay history on every restart).
                if self._primed:
                    for r in new_records:
                        self._fire_event(lock, r)

                latest = recent[0] if recent else None
                data[device_id] = {
                    "device": lock,
                    "latest": latest,
                    "latest_unlock": next((r for r in recent if r.type == 0), None),
                    "latest_alarm": next((r for r in recent if r.type != 0), None),
                    "new": new_records,
                    "recent": recent,
                    "battery_volts": latest.battery_volts if latest else None,
                    # Keep the last known status if this sync failed.
                    "status": statuses.get(device_id)
                    or (self.data or {}).get(device_id, {}).get("status"),
                }
                st = data[device_id]["status"]
                if st and st.get("battery_volts"):
                    data[device_id]["battery_volts"] = st["battery_volts"]
            self._primed = True
            return data
        except HomeMateError as err:
            raise UpdateFailed(str(err)) from err

    # -- cloud push ----------------------------------------------------
    def _lock_for(self, payload: dict) -> Device | None:
        did = payload.get("deviceId")
        if did in self.locks:
            return self.locks[did]
        uid = payload.get("uid")
        return next((l for l in self.locks.values() if uid and l.uid == uid), None)

    @callback
    def _on_push(self, payload: dict) -> None:
        """Unsolicited frame from the cloud (the lock reported something)."""
        lock = self._lock_for(payload)
        _LOGGER.debug("ORVIBO push (cmd=%s, lock=%s): %s", payload.get("cmd"),
                      lock.name if lock else None, payload)
        if lock is None or not self._primed or self._stopping:
            return
        # If the push carries the status row itself, show it right away.
        if "value2" in payload and self.data and lock.device_id in self.data:
            status = decode_lock_status(payload)
            if status["state"] != "unknown":
                data = {k: {**v, "new": []} for k, v in self.data.items()}
                data[lock.device_id]["status"] = status
                self.async_set_updated_data(data)
        if self._push_task and not self._push_task.done():
            self._push_again = True  # run the fetch cycle once more after this one
            return
        self._push_task = self.hass.async_create_background_task(
            self._push_fetch(), "orvibo_homemate push fetch")

    async def _push_fetch(self) -> None:
        while True:
            self._push_again = False
            elapsed = 0.0
            for at in PUSH_FETCH_AT:
                await asyncio.sleep(at - elapsed)
                elapsed = at
                if self._stopping:
                    return
                await self.async_refresh()
            if not self._push_again:
                return

    # -- reconnect -----------------------------------------------------
    @callback
    def _on_disconnect(self) -> None:
        if self._stopping:
            return
        _LOGGER.debug("ORVIBO connection lost; reconnecting")
        if self._reconnect_task is None or self._reconnect_task.done():
            self._reconnect_task = self.hass.async_create_background_task(
                self._reconnect(), "orvibo_homemate reconnect")

    async def _reconnect(self) -> None:
        attempt = 0
        while not self._stopping:
            await asyncio.sleep(RECONNECT_BACKOFF[min(attempt, len(RECONNECT_BACKOFF) - 1)])
            attempt += 1
            if self._stopping:
                return
            await self.async_refresh()  # _fetch() reconnects when needed
            if self.client is not None and self.client.connected:
                _LOGGER.debug("ORVIBO reconnected after %d attempt(s)", attempt)
                return

    def _fire_event(self, lock: Device, r: AccessRecord) -> None:
        self.hass.bus.async_fire(EVENT_ACCESS, {
            "device_id": lock.device_id,
            "device_name": lock.name,
            "time": r.event_time,   # server time; the lock's clock runs ~30 min fast
            "lock_time": r.time,
            "type": r.type,
            "type_text": r.type_text,
            "person": r.person,
            "method": r.method,
            "method_code": r.method_code,
            "text": r.text,
            "sequence": r.sequence,
            "battery_volts": r.battery_volts,
        })

    async def async_shutdown(self) -> None:
        self._stopping = True
        for task in (self._push_task, self._reconnect_task):
            if task and not task.done():
                task.cancel()
        await super().async_shutdown()
        if self.client is not None:
            await self.client.close()
