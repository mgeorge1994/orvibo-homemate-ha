"""Cloud polling coordinator for ORVIBO HomeMate access logs."""
from __future__ import annotations

import asyncio
import json
import logging
import re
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
    DEFAULT_UNLOCK_WAIT,
    UNLOCK_RETRY_EVERY,
    EVENT_ACCESS,
    EVENT_NOTIFICATION,
    EVENT_STATUS_CHANGE,
    LOCK_DEVICE_TYPES,
)
from .homemate import (
    AccessRecord,
    Device,
    HomeMateClient,
    HomeMateControlError,
    HomeMateError,
    STATUS_DEVICE_OFFLINE,
    build_ssl_context,
    decode_lock_status,
    status_changes,
)

_LOGGER = logging.getLogger(__name__)

MAX_KEEP = 50  # recent records to retain per lock

# After a push announcing a new record, fetch at these offsets (seconds) until
# the record shows up. The push can arrive a moment before the record is
# queryable (seen: up to ~3 s), so retry densely, then stop at the first hit.
PUSH_FETCH_AT = (0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 5.0)

# Push commands seen from the cloud (2026-11-30, S2 lock):
#   42  status report: value1..4 (value2 = lock state bits, value4 = battery %
#       or 255 = not reported); with "payload" it also announces a new record
#   82  notification ("George uses fingerprint to unlock the door."); the lock
#       ids are inside the JSON string "data"
#   53  device online, 113  "update deviceStatus" / "push device on line" hint
PUSH_STATUS = 42
PUSH_NOTIFICATION = 82
PUSH_ONLINE = 53

# "12:03 Smart Lock S2(Living room):George  uses fingerprint to unlock the door."
_UNLOCK_TEXT = re.compile(r":\s*(?P<person>[^:]+?)\s+uses\s+(?P<method>.+?)\s+to unlock the door",
                          re.IGNORECASE)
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
        self._seen_messages: list[str] = []  # recent cmd-82 message ids (dedupe)
        # device_id -> events set when the lock reports in (a waiting unlock retries)
        self._wake_events: dict[str, list[asyncio.Event]] = {}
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
                    "status": self._newest_status(
                        (self.data or {}).get(device_id, {}).get("status"),
                        statuses.get(device_id)),
                    "changes": [],
                }
                # Changes the push did not deliver (e.g. while disconnected).
                data[device_id]["changes"] = self._status_changed(
                    lock, (self.data or {}).get(device_id, {}).get("status"),
                    data[device_id]["status"])
                st = data[device_id]["status"]
                if st and st.get("battery_volts"):
                    data[device_id]["battery_volts"] = st["battery_volts"]
            self._primed = True
            return data
        except HomeMateError as err:
            raise UpdateFailed(str(err)) from err

    # -- cloud push ----------------------------------------------------
    def _lock_for(self, payload: dict) -> Device | None:
        ids = dict(payload)
        if isinstance(payload.get("data"), str):  # cmd 82 nests the ids in JSON
            try:
                inner = json.loads(payload["data"])
                if isinstance(inner, dict):
                    ids = {**inner, **{k: v for k, v in payload.items() if k not in inner}}
            except ValueError:
                pass
        did = ids.get("deviceId")
        if did in self.locks:
            return self.locks[did]
        uid = ids.get("uid")
        return next((l for l in self.locks.values() if uid and l.uid == uid), None)

    @staticmethod
    def _newest_status(cur: dict | None, synced: dict | None) -> dict | None:
        """The synced status, unless a push already delivered a newer one."""
        if not synced:
            return cur  # sync failed: keep the last known status
        if cur and (cur.get("updated") or 0) > (synced.get("updated") or 0):
            return cur
        if cur:
            # value4 = 255 in the sync too: keep the last good battery values
            for key in ("battery_percent", "battery_volts"):
                if synced.get(key) is None:
                    synced = {**synced, key: cur.get(key)}
        return synced

    def _status_changed(self, lock: Device, prev: dict | None, cur: dict | None) -> list[str]:
        """Fire EVENT_STATUS_CHANGE for each change and return their names."""
        if not self._primed:
            return []
        changes = status_changes(prev, cur)
        for change in changes:
            self.hass.bus.async_fire(EVENT_STATUS_CHANGE, {
                "device_id": lock.device_id,
                "device_name": lock.name,
                "change": change,
                "state": cur.get("state"),
                "previous_state": prev.get("state"),
                "time": cur.get("updated"),
            })
        return changes

    def _apply_pushed_status(self, lock: Device, payload: dict) -> None:
        """Show the status carried in a cmd-42 push right away."""
        if not self.data or lock.device_id not in self.data:
            return
        status = decode_lock_status(payload)
        if status["state"] == "unknown":
            return
        prev = self.data[lock.device_id].get("status") or {}
        # Pushes often carry value4 = 255 (battery not reported): keep the last
        # good battery values instead of turning the sensors unknown.
        for key in ("battery_percent", "battery_volts", "updated"):
            if status.get(key) is None:
                status[key] = prev.get(key)
        data = {k: {**v, "new": [], "changes": []} for k, v in self.data.items()}
        data[lock.device_id]["status"] = status
        data[lock.device_id]["changes"] = self._status_changed(lock, prev, status)
        self.async_set_updated_data(data)

    @callback
    def _on_push(self, payload: dict) -> None:
        """Unsolicited frame from the cloud (the lock reported something)."""
        lock = self._lock_for(payload)
        _LOGGER.debug("ORVIBO push (cmd=%s, lock=%s): %s", payload.get("cmd"),
                      lock.name if lock else None, payload)
        if lock is None or self._stopping:
            return
        cmd = payload.get("cmd")
        # The lock is awake (online / status / notification): wake waiting unlocks.
        if cmd in (PUSH_ONLINE, PUSH_STATUS, PUSH_NOTIFICATION) and (
                cmd != PUSH_ONLINE or payload.get("online") in (1, "1", True)):
            for ev in self._wake_events.get(lock.device_id, []):
                ev.set()
        if not self._primed:
            return
        if cmd == PUSH_STATUS and "value2" in payload:
            self._apply_pushed_status(lock, payload)
        if cmd == PUSH_NOTIFICATION:
            self._fire_notification(lock, payload)
        # Only pushes that announce a new record need a fetch; status-only and
        # online/hint frames are fully handled above.
        if not (cmd == PUSH_NOTIFICATION or (cmd == PUSH_STATUS and payload.get("payload"))):
            return
        if self._push_task and not self._push_task.done():
            self._push_again = True  # run the fetch cycle once more after this one
            return
        self._push_task = self.hass.async_create_background_task(
            self._push_fetch(), "orvibo_homemate push fetch")

    def _fire_notification(self, lock: Device, payload: dict) -> None:
        """Fire EVENT_NOTIFICATION for a cmd-82 push (instant, no fetch)."""
        msg_id = payload.get("messageId")
        if msg_id:
            if msg_id in self._seen_messages:
                return
            self._seen_messages = (self._seen_messages + [msg_id])[-50:]
        text = " ".join(str(payload.get("text") or "").split())
        match = _UNLOCK_TEXT.search(text)
        try:
            inner = json.loads(payload.get("data") or "{}")
        except ValueError:
            inner = {}
        self.hass.bus.async_fire(EVENT_NOTIFICATION, {
            "device_id": lock.device_id,
            "device_name": lock.name,
            "unlock": match is not None,
            "person": match.group("person").strip() if match else "",
            "method": match.group("method").strip().lower() if match else "",
            "text": text,
            "time": inner.get("time") if isinstance(inner, dict) else None,
            "is_alarm": bool(inner.get("isAlarm")) if isinstance(inner, dict) else False,
            "message_id": msg_id,
        })

    async def _push_fetch(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            self._push_again = False
            seen_before = dict(self._seen_seq)
            start = loop.time()
            for at in PUSH_FETCH_AT:
                # Absolute schedule, so slow fetches don't push later tries back.
                await asyncio.sleep(max(0.0, start + at - loop.time()))
                if self._stopping:
                    return
                await self.async_refresh()
                if self._seen_seq != seen_before:
                    break  # the announced record arrived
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

    # -- control -------------------------------------------------------
    async def async_unlock(self, lock_id: str | None = None,
                           wait: float = DEFAULT_UNLOCK_WAIT) -> dict:
        """Remote-unlock a lock (the only one when lock_id is not given).

        A sleeping lock is rejected with STATUS_DEVICE_OFFLINE. Then keep the
        request open for ``wait`` seconds and send it again as soon as the lock
        reports in (someone touches the keypad), or every UNLOCK_RETRY_EVERY s.
        """
        assert self.client is not None
        if lock_id:
            lock = self.locks.get(lock_id) or next(
                (l for l in self.locks.values() if lock_id in (l.uid, l.name)), None)
        elif len(self.locks) == 1:
            lock = next(iter(self.locks.values()))
        else:
            lock = None
        if lock is None:
            raise HomeMateError(f"lock not found: {lock_id!r} (known: {list(self.locks)})")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, wait)
        _LOGGER.info("ORVIBO remote unlock requested for %s (wait up to %ss)", lock.name, wait)
        attempt = 0
        while True:
            attempt += 1
            # Register before sending, so a wake-up push right after the
            # rejection is not missed.
            ev = asyncio.Event()
            self._wake_events.setdefault(lock.device_id, []).append(ev)
            try:
                if not self.client.connected:
                    async with self._update_lock:
                        if not self.client.connected:
                            await self.client.connect()
                try:
                    resp = await self.client.unlock(lock.uid, lock.device_id)
                except HomeMateControlError as err:
                    remaining = deadline - loop.time()
                    if err.status != STATUS_DEVICE_OFFLINE or remaining <= 0:
                        raise
                    _LOGGER.info("ORVIBO lock %s is asleep (attempt %d); waiting %.0fs more "
                                 "for it to wake", lock.name, attempt, remaining)
                    try:
                        await asyncio.wait_for(ev.wait(), min(remaining, UNLOCK_RETRY_EVERY))
                    except asyncio.TimeoutError:
                        pass
                    continue
            finally:
                evs = self._wake_events.get(lock.device_id, [])
                if ev in evs:
                    evs.remove(ev)
                if not evs:
                    self._wake_events.pop(lock.device_id, None)
            _LOGGER.info("ORVIBO remote unlock accepted for %s (attempt %d): %s",
                         lock.name, attempt, resp)
            return resp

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
