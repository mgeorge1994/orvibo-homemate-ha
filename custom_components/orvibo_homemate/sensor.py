"""Sensors for ORVIBO HomeMate locks: last access event + battery."""
from __future__ import annotations

from datetime import datetime, timezone

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorStateClass,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import PERCENTAGE, UnitOfElectricPotential
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import HomeMateCoordinator
from .homemate import Device


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    coordinator: HomeMateCoordinator = hass.data[DOMAIN][entry.entry_id]

    def _add(lock: Device) -> None:
        async_add_entities([
            LastAccessSensor(coordinator, lock),
            LockBatterySensor(coordinator, lock),
            LockStatusSensor(coordinator, lock),
            LockBatteryPercentSensor(coordinator, lock),
        ])

    # Create entities for discovered locks (and any found later).
    coordinator.register_lock_listener(_add)


def _device_info(lock: Device) -> DeviceInfo:
    return DeviceInfo(
        identifiers={(DOMAIN, lock.device_id)},
        name=lock.name or "ORVIBO Lock",
        manufacturer="ORVIBO",
        model=lock.model or "S2",
    )


class _Base(CoordinatorEntity[HomeMateCoordinator], SensorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator: HomeMateCoordinator, lock: Device) -> None:
        super().__init__(coordinator)
        self._lock = lock
        self._attr_device_info = _device_info(lock)

    @property
    def _entry(self) -> dict:
        return (self.coordinator.data or {}).get(self._lock.device_id, {})


def _iso(ts: int | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


class LastAccessSensor(_Base):
    """State = who last unlocked; attributes carry method, time and recent log."""

    _attr_icon = "mdi:door-open"

    def __init__(self, coordinator: HomeMateCoordinator, lock: Device) -> None:
        super().__init__(coordinator, lock)
        self._attr_unique_id = f"{lock.device_id}_last_access"
        self._attr_name = "Last access"

    @property
    def native_value(self) -> str | None:
        latest = self._entry.get("latest_unlock")
        if not latest:
            return None
        # e.g. "George (fingerprint)"
        person = latest.person or "unknown"
        return f"{person} ({latest.method})"

    @property
    def extra_state_attributes(self) -> dict:
        latest = self._entry.get("latest_unlock")
        recent = self._entry.get("recent") or []
        attrs: dict = {
            "recent": [
                {
                    # server time: the lock's own clock is ~30 min fast
                    "time": _iso(r.event_time),
                    "lock_time": _iso(r.time),
                    "person": r.person,
                    "method": r.method,
                    "type": r.type,
                    "type_text": r.type_text,
                    "text": " ".join((r.text or "").split()),
                    "user_slot": r.user_slot,
                    "value1": r.value1,
                    "battery_volts": r.battery_volts,
                }
                for r in recent
            ],
        }
        if latest:
            attrs.update({
                "person": latest.person,
                "method": latest.method,
                "method_code": latest.method_code,
                "message": latest.text,
                "event_time": _iso(latest.event_time),
                "event_type": latest.type,
            })
        return attrs


class LockBatterySensor(_Base):
    """Battery voltage reported alongside access records (value3 / 100)."""

    _attr_device_class = SensorDeviceClass.VOLTAGE
    _attr_native_unit_of_measurement = UnitOfElectricPotential.VOLT
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_registry_enabled_default = True

    def __init__(self, coordinator: HomeMateCoordinator, lock: Device) -> None:
        super().__init__(coordinator, lock)
        self._attr_unique_id = f"{lock.device_id}_battery_voltage"
        self._attr_name = "Battery voltage"

    @property
    def native_value(self) -> float | None:
        return self._entry.get("battery_volts")


class LockBatteryPercentSensor(_Base):
    """Battery level in percent, as reported by the lock (deviceStatus value4)."""

    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: HomeMateCoordinator, lock: Device) -> None:
        super().__init__(coordinator, lock)
        self._attr_unique_id = f"{lock.device_id}_battery"
        self._attr_name = "Battery"

    @property
    def native_value(self) -> int | None:
        return (self._entry.get("status") or {}).get("battery_percent")


class LockStatusSensor(_Base):
    """Lock state as last reported by the lock (cmd 147 ``deviceStatus``).

    States: ``locked`` (handle lifted and second lock turned), ``lifted_only``
    (handle lifted, second lock not turned), ``not_lifted`` (door closed, handle
    down), ``open`` (door open), ``unknown`` (no report yet). The lock only
    reports when it wakes after being used, so this is the last-reported state.
    """

    _ICONS = {"locked": "mdi:lock", "lifted_only": "mdi:lock-alert",
              "not_lifted": "mdi:lock-open-variant", "open": "mdi:door-open"}

    def __init__(self, coordinator: HomeMateCoordinator, lock: Device) -> None:
        super().__init__(coordinator, lock)
        self._attr_unique_id = f"{lock.device_id}_status"
        self._attr_name = "Status"

    @property
    def _status(self) -> dict:
        return self._entry.get("status") or {}

    @property
    def icon(self) -> str:
        return self._ICONS.get(self.native_value, "mdi:lock-question")

    @property
    def native_value(self) -> str:
        return self._status.get("state") or "unknown"

    @property
    def extra_state_attributes(self) -> dict:
        st = self._status
        unlock = self._entry.get("latest_unlock")
        alarm = self._entry.get("latest_alarm")
        attrs: dict = {
            "lifted": st.get("lifted"),
            "second_lock": st.get("second_lock"),
            "door_open": st.get("door_open"),
            "online": st.get("online"),
            "reported_at": _iso(st.get("updated")),
            "battery_percent": st.get("battery_percent"),
            "battery_volts": st.get("battery_volts"),
            "alarm_type": st.get("alarm_type"),
            "value1": st.get("value1"),
            "value2": st.get("value2"),
            "last_changed_by": unlock.person if unlock else None,
            "last_method": unlock.method if unlock else None,
            "last_person": unlock.person if unlock else None,
            "last_unlock": _iso(unlock.event_time) if unlock else None,
        }
        if alarm:
            attrs.update({
                "last_alarm": alarm.type_text,
                "last_alarm_time": _iso(alarm.event_time),
            })
        return attrs
