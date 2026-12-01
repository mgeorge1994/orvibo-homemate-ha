"""Constants for the ORVIBO HomeMate access-log integration."""
from __future__ import annotations

DOMAIN = "orvibo_homemate"

CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_HOST = "host"
CONF_PORT = "port"
CONF_SCAN_INTERVAL = "scan_interval"

DEFAULT_HOST = "homemate.orvibo.com"
DEFAULT_PORT = 10002

# How often to poll the cloud for new access records (seconds).
DEFAULT_SCAN_INTERVAL = 60
MIN_SCAN_INTERVAL = 20

# Device type of the S2 lock in the cmd-147 device table.
LOCK_DEVICE_TYPES = {107}

# Service: remote unlock (cmd 15, order "unlock").
SERVICE_UNLOCK = "unlock"
ATTR_LOCK_ID = "lock_id"
ATTR_WAIT = "wait"
# A sleeping lock rejects the unlock; keep retrying while it is asleep and send
# it again as soon as it reports online (someone touches the keypad), up to:
DEFAULT_UNLOCK_WAIT = 120  # seconds
MAX_UNLOCK_WAIT = 300
# While waiting, retry at least this often in case the wake-up push is missed.
UNLOCK_RETRY_EVERY = 15

# HA bus event fired for every new access/lock record (for automations/logbook).
EVENT_ACCESS = f"{DOMAIN}_access"

# HA bus event fired straight from the cloud's push notification (cmd 82), e.g.
# "George uses fingerprint to unlock the door.", ~0.1 s after the lock reports,
# before the record itself can be fetched. Use it for instant reactions.
EVENT_NOTIFICATION = f"{DOMAIN}_notification"

# HA bus event fired for every lock state change reported by the lock (door
# opened/closed, handle lifted/lowered, dead bolt turned/opened).
EVENT_STATUS_CHANGE = f"{DOMAIN}_status_change"
STATUS_CHANGES = ["door_opened", "door_closed", "handle_lifted", "handle_lowered",
                  "deadbolt_on", "deadbolt_off"]

# StatusRecord.type -> coarse event category. type 0 is a normal unlock; other
# values are door/alarm events. Unknown types pass through as "event" and the
# server-provided text still describes them.
RECORD_TYPE_UNLOCK = 0
