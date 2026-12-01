# ORVIBO HomeMate — Home Assistant access-log integration (S2 smart lock)

Bring your **ORVIBO S2 smart lock's access log into Home Assistant** — who unlocked
the door, when, and with what method (fingerprint / password / card / key), plus
door and alarm events — by logging in with your own ORVIBO account and reading the
records ORVIBO stores on its server, exactly the way the ORVIBO Home app does.

Built from a clean-room reverse-engineering of the ORVIBO Home Android app
(`com.orvibo.homemate` 5.2.6.308). Full protocol notes in [`PROTOCOL.md`](PROTOCOL.md).

> **Why logs, not lock/unlock?** The S2 is a battery lock (10×AA); its Wi‑Fi
> radio sleeps, so it holds no live cloud connection and can't be commanded
> on demand (confirmed against a live account — the server reports it offline
> even while the app shows a Bluetooth link). But every access event **is**
> stored server-side, so reading the log works reliably regardless of whether
> the lock is awake. That's what this integration does.

## What you get

For each lock:

- **`sensor.<lock>_last_access`** — state like `George (fingerprint)`; attributes
  include the person, method, timestamp, the server's message text, and a
  `recent` list of the last 50 events.
- **`event.<lock>_access`** — fires an HA event per new record (types: `unlock`,
  `alarm`, `event`) with person/method/text — great for the Logbook and
  automations ("notify me when the door is unlocked", "alert on an alarm").
- **`sensor.<lock>_status`** — the lock state as last reported by the lock
  (cloud `deviceStatus` table): `locked` (handle lifted + second lock turned),
  `lifted_only` (handle lifted, second lock not turned), `not_lifted` (door closed,
  handle down), `open` (door open) or `unknown`. The door comes from `value1`
  (1 = closed, 0 = open); handle and second lock from `value2` bits 0 and 2.
  Attributes: `lifted`,
  `second_lock`, `door_open`, `reported_at`, battery, and the last unlock/alarm.
  The lock only reports when it wakes after being used, so this is the
  last-reported state.
- **`sensor.<lock>_battery`** — battery level in % (from `deviceStatus`).
- **`sensor.<lock>_battery_voltage`** — battery voltage (e.g. 7.34 V).
- **Lock state changes** pushed by the lock: `door_opened`, `door_closed`,
  `handle_lifted`, `handle_lowered`, `deadbolt_on`, `deadbolt_off`. Each one is
  an event on `event.<lock>_access` (so it shows in the Logbook) and a bus event
  **`orvibo_homemate_status_change`** (`change`, `state`, `previous_state`,
  `time`). Opening/closing the door is reported alone; the handle and bolt bits
  change with it.
- An HA bus event **`orvibo_homemate_access`** fired for every new record, if you
  prefer to trigger automations off the bus directly. Data: `time` (server time,
  epoch s), `lock_time`, `type` (0 unlock, 1 "The door is open." alarm),
  `type_text`, `person`, `method` (`door_open` for the alarm), `text`, `sequence`.

Timestamps use the server's receive time (`createTimeSec`): the lock's own clock
drifts (about 30 min fast on the tested S2). The lock raises its own "The door is
open." record about a minute after the door is left open.

**Live updates (cloud push).** The integration keeps one connection open to
ORVIBO's cloud. When the lock reports something, the cloud sends an unsolicited
frame on that connection; the integration then fetches the new records at once
(retrying at +0.5, 1, 1.5, 2, 3 and 5 s until it appears, since the record can
become queryable a few seconds after the push), so events reach HA within a few seconds instead of up to a
minute. A status row carried in the push updates the status sensor directly.
For instant reactions (e.g. a hallway light), use the bus event
**`orvibo_homemate_notification`**: it is fired straight from the cloud's push
("George uses fingerprint to unlock the door."), about 0.1 s after the lock
reports and before the record can be fetched. Data: `unlock` (true for an
unlock), `person`, `method` (`fingerprint`, `password`, ...), `text`, `time`,
`is_alarm`, `device_id`. Example trigger:

```yaml
trigger:
  - trigger: event
    event_type: orvibo_homemate_notification
    event_data:
      unlock: true
```

Pushes that carry battery `value4 = 255` (not reported) keep the last battery
value. If the connection drops it reconnects within seconds (2 s, 5 s, 15 s, 30 s, then
every 60 s). The interval poll (default 60 s) stays on as a fallback. Every push
is logged at debug level (`ORVIBO push`).

## Remote unlock

Service `orvibo_homemate.unlock` sends the app's remote-unlock order (cmd 15,
`order: unlock`). `lock_id` (ORVIBO device id, uid or name) is optional when the
account has one lock.

```yaml
action: orvibo_homemate.unlock
```

- The S2 turns its Wi-Fi off between uses, and the server rejects an unlock
  while it sleeps (status 8). The service then waits (`wait`, default 120 s,
  max 300) and sends the unlock again as soon as the lock reports in, e.g. when
  someone touches the keypad. `wait: 0` fails at once.
- Enable **Remote unlock** for the lock in the ORVIBO app first; otherwise the
  server rejects the order and the service raises an error.
- Anyone who can call Home Assistant services can open the door. Put a
  confirmation in front of it on dashboards and keep it out of unattended
  automations unless you mean it.

## Install

1. **HACS → Integrations → ⋮ → Custom repositories**, add
   `https://github.com/mgeorge1994/orvibo-homemate-ha` (category: Integration),
   then install **"ORVIBO HomeMate (S2 Lock Access Log)"**.
   (Or copy `custom_components/orvibo_homemate/` into `config/custom_components/`.)
2. Restart Home Assistant.
3. **Settings → Devices & Services → Add Integration → "ORVIBO HomeMate"**, and
   sign in with the email/phone + password you use in the ORVIBO app.

Your lock appears as a device with the sensors and event entity above.

## Example automation

```yaml
automation:
  - alias: Notify on door unlock
    trigger:
      - platform: event
        event_type: orvibo_homemate_access
    action:
      - service: notify.mobile_app_your_phone
        data:
          message: >
            {{ trigger.event.data.person }} unlocked the door
            with {{ trigger.event.data.method }}.
```

Or trigger off the event entity:

```yaml
    trigger:
      - platform: state
        entity_id: event.smart_lock_s2_access
```

## How it works (short version)

```
Home Assistant ──TLS:10002──> homemate.orvibo.com   (mutual TLS, client cert)
   cmd 0   requestServerKey          -> session key   (header carries sessionId)
   cmd 2   login (user + MD5 pw)     -> userId, familyList
   cmd 147 queryWifiDeviceData       -> finds the S2  (deviceId, type 107)
   cmd 130 status records (paged)    -> access log: who / when / method
```

Frames are `"hd"` + length + protocol-type + CRC32 + 32-byte sessionId +
AES-128-ECB(PKCS7) JSON. Records arrive in `statusRecordList`, each with `time`,
`type`, `value4` (method), the door-user, and a ready-made `text`. Full details
and the reverse-engineering story are in [`PROTOCOL.md`](PROTOCOL.md).

## Status / confidence

The protocol — mutual-TLS transport, AES-128-ECB/PKCS7 crypto (unit-tested vs
FIPS-197), framing, the login → device → records flow, and pagination — was
verified end-to-end against a live account: real access records come back
correctly. The `tools/` scripts (`orvibo_logs.py`, `diagnose*.py`) let you
reproduce that from any machine with just Python 3 (no pip).

## Troubleshooting

Enable debug logging:

```yaml
logger:
  logs:
    custom_components.orvibo_homemate: debug
```

- **"invalid_auth"** — wrong ORVIBO email/phone or password.
- **No lock / no records** — the integration logs every discovered device and its
  `deviceType` on setup; the S2 is type **107**. If yours differs, add it to
  `LOCK_DEVICE_TYPES` in `const.py`.
- **Records stop updating** — the lock only reports to the cloud when it briefly
  connects (after use); history is retained server-side, so entries appear on the
  next sync.

## Legal / ethics

Interoperability project for a device **you own**, using **your own** ORVIBO
credentials against ORVIBO's own service — comparable to the official app. Ships
no ORVIBO code or binaries; the native crypto is re-implemented from the standard
AES algorithm. Respect ORVIBO's terms and don't hammer the servers. No warranty.

## Project layout

```
custom_components/orvibo_homemate/
  homemate.py      # protocol client (crypto, framing, session, cmd 147/130)
  __init__.py      # setup
  config_flow.py   # UI login
  coordinator.py   # session + polling + new-record detection
  sensor.py        # last-access, status, battery % and voltage sensors
  event.py         # access event entity
  const.py         # tunables (LOCK_DEVICE_TYPES, scan interval, host/port)
  certs/           # ORVIBO client cert for mutual TLS (extracted from the app)
tools/             # standalone diagnostics (no pip): orvibo_logs.py, diagnose*.py
tests/             # offline crypto/record tests (python tests/test_protocol.py)
PROTOCOL.md        # full reverse-engineering writeup
```
