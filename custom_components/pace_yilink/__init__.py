"""Local monitoring with per-entry opt-in for clean restarts."""
from pathlib import Path
import probatio as vol
from homeassistant.components.http import StaticPathConfig
from homeassistant.exceptions import ConfigEntryError
from . import binding
from homeassistant.components import websocket_api
from homeassistant.core import callback
from homeassistant.const import EVENT_HOMEASSISTANT_STOP, Platform
from .actions import OPS,EDITS
from .runtime import DOMAIN, INTERVALS, Runtime

PLATFORMS = (Platform.SENSOR, Platform.BINARY_SENSOR, Platform.BUTTON)


async def async_setup(hass, config):
    card = Path(__file__).with_name("frontend") / "pace-yilink-panel.js"
    await hass.http.async_register_static_paths([
        StaticPathConfig("/pace_bms_assets/panel.js", str(card), False)
    ])
    websocket_api.async_register_command(hass, monitor)
    websocket_api.async_register_command(hass, manual)
    websocket_api.async_register_command(hass, interval)
    return True


@websocket_api.websocket_command({
    vol.Required("type"): "pace_yilink/manual",
    vol.Required("entry_id"): str,
    vol.Required("op"): vol.In((*OPS,"read_clock")),
    vol.Required("phase"): vol.In(("prepare","confirm","read")),
    vol.Optional("changes"): dict,
    vol.Optional("snapshot"): str,
    vol.Optional("ticket"): str,
    vol.Optional("authorize"): bool,
    vol.Optional("safe"): bool,
})
@websocket_api.require_admin
@callback
def manual(hass, connection, msg):
    try:
        entry=hass.config_entries.async_get_entry(msg["entry_id"])
        r=getattr(entry,"runtime_data",None)
        if (not connection.user.is_admin or not entry or entry.domain!=DOMAIN
                or not isinstance(r,Runtime) or entry.unique_id!="yilink_"+r.role or r.entry is not entry):
            raise ValueError("wrong_entry")
        if (msg["op"] not in EDITS or msg["phase"]!="prepare") and ("changes" in msg or "snapshot" in msg):
            raise ValueError("unexpected_patch")
        if msg["op"]=="read_all":
            if msg["phase"]!="read" or any(k in msg for k in ("authorize","safe","ticket")):
                raise ValueError("read_only")
            ticket=r.prepare_action(connection,"read_all")
            r.confirm_action(connection,ticket["ticket"],"read_all",True,True)
            result={"queued":True}
        elif msg["op"]=="read_clock":
            if msg["phase"]!="read" or any(k in msg for k in ("authorize","safe","ticket")):
                raise ValueError("clock_read_only")
            r.queue_clock(connection)
            result={"queued":True}
        elif msg["phase"]=="prepare":
            if any(k in msg for k in ("authorize","safe","ticket")):
                raise ValueError("unexpected_consent")
            result=r.prepare_action(connection,msg["op"],msg.get("changes"),msg.get("snapshot"))
        elif msg["phase"]=="confirm":
            r.confirm_action(connection,msg["ticket"],msg["op"],msg["authorize"],msg["safe"])
            result={"queued":True}
        else:
            raise ValueError("unknown_operation")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        connection.send_error(msg["id"], "action_rejected",str(exc)[:96])
        return
    connection.send_result(msg["id"],result)


@websocket_api.websocket_command({
    vol.Required("type"): "pace_yilink/interval",
    vol.Required("entry_id"): str,
    vol.Required("role"): vol.In(("master","slave")),
    vol.Required("seconds"): vol.In(INTERVALS),
})
@websocket_api.require_admin
@callback
def interval(hass,connection,msg):
    try:
        entry=hass.config_entries.async_get_entry(msg["entry_id"])
        r=getattr(entry,"runtime_data",None)
        if (not connection.user.is_admin or not entry or entry.domain!=DOMAIN
                or not isinstance(r,Runtime) or entry.unique_id!="yilink_"+r.role or r.entry is not entry):
            raise ValueError("wrong_entry")
        result=r.select_interval(msg["role"],msg["seconds"])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        connection.send_error(msg["id"], "interval_rejected",str(exc)[:96])
        return
    connection.send_result(msg["id"],result)


@websocket_api.websocket_command({
    vol.Required("type"):"pace_yilink/monitor",
    vol.Required("entry_id"):str,
    vol.Required("role"):vol.In(("master","slave")),
    vol.Required("action"):vol.In(("start","stop","auto")),
    vol.Required("control_id"):str,
    vol.Required("seconds"):vol.In(INTERVALS),
    vol.Required("authorize"):bool,
    vol.Optional("enabled"):bool,
})
@websocket_api.require_admin
@websocket_api.async_response
async def monitor(hass,connection,msg):
    try:
        entry=hass.config_entries.async_get_entry(msg["entry_id"])
        r=getattr(entry,"runtime_data",None)
        if (not connection.user.is_admin or not isinstance(r,Runtime) or entry.domain!=DOMAIN
                or entry.unique_id!="yilink_"+msg["role"] or r.role!=msg["role"]
                or r.entry is not entry or r.unloaded or r.stopping
                or msg["authorize"] is not True or msg["control_id"]!=r.control_id
                or msg["seconds"]!=r.preferred):
            raise ValueError("stale_control")
        op=msg["action"]
        if op=="auto":
            r.set_auto(msg["enabled"])
        elif op=="start":
            if r.busy or r.status not in ("idle","stopped") or r.proc is not None:
                raise ValueError("not_idle")
            if "enabled" in msg:
                r.set_auto(msg["enabled"])
            await r.begin_monitor()
        elif (op=="stop" and "enabled" not in msg and r.busy and r.mode=="supervised"
              and r.status in ("running","waiting") and not r.intent and not r.clock_request):
            await r.stop()
            if r.status!="stopped":raise ValueError("check_stop")
        else:
            raise ValueError("invalid_monitor_command")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RuntimeError) as exc:
        connection.send_error(msg["id"],"monitor_rejected",str(exc)[:96])
        return
    connection.send_result(msg["id"],dict(role=r.role,status=r.status,enabled=r.auto_enabled()))


async def async_setup_entry(hass, entry):
    from homeassistant.core import CoreState
    from homeassistant.const import EVENT_HOMEASSISTANT_STARTED
    from homeassistant.helpers.storage import Store
    import logging
    if entry.unique_id not in ("yilink_master","yilink_slave"): return False
    try:
        data = binding.validate(entry.unique_id.removeprefix("yilink_"), entry.data)
    except ValueError:
        raise ConfigEntryError("Reconfigure the FTDI and battery identifiers") from None
    if binding.conflict(data, (e.data for e in hass.config_entries.async_entries(DOMAIN)
                               if e.entry_id != entry.entry_id)):
        raise ConfigEntryError("Duplicate PACE adapter or battery")
    runtime = entry.runtime_data = Runtime(hass, entry)
    log=logging.getLogger(__name__)
    store=Store(hass,1,DOMAIN+".resume_"+entry.entry_id)
    ticket=dict(entry=entry.entry_id,role=runtime.role,seconds=runtime.preferred,binding=runtime.adapter_label)
    restore=False
    try:
        marker=await store.async_load()
        if marker:
            await store.async_save({})
            restore=(marker==ticket and runtime.auto_enabled() and hass.state in (CoreState.not_running,CoreState.starting))
    except Exception:
        log.exception("Ripresa automatica non disponibile per %s",runtime.role)

    async def shutdown(event):
        remember=runtime.resumable()
        runtime.unloaded = True
        await runtime.stop()
        if (remember and runtime.status=="stopped" and runtime.closed is True
                and runtime.proc is None and entry.runtime_data is runtime):
            await store.async_save(dict(entry=entry.entry_id,role=runtime.role,seconds=runtime.preferred,binding=runtime.adapter_label))

    async def restore_once(event):
        if (runtime.unloaded or runtime.busy or runtime.status!="idle"
                or runtime.preferred!=ticket["seconds"] or not runtime.auto_enabled()
                or entry.runtime_data is not runtime):
            return
        try:
            await runtime.begin_monitor(automatic=True)
        except Exception as exc:
            log.warning("Ripresa %s interrotta: %s",runtime.role,exc)

    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, shutdown))
    if restore:
        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, restore_once))
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True





async def async_unload_entry(hass, entry):
    runtime = entry.runtime_data
    runtime.unloaded = True
    await runtime.stop()
    ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if not ok:
        runtime.unloaded = False
    return ok
