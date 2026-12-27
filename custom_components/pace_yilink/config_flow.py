"""Config entry is inert. Only an interactive options flow can arm a session."""
import re
from time import monotonic

import probatio as vol
from homeassistant.config_entries import ConfigFlow, OptionsFlow
from homeassistant.core import callback

from . import binding
from .parameters import SCOPES, TITLES
from .runtime import DOMAIN, INTERVALS, MODES, NAME


class PaceFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        return await self._binding_form("user", user_input)

    async def async_step_reconfigure(self, user_input=None):
        entry = self._get_reconfigure_entry()
        runtime = getattr(entry, "runtime_data", None)
        if runtime and (runtime.busy or runtime.proc is not None or runtime.closed is False):
            return self.async_abort(reason="reader_active")
        return await self._binding_form("reconfigure", user_input, entry)

    async def _binding_form(self, step, values, entry=None):
        errors = {}
        role = entry.unique_id.removeprefix("yilink_") if entry else None
        if values is not None:
            role = role or values.get("role")
            try:
                data = binding.validate(role, values)
            except ValueError as exc:
                errors[str(exc)] = "invalid_identifier"
            else:
                if entry is None:
                    await self.async_set_unique_id("yilink_" + role)
                    self._abort_if_unique_id_configured()
                if binding.conflict(data, (e.data for e in self._async_current_entries()
                                           if e is not entry)):
                    errors["base"] = "duplicate_binding"
                elif entry is not None:
                    return self.async_update_reload_and_abort(
                        entry, data_updates={**data, "resume_monitor": False})
                else:
                    return self.async_create_entry(title="PACE " + role.upper(), data=data)
        fields = {}
        if entry is None:
            fields[vol.Required("role")] = vol.In({"slave":"SLAVE","master":"MASTER"})
        for key in binding.FIELDS:
            fields[vol.Required(key)] = str
        schema = self.add_suggested_values_to_schema(
            vol.Schema(fields), values if values is not None else dict(entry.data) if entry else {})
        return self.async_show_form(step_id=step, data_schema=schema, errors=errors)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return SessionFlow()


class SessionFlow(OptionsFlow):
    reader = None
    _scope = None

    @callback
    def async_remove(self):
        if self.reader is not None and self.reader.owner is self:
            self.reader.request_stop()

    async def async_step_init(self, user_input=None):
        r = self.reader = getattr(self.config_entry, "runtime_data", None)
        if r is None or r.unloaded:
            return self.async_abort(reason="unloaded")
        if user_input is None:
            # Older read-only sessions may still have a restart token.
            if r.mode=="continuous" and r.restart_id and not r.busy and r.closed and r.status=="fault":
                return self.async_show_form(step_id="init",data_schema=vol.Schema({
                    vol.Required("mode",default=r.restart_id):vol.In({r.restart_id:"Riavvia"}),
                    vol.Required("interval",default=str(r.interval)):vol.In([str(r.interval)])}),
                    description_placeholders={"status":r.status})
            if r.busy:
                return self.async_show_form(step_id="init",data_schema=vol.Schema({
                    vol.Required("stop",default=False):bool}),
                    description_placeholders={"status":r.role.upper()+" · "+r.status})
            self._restart=r.restart_id
            user_input={"mode":"supervised","interval":str(r.preferred)}
        elif "stop" in user_input:
            if user_input["stop"] is True:await r.stop()
            return self.async_create_entry(title="",data=dict(self.config_entry.options))
        if user_input["mode"] == "stop":
            await r.stop()
            return self.async_create_entry(title="", data=dict(self.config_entry.options))
        if user_input["mode"].startswith("resume_"):
            if (r.busy or r.stopping or r.status != "fault" or r.mode != "continuous"
                    or r.closed is not True or r.proc is not None
                    or r.restart_id != user_input["mode"] or str(r.interval) != user_input["interval"]):
                return self.async_abort(reason="expired")
            user_input = dict(user_input, mode="continuous")
        if user_input["mode"]=="supervised" and user_input["interval"]!=str(r.preferred):
            return self.async_abort(reason="interval")
        if r.busy or user_input["mode"] not in MODES:
            return self.async_abort(reason="busy")
        try:
            result = await r.start(self, user_input["mode"], int(user_input["interval"]))
        except (ValueError, OSError, TimeoutError):
            return self.async_abort(reason="failed")
        if result == "preflight_ok" and r.mode == "preflight":
            return self.async_create_entry(title="", data={"interval": r.interval})
        if result != "ownership" or r.owner is not self or not r.prompt:
            return self.async_abort(reason="failed")
        self._scope = (r.mode, r.interval, r.prompt)
        return await self.async_step_ownership()

    async def async_step_ownership(self, user_input=None):
        """One explicit, unpersisted authorization for this session only."""
        r = self.reader
        if not self._scope or not r or r.owner is not self:
            return self.async_abort(reason="expired")
        mode, interval, prompt = self._scope
        if (r.prompt is not prompt or prompt["stage"] != "ownership"
                or r.unloaded or r.stopping or (mode, interval) != (r.mode, r.interval)
                or monotonic() >= prompt["deadline"]):
            r.request_stop()
            return self.async_abort(reason="expired")
        if mode not in ("open_only", "trial", "continuous", "supervised", *SCOPES) or interval not in INTERVALS:
            r.request_stop()
            return self.async_abort(reason="failed")
        if user_input is None:
            action = {"open_only": "Apri e chiudi · zero frame",
                      "trial": f"Tre cicli · pausa {interval} s",
                      "supervised": (r.role.upper()+" · "+r.adapter_label)+f" · Monitoraggio assistito · {interval} s",
                      "continuous": f"Monitoraggio continuo · pausa {interval} s",
                      **{k:f"{v} · sessione singola dopo il ciclo di controllo · "
                         +", ".join(SCOPES[k])+" · profilo da collaudare" for k,v in TITLES.items()}}[mode]
            return self.async_show_form(step_id="ownership", data_schema=vol.Schema({
                vol.Required("authorize", default=False): bool,
            }), description_placeholders={"action": action,"restart":getattr(self,"_restart",None) or ""})
        self._scope = None
        if user_input.get("authorize") is not True:
            r.request_stop()
            return self.async_abort(reason="denied")
        # Preserve internal one-use challenges and verify the scope before each
        # transition. No credentials, consent or response tokens are persisted.
        exchanges = [("ownership", "ATTESTO ESCLUSIVA"), ("opening", "APRI "+r.role.upper())]
        if mode != "open_only":
            scope = "ASSISTITA" if mode=="supervised" else "3 CICLI" if mode == "trial" else "CONTINUA"
            if mode in SCOPES:
                scope="PARAM "+mode.upper()
            exchanges.append(("reading", f"LEGGI {r.role.upper()} {scope} {interval}S"))
        result = "ownership"
        try:
            for stage, prefix in exchanges:
                p = r.prompt
                if (r.owner is not self or r.unloaded or r.stopping or result != stage
                        or getattr(self.config_entry, "runtime_data", None) is not r
                        or (r.mode, r.interval) != (mode, interval)
                        or not p or p["stage"] != stage or monotonic() >= p["deadline"]
                        or not re.fullmatch(re.escape(prefix) + " [0-9A-F]{6}", p["phrase"])):
                    raise ValueError("invalid_session_scope")
                result = await r.answer(self, stage, p["phrase"])
        except (ValueError, TimeoutError, OSError, RuntimeError):
            if r.owner is self:
                r.request_stop()
            return self.async_abort(reason="denied")
        if mode in ("continuous","supervised") and result == "waiting" and r.status == "waiting":
            return self.async_create_entry(title="", data={"interval": interval})
        if result != ("parameters_started" if mode in SCOPES else "open_only_ok" if mode == "open_only" else "running"):
            if r.owner is self:
                r.request_stop()
            return self.async_abort(reason="failed")
        return self.async_create_entry(title="", data={"interval": interval})
