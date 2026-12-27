"""SLAVE measurements, metadata and latched diagnostic state."""
from homeassistant.components.sensor import SensorDeviceClass, SensorEntity, SensorStateClass
from homeassistant.const import EntityCategory
from .entity import PaceEntity

FIELDS = [
    ("voltage", "Tensione", "V", "flash", SensorDeviceClass.VOLTAGE),
    ("current", "Corrente con segno", "A", "current-dc", SensorDeviceClass.CURRENT),
    ("power", "Potenza calcolata", "W", "flash-outline", SensorDeviceClass.POWER),
    ("soc", "Carica", "%", "battery", SensorDeviceClass.BATTERY),
    ("soc_calculated", "SOC calcolato", "%", "calculator", None),
    ("soc_byte", "Byte SOC del BMS", None, "code-tags", None),
    ("soc_gap", "Scarto SOC calcolato meno byte", "pp", "delta", None),
    ("soh", "SOH stimato", "%", "battery-heart", None),
    ("remaining", "Capacità residua", "Ah", "battery-medium", None),
    ("full", "Capacità a piena carica", "Ah", "battery-high", None),
    ("design", "Capacità nominale", "Ah", "battery-outline", None),
    ("cycles", "Cicli batteria", None, "counter", None),
    ("lowest", "Tensione minima", "mV", "arrow-down", SensorDeviceClass.VOLTAGE),
    ("highest", "Tensione massima", "mV", "arrow-up", SensorDeviceClass.VOLTAGE),
    ("low_index", "Cella minima", None, "numeric", None),
    ("high_index", "Cella massima", None, "numeric", None),
    ("delta", "Scarto massimo", "mV", "delta", SensorDeviceClass.VOLTAGE),
    ("cell_07_gap", "Scarto cella 7 dal massimo", "mV", "delta", SensorDeviceClass.VOLTAGE),
    ("balance_cells", "Celle in bilanciamento", None, "scale-balance", None),
    ("firmware", "Firmware verificato", None, "chip", None),
]
FIELDS.extend((f"cell_{i:02}", f"Cella {i:02}", "mV", "battery", SensorDeviceClass.VOLTAGE)
              for i in range(1, 16))
FIELDS.extend((f"temperature_{i}", "Temperatura " + name, "°C", "thermometer",
               SensorDeviceClass.TEMPERATURE)
              for i, name in enumerate(("celle 1", "celle 2", "celle 3", "celle 4",
                                        "PCB", "ambiente"), 1))
DIAGNOSTICS = (
    ("status", "Stato lettore", "lan-connect"), ("count", "Campioni della sessione", "counter"),
    ("last_valid", "Ultimo campione valido", "clock-check-outline"),
    ("last_error", "Ultimo errore", "alert-circle-outline"),
    ("alarm_hex", "Risposta 44 all’arresto", "code-tags"),
)


async def async_setup_entry(hass, entry, async_add_entities):
    r = entry.runtime_data
    async_add_entities([PaceSensor(r, *row) for row in FIELDS] +
                       [Diagnostic(r, *row) for row in DIAGNOSTICS])


class PaceSensor(PaceEntity, SensorEntity):
    def __init__(self, runtime, key, label, unit, icon, kind):
        super().__init__(runtime, key, label, icon)
        self._attr_native_unit_of_measurement = unit
        self._attr_device_class = kind
        if key in ("soc_calculated", "soc_byte", "soc_gap"):
            self._attr_entity_category = EntityCategory.DIAGNOSTIC
        if key in ("soc_calculated", "soc_gap"):
            self._attr_suggested_display_precision = 2
        if unit:
            self._attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def native_value(self):
        return self.reader.values.get(self.key) if self.available else None


class Diagnostic(PaceEntity, SensorEntity):
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, runtime, key, label, icon):
        super().__init__(runtime, key, label, icon)
        if key == "last_valid":
            self._attr_device_class = SensorDeviceClass.TIMESTAMP

    @property
    def available(self):
        return True

    @property
    def native_value(self):
        value = getattr(self.reader, self.key)
        if self.key in ("last_error", "alarm_hex") and value is None:
            return "—"
        return value

    @property
    def extra_state_attributes(self):
        if self.key == "alarm_hex":
            return self.reader.alarm_details or None
        if self.key != "status":
            return None
        result=dict(mode=self.reader.mode, interval_s=self.reader.interval,
                    serial_closed=self.reader.closed, qualified_for_automation=False)
        result["role"]=self.reader.role
        result["adapter_label"]=self.reader.adapter_label
        result.update(preferred_interval_s=self.reader.preferred,
                      bms_event=self.reader.bms_event,last_bms_event=self.reader.last_bms_event)
        result["panel_version"]=2
        result.update(monitor_control=self.reader.control_id,resume_monitor=self.reader.auto_enabled())
        result["clock_read_supported"]=True
        result["clock_phase"]=self.reader.clock_phase
        if self.reader.clock_sample:
            result["clock_sample"]=dict(self.reader.clock_sample)
        if self.reader.last_action:
            result["last_manual_action"]=dict(self.reader.last_action)
        result["discarded_cycles"] = self.reader.discarded
        result["consecutive_discards"] = self.reader.consecutive_discards
        if self.reader.last_discard:
            result["last_discard"] = self.reader.last_discard
        if self.reader.restart_id:
            result["restart_id"] = self.reader.restart_id
        snap=self.reader.parameter_snapshot
        if snap:
            result["parameter_snapshot"]={
                "revision":snap.get("revision",snap["captured_utc"]),
                "captured_utc":snap["captured_utc"],"mode":snap["mode"],
                "groups":{k:{"title":v["title"],"fields":v["fields"],"updated_utc":v.get("updated_utc")}
                          for k,v in snap["groups"].items()}}
        return result
