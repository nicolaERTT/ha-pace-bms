"""Only diagnostic flags, never interpreted as an overall health verdict."""
from homeassistant.components.binary_sensor import BinarySensorEntity, BinarySensorDeviceClass
from homeassistant.const import EntityCategory
from .entity import PaceEntity

FLAGS = (
    ("charge_mos", "MOS carica", "electric-switch"),
    ("discharge_mos", "MOS scarica", "electric-switch"),
    ("ac_in", "Ingresso AC", "power-plug"),
    ("heater", "Riscaldatore", "radiator"),
    ("limit", "Indicatore limite", "speedometer"),
    ("full_indicator", "Indicatore carica completa", "battery-check"),
    ("balancing", "Bilanciamento", "scale-balance"),
)


async def async_setup_entry(hass, entry, async_add_entities):
    r = entry.runtime_data
    async_add_entities([Flag(r, *item) for item in FLAGS] + [
        Connection(r, "online", "Dati aggiornati", "lan-connect"),
        Problem(r, "problem", "Arresto per anomalia", "alert-circle")])


class Flag(PaceEntity, BinarySensorEntity):
    @property
    def is_on(self):
        return self.reader.values.get(self.key) if self.available else None


class Connection(PaceEntity, BinarySensorEntity):
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    @property
    def available(self):
        return True

    @property
    def is_on(self):
        return self.reader.fresh


class Problem(Connection):
    _attr_device_class = BinarySensorDeviceClass.PROBLEM

    @property
    def is_on(self):
        return self.reader.status == "fault"
