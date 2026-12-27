"""Shared snapshot listener. All entities belong to the same physical SLAVE."""
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import Entity
from .runtime import DOMAIN, NAME


class PaceEntity(Entity):
    _attr_has_entity_name = True
    _attr_should_poll = False

    def __init__(self, runtime, key, label, icon):
        self.reader = runtime
        self.key = key
        self._attr_name = label
        self._attr_icon = "mdi:" + icon
        self._attr_unique_id = "yilink_"+runtime.role+"_" + key
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, "yilink_"+runtime.role)}, name="PACE "+runtime.role.upper(),
            manufacturer="Yilink", model="iPower Rack · PACE 15S")

    @property
    def suggested_object_id(self):
        return self.key

    async def async_added_to_hass(self):
        await super().async_added_to_hass()
        self.reader.listeners.add(self.async_write_ha_state)
        self.async_on_remove(lambda: self.reader.listeners.discard(self.async_write_ha_state))

    @property
    def available(self):
        return self.reader.fresh and self.key in self.reader.values
