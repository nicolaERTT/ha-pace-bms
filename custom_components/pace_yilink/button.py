"""One local stop control, no BMS commands."""
from homeassistant.components.button import ButtonEntity
from .entity import PaceEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([Stop(entry.runtime_data, "stop", "Arresta lettore", "stop-circle")])


class Stop(PaceEntity, ButtonEntity):
    @property
    def available(self):
        return self.reader.status in ("checking", "ownership", "opening", "reading", "running", "waiting", "manual")

    async def async_press(self):
        await self.reader.stop()
