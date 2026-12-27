<p align="center"><img src="custom_components/pace_yilink/brand/logo@2x.png" width="470" alt="PACE BMS Advanced"></p>

# PACE BMS Advanced

Local Home Assistant integration for two independent PACE 15S RS232 links. Each role has its own reader, polling interval, connection state and battery identity. The included dashboard shows cell voltages, balancing, temperatures, alarms and history.

[Italiano](README.it.md) · [License review](PROVENANCE.md) · [Packaging](HACS.md)

**Private development preview 20.1.0b1.** Derived from 20.0.12. This version has been tested offline only. Keep it separate from production. The internal domain remains `pace_yilink`.

## Supported profile

| Item | Scope |
| --- | --- |
| Battery | Yilink iPower Rack 15S 100 Ah, PACE firmware `P15S100A-17870-1.04T` |
| Roles | One MASTER and/or one SLAVE, each on a distinct FTDI FT232R (0403:6001) |
| Host | Linux x86-64, root, visible sysfs, procfs and persistent by-id aliases |
| Transport | RS232 at 9600 8N1. A reader must have exclusive access. |

Other firmware, arbitrary USB adapters and daisy-chained packs on one adapter have not been qualified. Manual writes require separate authorization. No automatic replay of a write is introduced by this change.

## Configuration on an isolated test system

1. Add **PACE BMS Advanced** under Devices & services. Select MASTER or SLAVE.
2. Enter the FTDI serial from the by-id alias, then the exact BMS S/N and PACK S/N used by the C2 response. For `usb-FTDI_FT232R_USB_UART_FT123ABC-if00-port0`, enter only `FT123ABC`. Use the original capitalization. Do not enter a tty path.
3. Save. The form validates identifiers and conflicts without opening a device. Open the integration options to authorize monitoring. At start the worker resolves the adapter, checks driver and ownership, and checks battery identity and firmware before accepting measurements.
4. Repeat for the second role. Stop the affected reader before using **Reconfigure**. This resets automatic restart. The role and entity history stay associated with the same logical slot. Older entries without identifiers require reconfiguration. No identities are inferred from USB order.

The three identifiers are stored locally in the HA config entry. The dashboard uses a short derived label. Keep backups private.

## Development

Run from the root with Python 3.14 and Node.js.

```sh
python -B build.py
python -B -m unittest discover -s tests -v
node --check custom_components/pace_yilink/frontend/pace-yilink-panel.js
```

The reproducible build bundles the reader and records its integrity digest. Commit both generated files together. Tests include synthetic frames, a stubbed HA flow and package checks. No serial port or production instance is required.

## License

SPDX-License-Identifier: GPL-3.0-only

Original contributions to PACE BMS Advanced are licensed under the [GNU General Public License, version 3 only](LICENSE), to the extent the contributors have the right to license them. Third-party material remains subject to its own terms. No trademark rights are granted. Review of third-party provenance is still open.
