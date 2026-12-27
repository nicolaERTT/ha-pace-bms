<p align="center"><img src="custom_components/pace_yilink/brand/logo@2x.png" width="470" alt="PACE BMS Advanced"></p>

# PACE BMS Advanced

Private development snapshot of a Home Assistant integration and dashboard for PACE RS232 battery management systems.

**Not an installation release.** This branch uses fictional USB and battery identifiers. It cannot identify the original hardware. Do not copy it over a working installation.

## Scope

Derived from reader 20.0.12 and dashboard 2.0.10. The original installation used two Yilink iPower Rack 15S 100 Ah batteries with separate FTDI adapters. Other PACE variants are unverified. The name changes, while the domain remains `pace_yilink`.

- Independent MASTER and SLAVE monitoring with selectable intervals
- Cell voltages, balancing, temperature, alarms and communication status
- Separate cell charts on a shared scale, details, history and parameter views
- Manual commands and settings in the source require hardware-specific review before deployment

## Offline development

Run from the root with Python 3.14 and Node.js.

```sh
python -B build.py
python -B tests/test_offline.py
node --check dashboard/pace-yilink-panel.js
```

The build produces the isolated reader and its integrity digest. Tests use synthetic frames and never open a serial port. No live diagnostics or private deployment archives are included.

## Before distribution

- Replace example bindings with per-device configuration preserving identity verification and exclusive access.
- Review upstream provenance, licenses and rights to distribute the implementation and branding.
- Validate on hardware, verify manual commands and recovery, then evaluate HACS packaging.

[Note in italiano](README.it.md)

## License

SPDX-License-Identifier: GPL-3.0-only

Original contributions to PACE BMS Advanced are licensed under the [GNU General Public License, version 3 only](LICENSE), to the extent the contributors have the right to license them. Third-party material remains subject to its own terms. No trademark rights are granted. Review of third-party provenance is still open.
