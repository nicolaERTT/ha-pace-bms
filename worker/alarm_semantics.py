"""SOKTools UI semantics, FrmMain.cs 3112–3308, 3927–4120.
Translation-only labels retain original language keys; never infer global health.
"""
PROTECT1={1:'cell_overvoltage',2:'cell_undervoltage',4:'pack_overvoltage',8:'pack_undervoltage',16:'charge_overcurrent',32:'discharge_overcurrent',128:'charger_high_voltage'}
PROTECT2={64:'lang:173.0',32:'lang:172.0',16:'lang:171.1',8:'lang:171.2',4:'lang:171.3',2:'lang:171.4',1:'lang:171.5'}
FAULT5={128:'lang:171.0',64:'lang:170.0',32:'sampling_fault',16:'cell_fault',4:'ntc_fault',2:'discharge_mos_fault',1:'charge_mos_fault'}
WARN8={32:'discharge_overcurrent',16:'charge_overcurrent',8:'pack_low_voltage',4:'lang:161.0',2:'cell_low_voltage',1:'cell_overvoltage'}
WARN9=dict(zip((128,64,32,16,8,4,2,1),('lang:164.13','lang:164.12','lang:164.11','lang:164.9','lang:164.8','lang:164.7','lang:164.6','lang:164.5')))
def labels(n,m): return [v for k,v in m.items() if n&k]
def interpret(a):
    s=a['status_bytes']; p=labels(s[0],PROTECT1)+labels(s[1],PROTECT2)
    if s[0]&64: p.append('reverse_connection' if s[2]&16 else 'short_circuit')
    # PACE PC-SD-TS-034 A.19, Status3 bit 3 = pack supply indication.
    # Only for the observed 38-byte 15S profile. Bit 6 stays unqualified.
    # A reverse-connection indication alongside bit 3 still vetoes the cycle.
    supply_known = (a["payload_length"] == 38 and a["ptype"] == 0x31 and
                    a["internal_pack"] == 1 and not (s[2] & 0x10))
    masks=(255,255,0xb7 | (0x08 if supply_known else 0),49,247,255,127,63,255)
    codes=a['cell_alarm_codes']+a['temperature_alarm_codes']+[a['charge_current_code'],a['total_voltage_code'],a['discharge_current_code']]
    return dict(protections=p,faults=labels(s[4],FAULT5),warnings=labels(s[7],WARN8)+labels(s[8],WARN9),
        fully_indicator=bool(s[1]&128), heater_indicator=bool(s[2]&128), acin_indicator=bool(s[2]&32),
        light_button_action='ON' if s[3]&32 else 'OFF', audio_button_action='OFF' if s[3]&1 else 'ON',
        unknown_status_bits=[v&~m for v,m in zip(s,masks)], unknown_alarm_codes=[v for v in codes if v not in (0,1,2)],
        ui_alarm_color_codes={0:'white',1:'yellow',2:'orange_red'}, alarm_health=None, qualified_for_automation=False)
