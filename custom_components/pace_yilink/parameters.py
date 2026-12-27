"""R18.0 shared read-only catalogue. No I/O. FrmMain.cs 4172-5168, 5851-5969."""
from datetime import datetime
import re
import struct
from types import MappingProxyType

CORE = tuple("D1 D5 D3 D7 D9 DB E3 E5 B6 A0 AF DD E1 E7 DF".split())
EXTRA = ("A6", "ED", "EB", "B1")
# Separate plans fixed before the operator grants consent. No RTN exceptions.
YILINK17 = CORE + ("A6", "ED")
SCOPES = MappingProxyType({
    "yilink17": YILINK17, "yilink18": YILINK17 + ("B1",),
    "balance": ("B6",), "parameters": CORE,
    "extended": CORE + EXTRA, "additional": EXTRA,
})
TITLES = MappingProxyType({
    "yilink17": "SLAVE · 17 gruppi senza inverter e orologio",
    "yilink18": "SLAVE · 18 gruppi con orologio, senza inverter",
    "balance": "Solo bilanciamento · B6", "parameters": "Parametri · 15 gruppi",
    "extended": "19 gruppi con inverter · EB rifiutato dalla SLAVE",
    "additional": "4 letture con inverter · EB rifiutato dalla SLAVE",
})
GROUPS = MappingProxyType({
    "D1": ("Sovratensione cella", (8,)), "D5": ("Sovratensione batteria", (8,)),
    "D3": ("Sottotensione cella", (8,)), "D7": ("Sottotensione batteria", (8,)),
    "D9": ("Sovracorrente carica", (6,)), "DB": ("Sovracorrente scarica 1", (6,)),
    "E3": ("Sovracorrente scarica 2", (3,6)), "E5": ("Cortocircuito", (1,)),
    "B6": ("Bilanciamento", (4,)), "A0": ("Sospensione", (4,)),
    "AF": ("Fine carica", (4,5)), "DD": ("Temperatura alta", (13,)),
    "E1": ("Temperatura MOS", (7,)), "E7": ("Temperatura ambiente", (13,)),
    "DF": ("Temperatura bassa", (13,)), "A6": ("Capacità", (6,)),
    "ED": ("Limitazione di corrente", (2,)), "EB": ("Inverter", (3,)),
    "B1": ("Orologio BMS", (6,)),
})


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def request(key):
    check(type(key) is str and key in GROUPS, "not_parameter_read")
    # Only the existing local SLAVE TX profile, no default address or fallback.
    body = ("250146" + key + "0000").encode("ascii")
    return b"~" + body + f"{-sum(body)&65535:04X}\r".encode("ascii")


RX = 2

def payload(key, wire, rx=None):
    rx = RX if rx is None else rx
    check(key in GROUPS and type(wire) is bytes and len(wire) <= 44
          and re.fullmatch(rb"~[0-9A-F]{16,42}\r",wire), "parameter_frame")
    body = wire[1:-5]
    check(int(wire[-5:-1],16) == (-sum(body)&65535), "parameter_checksum")
    check(rx in (1,2) and body[:6]==f"25{rx:02X}46".encode(), "parameter_identity")
    n = len(body)-12
    word = n | ((-(n//16+n%16)&15)<<12)
    check(n%2 == 0 and int(body[8:12],16)==word, "parameter_length")
    check(body[6:8]==b"00", "parameter_RTN_"+body[6:8].decode())
    check(n//2 in GROUPS[key][1], "parameter_layout_"+key)
    return bytes.fromhex(body[12:].decode())


def decode(key, data):
    check(key in GROUPS and len(data) in GROUPS[key][1], "parameter_size")
    fields = {}
    if key in ("D1","D5","D3","D7","D9","DB","DD","DF","E1","E7"):
        check(data[0] in (0,1), "unknown_group_flag")
        fields["Flag gruppo"] = data[0]
    if key in ("D1","D3","D5","D7"):
        a,p,r,t=struct.unpack(">HHHB",data[1:])
        fields.update({"Allarme (mV)":a,"Protezione (mV)":p,"Ripristino (mV)":r,"Ritardo (ms)":100*t})
    elif key in ("D9","DB"):
        a,p,t=struct.unpack(">HHB" if key=="D9" else ">hhB",data[1:])
        fields.update({"Allarme (A)":abs(a),"Protezione (A)":abs(p),"Ritardo (ms)":100*t})
    elif key=="E3":
        # Only the first triplet is interpreted by the reference Yilink tool.
        # The observed 6-byte variant repeats it. Do not silently drop a
        # different suffix or misclassify another 6-byte response as E3.
        if len(data)==6:
            check(data[:3]==data[3:], "parameter_E3_unverified_pair")
        p,t=struct.unpack(">hB",data[:3])
        fields.update({"Protezione (A)":abs(p),"Ritardo (ms)":25*t})
        if len(data)==6:
            fields["Seconda terna (hex)"]=data[3:].hex().upper()
    elif key=="E5":
        fields["Ritardo (µs)"]=25*data[0]
    elif key in ("B6","A0","AF"):
        v,other=struct.unpack(">HH",data[:4])
        fields["Soglia (mV)"]=v
        fields[{"B6":"Scarto (mV)","A0":"Ritardo (min)","AF":"Corrente (mA)"}[key]]=other
        if key=="AF" and len(data)==5:
            check(data[4]<=100,"invalid_capacity_alarm")
            fields["Allarme capacità (%)"]=data[4]
    elif key in ("DD","DF","E1","E7"):
        groups={"DD":("Carica","Scarica"),"DF":("Carica","Scarica"),
                "E1":("MOS",),"E7":("Bassa","Alta")}[key]
        for j,g in enumerate(groups):
            for name,x in zip(("allarme","protezione","ripristino"),
                              struct.unpack_from(">HHH",data,1+j*6),strict=True):
                fields[f"{g} · {name} (°C)"]=(x-2730)/10
    elif key=="A6":
        a,b,c=struct.unpack(">HHH",data)
        check(b and c and a<=b,"invalid_capacity")
        fields.update({"Residua (mAh)":a*10,"Totale (mAh)":b*10,"Nominale (mAh)":c*10})
    elif key=="ED":
        fields["Valore grezzo"]=int.from_bytes(data,"big")
    elif key=="EB":
        fields.update({"Codice CAN":data[0],"Codice RS485":data[1],"Modalità":data[2]})
    elif key=="B1":
        fields["Ora locale BMS"]=datetime(2000+data[0],*data[1:]).isoformat()
    else:
        raise ValueError("not_parameter_read")
    return dict(title=GROUPS[key][0],fields=fields,raw_hex=data.hex().upper())


def validate_batch(mode, rows):
    plan=SCOPES[mode]
    check(type(rows) is list and len(rows)==len(plan),"incomplete_parameters")
    result={}
    for key,row in zip(plan,rows,strict=True):
        check(type(row) is list and len(row)==2 and row[0]==key and type(row[1]) is str,
              "wrong_parameter_sequence")
        result[key]=decode(key,payload(key,row[1].encode("ascii")))
    return result

# Only the explicitly selected groups are writable. Units at the API boundary
# match decoded fields. Limits are input ranges from Upper.db, not recommendations.
WRITE={"D1":"D0","D5":"D4","D3":"D2","B6":"B5","AF":"AE","A6":"A7"}
PANEL_PLAN=YILINK17+("EB",)
LIMITS={
    "D1":[(2500,4500,10)]*3+[(1000,20000,500)],
    "D5":[(20000,65000,10)]*3+[(1000,20000,500)],
    "D3":[(2000,3500,10)]*3+[(1000,20000,500)],
    "B6":[(3300,4500,10)], "AF":[(20000,65000,10)],
    "A6":[(0,600000,10),(1000,600000,10),(1000,600000,10)]}
def editable(key):
    if key not in WRITE:return {}
    labels=(["Allarme (mV)","Protezione (mV)","Ripristino (mV)","Ritardo (ms)"]
            if key.startswith("D") else ["Residua (mAh)","Totale (mAh)","Nominale (mAh)"]
            if key=="A6" else ["Soglia (mV)"])
    return dict(zip(labels,LIMITS[key],strict=True))

def proposal(key,previous,patch):
    check(key in WRITE and type(patch) is dict and patch,"invalid_patch")
    fields=decode(key,previous)["fields"]
    for k,v in patch.items():
        check(k in editable(key) and type(v) is int,"field_not_writable")
        lo,hi,step=editable(key)[k]
        check(lo<=v<=hi and (v-lo)%step==0,"range_or_step")
        fields[k]=v
    vals=[fields[k] for k in editable(key)]
    if key.startswith("D"):
        a,p,r,t=vals
        check((p<=a<r if key=="D3" else r<a<=p),"threshold_order")
        # Never clear or change a hardware function-enable bit implicitly.
        result=previous[:1]+struct.pack(">HHHB",a,p,r,t//100)
    elif key=="A6":
        a,b,c=vals
        check(0<=a<=b<=c and b>0 and c>0,"capacity_order")
        result=struct.pack(">HHH",a//10,b//10,c//10)
    else:
        result=struct.pack(">H",vals[0])+previous[2:]
    check(result!=previous and decode(key,result)["fields"]==fields,"unchanged_or_lossy")
    return result

def validate_target(key,prev,new):
    a=decode(key,prev)["fields"]
    b=decode(key,new)["fields"]
    diff={k:v for k,v in b.items() if v!=a.get(k)}
    check(proposal(key,prev,diff)==new,"unexpected_payload")

def panel_group(key,wire,rx=None):
    rx=RX if rx is None else rx
    # This firmware explicitly rejects EB. Accept only the exact empty RTN 04,
    # with a valid checksum and the selected address, at the end of the batch.
    body=f"25{rx:02X}46040000".encode()
    if key=="EB" and wire==b"~"+body+f"{-sum(body)&65535:04X}\r".encode():
        return dict(title="Protocollo inverter",fields={"CAN / RS485 / Tipo":"Non disponibili · RTN 04"},unsupported=True)
    group=decode(key,payload(key,wire,rx))
    if key=="EB":
        fields=group["fields"]
        for bus,names in (("CAN","PACE PYLON GROWATT VICTRON SE LUXPOWER SRD SMA GOODWE STUDER"),
                          ("RS485","PACE_MODBUS PYLON GROWATT VOLTRON SE PHOCOS LUXPOWER SOLAR")):
            n=fields["Codice "+bus]
            fields[bus]=names.split()[n] if n<len(names.split()) else "Codice non censito"
    return group

def missing(key,reason):
    return dict(title=GROUPS[key][0],fields={"Lettura":reason},failure=reason)

def batch_group(key,wire,rx=None):
    try:
        return panel_group(key,wire,rx)
    except ValueError as exc:
        # payload has already checked framing, checksum, address and length.
        if len(wire)==18 and re.fullmatch("parameter_RTN_0[1-6]",str(exc)):
            return missing(key,"RTN "+str(exc)[-2:])
        raise

def partial_groups(rows,rx,key,reason):
    check(type(rows) is list and len(rows)<len(PANEL_PLAN) and PANEL_PLAN[len(rows)]==key,"panel_position")
    groups={}
    for idx,row in enumerate(rows):
        k=PANEL_PLAN[idx]
        check(type(row) is list and len(row)==2 and row[0]==k and type(row[1]) is str,"panel_sequence")
        groups[k]=batch_group(k,row[1].encode("ascii"),rx)
    for k in PANEL_PLAN[len(rows):]:
        groups[k]=missing(k,reason if k==key else "Non richiesto")
    return groups

def panel_groups(rows,rx=None):
    check(type(rows) is list and len(rows)==len(PANEL_PLAN),"incomplete_panel")
    result={}
    for key,row in zip(PANEL_PLAN,rows,strict=True):
        check(type(row) is list and len(row)==2 and row[0]==key and type(row[1]) is str,"panel_sequence")
        result[key]=batch_group(key,row[1].encode("ascii"),rx)
    return result
