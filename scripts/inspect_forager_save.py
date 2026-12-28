#!/usr/bin/env python3
import base64, json, re, struct, zlib
from pathlib import Path

ROOT=Path(".")
FILES=[
 "novo/saveData2/Data.cin",
 "novo/saveData2/Zones/Forager.main.cin",
 "novo/saveData2/coop_guests/pavan.cin",
]

def parse_cin(path):
    b=Path(path).read_bytes()
    if b[:4] != b"cndr":
        raise ValueError(f"{path}: bad magic")
    count=struct.unpack_from("<I",b,6)[0]
    chunks=[]
    for i in range(count):
        p=10+12*i
        tag=b[p:p+4]
        size,off=struct.unpack_from("<II",b,p+4)
        payload=b[off:off+size]
        if len(payload)!=size:
            raise ValueError(f"{path}: truncated {tag!r}")
        try:
            dec=zlib.decompress(payload)
            compressed=True
        except zlib.error:
            dec=payload
            compressed=False
        chunks.append({
            "tag":tag.decode("latin1"),
            "stored_size":size,
            "offset":off,
            "compressed":compressed,
            "data":dec,
        })
    return b,chunks

def strings(data):
    out=[]
    for m in re.finditer(rb"[ -~]{4,}",data):
        try: s=m.group().decode("ascii")
        except: continue
        out.append({"offset":m.start(),"text":s})
    return out

report={}
for file in FILES:
    raw,chunks=parse_cin(file)
    entry={"file_size":len(raw),"chunks":[]}
    for c in chunks:
        blob=c["data"]
        rec={k:v for k,v in c.items() if k!="data"}
        rec["decoded_size"]=len(blob)
        rec["strings"]=strings(blob)
        if c["tag"].startswith("KEY") and len(blob)>=4:
            rec["key_count"]=struct.unpack_from("<I",blob,0)[0]
            rec["key_blob_hex"]=blob.hex()
        if c["tag"].startswith("GLO"):
            rec["hexdump_sections"]=[]
            for start in (0,32,64,720,760,780,790,800,840,900,1000):
                if start<len(blob):
                    rec["hexdump_sections"].append({"offset":start,"hex":blob[start:start+128].hex()})
            rec["land_fields"]=[]
            for ix in (43,44,45):
                needle=struct.pack("<H",ix)
                poss=[m.start() for m in re.finditer(re.escape(needle),blob)]
                rec["land_fields"].append({"key_id":ix,"occurrences":poss})
        if c["tag"].startswith("DAT"):
            rec["hex_head"]=blob[:2048].hex()
            rec["hex_tail"]=blob[-1024:].hex()
        entry["chunks"].append(rec)
    report[file]=entry
Path("reports").mkdir(exist_ok=True)
Path("reports/inspection.json").write_text(json.dumps(report,ensure_ascii=False,indent=2))
print("INSPECTION_OK", [(f,report[f]["file_size"],[(c["tag"],c["stored_size"],c["decoded_size"]) for c in report[f]["chunks"]]) for f in FILES])
