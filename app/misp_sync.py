import os,json
from pathlib import Path
from pymisp import PyMISP
def sync():
 url,key=os.getenv("MISP_URL"),os.getenv("MISP_API_KEY")
 if not url or not key: return {"status":"skipped","reason":"Set MISP_URL and MISP_API_KEY"}
 misp=PyMISP(url,key,ssl=os.getenv("MISP_VERIFY_TLS","false").lower()=="true")
 attrs=misp.search(controller="attributes",type_attribute=["ip-src","ip-dst","domain","hostname","url","sha256"],to_ids=True,pythonify=True)
 p=Path(os.getenv("IOC_FILE","/app/data/iocs/iocs.json")); old=json.loads(p.read_text()) if p.exists() else []
 for a in attrs: old.append({"type":a.type,"value":a.value,"source":"MISP","description":a.comment or "Imported from MISP","mitre":[]})
 unique={(x["type"],x["value"]):x for x in old if x.get("value")}
 p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(list(unique.values()),indent=2))
 return {"status":"ok","imported":len(attrs),"total":len(unique)}
