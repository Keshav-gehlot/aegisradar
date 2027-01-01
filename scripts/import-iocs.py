"""Import a local JSON IOC feed into the localhost AegisRadar API only."""
from __future__ import annotations
import argparse, ipaddress, json, os, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path
from datetime import datetime

def validate_api_url(value:str)->str:
    parsed=urllib.parse.urlparse(value)
    if parsed.scheme!="http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be http:// loopback without credentials")
    try: loopback=ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError: loopback=parsed.hostname.lower()=="localhost"
    if not loopback or parsed.query or parsed.fragment:
        raise ValueError("remote API targets are blocked; use localhost or 127.0.0.1")
    return value.rstrip("/")

def normalize_record(record,line):
    if not isinstance(record,dict): raise ValueError(f"record {line} must be a JSON object")
    kind=record.get("indicator_type",record.get("type"))
    required=("value","source","confidence","first_seen","expires_at")
    missing=[key for key in required if key not in record]
    if not kind or missing: raise ValueError(f"record {line} missing type or: {', '.join(missing)}")
    if not isinstance(record["value"],str) or not isinstance(record["source"],str):
        raise ValueError(f"record {line} type/value/source fields must be strings")
    confidence=record["confidence"]
    if isinstance(confidence,bool) or not isinstance(confidence,int) or not 0<=confidence<=100:
        raise ValueError(f"record {line} confidence must be an integer from 0 to 100")
    for key in ("first_seen","expires_at"):
        value=record[key]
        if not isinstance(value,str): raise ValueError(f"record {line} {key} must be ISO-8601")
        try: parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
        except ValueError as exc: raise ValueError(f"record {line} invalid {key}") from exc
        if parsed.tzinfo is None: raise ValueError(f"record {line} {key} requires timezone")
    if datetime.fromisoformat(record["expires_at"].replace("Z","+00:00")) <= datetime.fromisoformat(record["first_seen"].replace("Z","+00:00")):
        raise ValueError(f"record {line} expires_at must be later than first_seen")
    reference=record.get("reference","")
    if not isinstance(reference,str): raise ValueError(f"record {line} reference must be a string")
    return {"indicator_type":kind,"value":record["value"],"source":record["source"],
            "confidence":confidence,"first_seen":record["first_seen"],
            "expires_at":record["expires_at"],"reference":reference}

def load_feed(path:Path):
    try: data=json.loads(path.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: raise ValueError(f"Unable to read feed: {exc}") from exc
    if not isinstance(data,list) or not data: raise ValueError("IOC feed must be a non-empty JSON array")
    return [normalize_record(item,index) for index,item in enumerate(data,1)]

def submit(base_url,token,record):
    request=urllib.request.Request(base_url+"/api/v1/iocs",
        data=json.dumps(record,separators=(",",":")).encode(),
        headers={"Content-Type":"application/json","X-Aegis-API-Key":token},method="POST")
    with urllib.request.urlopen(request,timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feed",type=Path)
    parser.add_argument("--api-url",default=os.getenv("AEGIS_API_URL","http://127.0.0.1:8000"))
    parser.add_argument("--dry-run",action="store_true")
    args=parser.parse_args()
    try:
        base=validate_api_url(args.api_url)
        records=load_feed(args.feed)
        if args.dry_run:
            print(f"Validated {len(records)} IOC records; no network requests made.")
            return 0
        token=os.getenv("AEGIS_API_TOKEN","")
        if len(token)<32: raise ValueError("Set AEGIS_API_TOKEN to the local API token (at least 32 characters)")
        inserted=duplicates=0
        for record in records:
            result=submit(base,token,record)
            if result.get("duplicate"): duplicates+=1
            else: inserted+=1
        print(f"IOC import complete: {inserted} inserted, {duplicates} duplicates.")
        return 0
    except (OSError,ValueError,urllib.error.URLError) as exc:
        print(f"IOC import failed: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__": raise SystemExit(main())
