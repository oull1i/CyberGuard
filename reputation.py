"""Optional Google Web Risk Lookup integration; opt-in only, never visit submitted URLs."""
from __future__ import annotations
import getpass
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler, Request
from analyzer import parse_url

ENDPOINT="https://webrisk.googleapis.com/v1/uris:search"
TYPES=("SOCIAL_ENGINEERING","MALWARE","UNWANTED_SOFTWARE")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def fetch(url: str, key: str) -> dict:
    params=[("threatTypes",t) for t in TYPES]+[("uri",url),("key",key)]
    request=Request(ENDPOINT+"?"+urlencode(params),headers={"Accept":"application/json"})
    opener=build_opener(ProxyHandler({}),NoRedirect())
    with opener.open(request,timeout=8) as response:
        raw=response.read(65537)
    if len(raw)>65536:
        raise ValueError("Provider response exceeds limit.")
    return json.loads(raw)


class Reputation:
    def __init__(self, transport=fetch):
        self.transport=transport
        self.cache={}

    def lookup(self, url: object, *, consent: bool=False, key: str|None=None) -> dict:
        parsed=parse_url(url)
        result={"provider":"Google Web Risk Lookup","status":"not_requested","threat_types":[],
                "note":"Provider evidence only; no match does not establish safety. Original score unchanged."}
        if consent is not True:
            return result
        key=key or os.environ.get("WEB_RISK_API_KEY")
        if not key:
            return {**result,"status":"not_configured"}
        # Keep only a digest and positive response in the current process.
        digest=hashlib.sha256(parsed.raw.encode()).hexdigest()
        now=time.time()
        self.cache={k:v for k,v in self.cache.items() if v[0]>now}
        if digest in self.cache:
            return {**self.cache[digest][1],"cached":True}
        try:
            payload=self.transport(parsed.raw,key)
            if payload=={}:
                return {**result,"status":"no_match","cached":False}
            threat=payload["threat"]
            types=threat["threatTypes"]
            expires=threat["expireTime"]
            if not isinstance(types,list) or not types or any(t not in TYPES for t in types):
                raise ValueError("Unexpected threat types.")
            dt=datetime.fromisoformat(expires.replace("Z","+00:00"))
            if dt.tzinfo is None or dt.timestamp()<=now:
                raise ValueError("Invalid provider expiry.")
            answer={**result,"status":"match","threat_types":sorted(set(types)),
                    "expires_at":dt.astimezone(timezone.utc).isoformat(),"cached":False}
            if len(self.cache)>=1024:
                self.cache.pop(next(iter(self.cache)))
            self.cache[digest]=(dt.timestamp(),answer)
            return answer
        except Exception:
            # Never expose provider exception messages: URLs/keys may be present.
            return {**result,"status":"unavailable","cached":False}


def main():
    print("Optional Google Web Risk. The COMPLETE URL (including query) is sent to Google only after consent.")
    print("Use only authorized non-sensitive URLs. An API key and provider billing/quota may be required.")
    client=Reputation()
    while True:
        try:
            url=getpass.getpass("URL (blank to exit): ")
            if not url:
                return
            consent=input("Send this URL to Google? Type YES: ")=="YES"
            print(json.dumps(client.lookup(url,consent=consent),indent=2))
        except ValueError:
            print("Invalid URL.")
        except (EOFError,KeyboardInterrupt):
            return


if __name__=="__main__":
    main()
