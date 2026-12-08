#!/usr/bin/env python3
"""Anonymous registry lookup: prints ref, status, digest, platforms. Saves raw manifest JSON + headers.
usage: regdigest.py RAWDIR ref [ref ...]   (ref = host/repo:tag; Docker Hub refs without host allowed)
"""
import sys, json, re, urllib.request, urllib.error, urllib.parse, os, hashlib

UA = "msc-measure-script"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])

def parse(ref):
    name, tag = ref.rsplit(":", 1) if ":" in ref.split("/")[-1] else (ref, "latest")
    parts = name.split("/")
    if "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
        host, repo = parts[0], "/".join(parts[1:])
        if host == "docker.io":
            host = "registry-1.docker.io"
            if "/" not in repo:
                repo = "library/" + repo
    else:
        host, repo = "registry-1.docker.io", name
        if "/" not in repo:
            repo = "library/" + repo
    return host, repo, tag

def req(url, method="GET", headers=None):
    h = {"User-Agent": UA}
    h.update(headers or {})
    r = urllib.request.Request(url, method=method, headers=h)
    try:
        resp = urllib.request.urlopen(r, timeout=30)
        return resp.status, {k.lower():v for k,v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower():v for k,v in e.headers.items()}, e.read()

def token_for(host, repo, www):
    m = dict(re.findall(r'(\w+)="([^"]*)"', www or ""))
    if "realm" not in m:
        return None
    q = {"scope": f"repository:{repo}:pull"}
    if "service" in m:
        q["service"] = m["service"]
    st, _, body = req(m["realm"] + "?" + urllib.parse.urlencode(q))
    if st != 200:
        return None
    j = json.loads(body)
    return j.get("token") or j.get("access_token")

def lookup(ref, rawdir):
    host, repo, tag = parse(ref)
    url = f"https://{host}/v2/{repo}/manifests/{tag}"
    hdr = {"Accept": ACCEPT}
    st, h, body = req(url, "GET", hdr)
    if st == 401:
        tok = token_for(host, repo, h.get("www-authenticate"))
        if tok:
            hdr["Authorization"] = "Bearer " + tok
            st, h, body = req(url, "GET", hdr)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{host}_{repo}_{tag}")
    with open(os.path.join(rawdir, f"img_{safe}.json"), "wb") as f:
        f.write(body)
    with open(os.path.join(rawdir, f"img_{safe}.headers.json"), "w") as f:
        json.dump({"url": url, "status": st, "headers": h}, f, indent=1)
    if st != 200:
        return {"ref": ref, "status": st, "digest": "", "mediaType": "", "platforms": ""}
    dig = h.get("docker-content-digest") or ""
    calc = "sha256:" + hashlib.sha256(body).hexdigest()
    j = json.loads(body)
    mt = j.get("mediaType") or h.get("content-type", "")
    plats = []
    for m in j.get("manifests", []):
        p = m.get("platform") or {}
        if p.get("os") == "unknown":
            continue  # attestation manifests
        s = f"{p.get('os')}/{p.get('architecture')}" + (f"/{p['variant']}" if p.get("variant") else "")
        plats.append(s)
    if not j.get("manifests"):
        # single manifest: fetch config for platform
        cfg = j.get("config", {}).get("digest")
        if cfg:
            st2, _, b2 = req(f"https://{host}/v2/{repo}/blobs/{cfg}", "GET", {k: v for k, v in hdr.items() if k != "Accept"})
            if st2 == 200:
                c = json.loads(b2)
                plats.append(f"{c.get('os')}/{c.get('architecture')} (single manifest)")
    return {"ref": ref, "status": st, "digest": dig or calc, "header_digest": dig, "calc_digest": calc,
            "mediaType": mt, "platforms": " ".join(plats)}

if __name__ == "__main__":
    rawdir = sys.argv[1]
    for ref in sys.argv[2:]:
        print(json.dumps(lookup(ref, rawdir)))
