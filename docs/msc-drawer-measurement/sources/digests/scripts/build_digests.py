#!/usr/bin/env python3
import csv, json, gzip, os, sys, datetime, re
sys.path.insert(0, os.path.dirname(__file__))
from regdigest import lookup

RAW = "/private/tmp/claude-501/s/326614501222/scratchpad/meas/digests-raw"
CAND = "/Users/fbk/Downloads/MSC-Drawer-paper/tools/micro-id-gym/docs/msc-drawer-measurement/CANDIDATES.csv"
OUT = "/private/tmp/claude-501/s/326614501222/scratchpad/meas/digests.csv"
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def J(name):
    b = open(os.path.join(RAW, name), "rb").read()
    if b[:2] == b"\x1f\x8b":
        b = gzip.decompress(b)
    return json.loads(b)

def rel(pos, repo):
    return J(f"gh_release_{pos}_{repo.replace('/', '_')}.json")

# position -> (chosen ref, note); extra refs looked up for the note
APPS = {
 1: ("registry.librechat.ai/librechat-ai/librechat:v0.8.9", ["ghcr.io/librechat-ai/librechat:v0.8.9", "registry.librechat.ai/librechat-ai/librechat-api:v0.8.9"],
     "Project registry (docker-compose at tag uses registry.librechat.ai/librechat-ai/librechat-dev:latest); same digest on ghcr.io/librechat-ai/librechat:v0.8.9; GitHub release v0.8.9 is flagged PRERELEASE"),
 2: ("docker.io/b3log/siyuan:v3.8.12", [], "Docker Hub image documented in README; tag without v does not exist"),
 3: ("ghcr.io/gethomepage/homepage:v2.9.1", [], "README/compose: ghcr.io/gethomepage/homepage"),
 4: ("docker.io/onyxdotapp/onyx-backend:v5.2.0", ["docker.io/onyxdotapp/onyx-web-server:v5.2.0"],
     "deployment/docker_compose at tag: onyxdotapp/onyx-backend (also onyx-web-server, onyx-model-server)"),
 5: ("docker.io/archivebox/archivebox:0.9.77", ["ghcr.io/archivebox/archivebox:0.9.77"], "compose default archivebox/archivebox; tag without v; identical digest on ghcr.io"),
 6: ("docker.io/henrygd/beszel:0.21.2", [], "hub image (agent is henrygd/beszel-agent); tag without v"),
 7: ("docker.io/lissy93/dashy:4.10.0", ["ghcr.io/lissy93/dashy:4.10.0"], "identical digest on ghcr.io/lissy93/dashy:4.10.0"),
 8: ("ghcr.io/duartesantos8/opengym-api:1.4.6", ["ghcr.io/duartesantos8/opengym-web:1.4.6"], "compose: opengym-api/-web/-mcp; tag without v (release notes cite opengym-api:1.4.6)"),
 9: ("docker.io/mauriceboe/trek:5.2.2", [], "README/compose image namespace is mauriceboe/trek (not liketrek); tag without v"),
 10: ("docker.io/rommapp/romm:5.5.2", [], "examples/docker-compose.example.yml: rommapp/romm"),
 11: ("docker.io/flashcatcloud/nightingale:9.4.0", [], "goreleaser docker_manifests flashcatcloud/nightingale:{{.Version}}; tag without v"),
 12: ("ghcr.io/twin/gatus:v5.38.0", ["docker.io/twinproduction/gatus:v5.38.0"], "identical digest on docker.io/twinproduction/gatus:v5.38.0"),
 13: ("docker.io/jvmilazz0/kavita:0.9.1", ["ghcr.io/kareadita/kavita:0.9.1"],
     "VERSION MISMATCH: no image tag 0.9.1.4/v0.9.1.4 on Docker Hub or ghcr; stable tag 0.9.1 (= latest, pushed 2026-09-02, same day as release v0.9.1.4) used; ghcr.io/kareadita/kavita:0.9.1 identical"),
 14: ("docker.io/sissbruecker/linkding:1.47.0", [], "tag without v"),
 15: ("docker.io/wealthfolio/wealthfolio:3.13.1", [], "tag without v"),
 16: ("ghcr.io/beenuar/aisoc-core-api:v24.4.0", ["ghcr.io/beenuar/aisoc-web:v24.4.0"],
     "compose at tag: ~16 ghcr.io/beenuar/aisoc-* images tagged ${AISOC_VERSION}; core-api recorded"),
 17: ("docker.io/bellamy/wallos:5.13.1", [], "tag without v"),
 18: ("ghcr.io/nicotsx/zerobyte:v0.46.0", [], "compose at tag references older tag; v-prefixed tag exists"),
 19: ("ghcr.io/bookorbit/bookorbit:3.12.0", [], "release notes: docker pull ghcr.io/bookorbit/bookorbit:3.12.0; tag without v"),
 20: ("docker.io/codewithcj/sparkyfitness_server:v1.13.2", ["docker.io/codewithcj/sparkyfitness:v1.13.2"],
     "docker/docker-compose.prod.yml: codewithcj/sparkyfitness (frontend) + sparkyfitness_server (backend, recorded) + sparkyfitness_garmin"),
 21: ("docker.io/crocodilestick/calibre-web-automated:v4.0.8", [], ""),
 22: ("docker.io/mayswind/ezbookkeeping:2.2.0", [], "tag without v"),
 23: ("ghcr.io/withcoral/coral:1.14.0", ["ghcr.io/withcoral/coral-web:1.14.0"],
     "release asset images.txt pins coral:1.14.0@this digest (and coral-web); NO linux/arm64"),
 24: ("ghcr.io/grimmory-tools/grimmory:v3.5.1", ["docker.io/grimmory/grimmory:v3.5.1"], "README compose uses grimmory/grimmory; identical digest"),
 25: ("ghcr.io/muety/wakapi:2.19.0", [], "README: ghcr.io/muety/wakapi"),
 26: ("ghcr.io/skyhook-io/radar:1.23.1", [], "Helm chart values image ghcr.io/skyhook-io/radar (chart appVersion tag, no v); primary install is kubectl plugin/Helm"),
 27: ("docker.io/daveearley/hi.events-all-in-one:v2.2.0", [], "README Docker Hub badge; all-in-one image"),
 28: ("ghcr.io/seanmorley15/adventurelog:v0.14.0", [], "compose: ghcr.io/seanmorley15/adventurelog"),
 29: ("ghcr.io/fuzzygrim/yamtrack:0.26.3", [], "tag without v"),
 30: ("docker.io/diocrafts/oxicloud:0.10.1", [], "tag without v"),
}

def short(r):
    return r["digest"]

rows = []
cands = list(csv.DictReader(open(CAND)))
for c in cands:
    pos, name, ver, typ = int(c["position"]), c["name"], c["version"], c["type"]
    row = dict(type=typ, position=pos, name=name, version=ver, artifact="", digest_algorithm="", digest="",
               platforms_or_files="", checked_utc="", note="")
    if typ == "application":
        ref, extra, note = APPS[pos]
        r = lookup(ref, RAW)
        row["checked_utc"] = now()
        row["artifact"] = ref
        if r["status"] == 200:
            row.update(digest_algorithm="sha256", digest=r["digest"], platforms_or_files=r["platforms"])
            mt = r["mediaType"].split("/")[-1]
            note = f"{mt}; " + note
        else:
            note = f"HTTP {r['status']}; " + note
        exs = []
        for e in extra:
            x = lookup(e, RAW)
            exs.append(f"{e}={x['digest'] or 'HTTP ' + str(x['status'])}")
        if exs:
            note += "; also: " + "; ".join(exs)
        d = rel(pos, name)
        if d.get("prerelease") and "PRERELEASE" not in note:
            note += "; GitHub release is prerelease"
        row["note"] = note
    else:
        row["checked_utc"] = None
        src = c["source"].split(" ")[0]
        if src == "PyPI":
            fn = f"pypi_{name}_{ver}.json"
            d = J(fn)
            files = d["urls"]
            whl = [f for f in files if f["packagetype"] == "bdist_wheel"]
            sd = [f for f in files if f["packagetype"] == "sdist"]
            w = next((f for f in whl if f["filename"].endswith("py3-none-any.whl")), whl[0] if whl else None)
            row["artifact"] = f"pypi:{d['info']['name']}=={d['info']['version']}"
            row["digest_algorithm"] = "sha256"
            row["digest"] = (w["digests"]["sha256"] if w else "")
            row["platforms_or_files"] = (w["filename"] if w else "no wheel") + " | sdist " + (sd[0]["filename"] + " sha256=" + sd[0]["digests"]["sha256"] if sd else "none")
            row["note"] = "digest = wheel sha256; sdist sha256 in platforms_or_files" + ("" if d["info"]["version"] == ver else f"; VERSION MISMATCH registry={d['info']['version']}")
            if any(f.get("yanked") for f in files):
                row["note"] += "; YANKED"
        elif src == "npm":
            fn = f"npm_{name.replace('@', '').replace('/', '-')}_{ver}.json"
            d = J(fn)
            row["artifact"] = f"npm:{d['name']}@{d['version']}"
            row["digest_algorithm"] = "sha512 (SRI)"
            row["digest"] = d["dist"]["integrity"]
            row["platforms_or_files"] = os.path.basename(d["dist"]["tarball"])
            row["note"] = f"dist.shasum(sha1)={d['dist']['shasum']}" + ("" if d["version"] == ver else f"; VERSION MISMATCH registry={d['version']}")
            if d.get("deprecated"):
                row["note"] += "; DEPRECATED: " + d["deprecated"][:80]
        elif src == "Go":
            mod = {"github.com/go-pkgz/auth/provider": "github.com/go-pkgz/auth"}.get(name, name)
            fn = {"github.com/dghubble/gologin/v2": "gosum_gologin_v2.5.0.txt",
                  "github.com/goincremental/negroni-oauth2": "gosum_negroni-oauth2.txt",
                  "github.com/go-pkgz/auth/provider": "gosum_go-pkgz-auth_v1.31.0.txt",
                  "github.com/gobuild/oauth2": "gosum_gobuild-oauth2.txt"}[name]
            t = open(os.path.join(RAW, fn)).read().splitlines()
            h1 = [l.split()[2] for l in t if l.startswith(f"{mod} {ver} ")]
            gm = [l.split()[2] for l in t if l.startswith(f"{mod} {ver}/go.mod ")]
            row["artifact"] = f"go:{mod}@{ver}"
            row["digest_algorithm"] = "h1 (go dirhash sha256)"
            row["digest"] = h1[0] if h1 else ""
            row["platforms_or_files"] = f"go.mod h1={gm[0] if gm else ''}"
            note = "sum.golang.org lookup record " + t[0]
            if name != mod:
                note += f"; listed name is package {name} inside module {mod} (module path has no /v2 suffix: go.mod 'module {mod}'; /v2 exists separately with versions v2.x only, sum.golang.org 404 for /v2@{ver})"
            if ver.startswith("v0.0.0-"):
                note += "; untagged pseudo-version"
            row["note"] = note
        elif src == "Maven":
            g, a = name.split(":")
            base = f"maven_{a}_{ver}"
            def rd(ext):
                p = os.path.join(RAW, f"{base}.{ext}")
                return open(p).read().split()[0].strip() if os.path.exists(p) else None
            row["artifact"] = f"maven:{g}:{a}:{ver} ({a}-{ver}.jar)"
            row["digest_algorithm"] = "sha1"
            row["digest"] = rd("jar.sha1")
            parts = [f"pom.sha1={rd('pom.sha1')}"]
            for ext in ("jar.sha256", "jar.sha512", "pom.sha256", "pom.sha512"):
                v = rd(ext)
                if v:
                    parts.append(f"{ext}={v}")
            row["platforms_or_files"] = "; ".join(parts)
            row["note"] = "Central publishes sha256/sha512 too" if rd("jar.sha256") else "Central publishes only .sha1/.md5 for this version (no .sha256/.sha512)"
        elif src == "NuGet":
            short_ = {"Microsoft.AspNetCore.Authentication.OpenIdConnect": "aspnetcore-oidc",
                      "Microsoft.AspNetCore.Authentication.OAuth": "aspnetcore-oauth",
                      "Microsoft.Owin.Security.OpenIdConnect": "owin-oidc",
                      "OpenIddict.Client.AspNetCore": "openiddict-client-aspnetcore"}[name]
            reg = J(f"nuget_{short_}_{ver}.json")
            cat = J(f"nuget_{short_}_{ver}_catalog.json")
            row["artifact"] = f"nuget:{cat['id']}/{cat['version']} ({cat['id'].lower()}.{cat['version']}.nupkg)"
            row["digest_algorithm"] = cat.get("packageHashAlgorithm", "SHA512") + " (base64)"
            row["digest"] = cat["packageHash"]
            row["platforms_or_files"] = f"packageSize={cat.get('packageSize')}"
            row["note"] = f"catalog entry {reg['catalogEntry']}; listed={reg.get('listed')}; published={reg.get('published')}" + ("" if cat["version"] == ver else f"; VERSION MISMATCH {cat['version']}")
        elif src == "Packagist":
            d = J(f"packagist_{name.replace('/', '_')}.json")
            vs = d["packages"][name]
            v = next((x for x in vs if x["version"] == ver), None)
            row["artifact"] = f"packagist:{name}:{ver}"
            if v:
                ds = v.get("dist", {}).get("shasum", "")
                row["digest_algorithm"] = "git commit sha1 (dist.reference)" if not ds else "sha1 (dist.shasum)"
                row["digest"] = v["dist"]["reference"] if not ds else ds
                row["platforms_or_files"] = f"dist={v['dist'].get('url')}; source.reference={v['source']['reference']}"
                row["note"] = f"dist.shasum {'empty' if not ds else '=' + ds}; dist.reference={v['dist']['reference']}; source.reference==dist.reference: {v['source']['reference'] == v['dist']['reference']}; no archive hash published by Packagist"
            else:
                row["note"] = "VERSION NOT FOUND; available: " + ",".join(x["version"] for x in vs[:5])
        elif src == "RubyGems":
            d = J(f"rubygems_{name}_{ver}.json")
            row["artifact"] = f"rubygems:{d.get('name', name)}-{d['number']}.gem"
            row["digest_algorithm"] = "sha256"
            row["digest"] = d["sha"]
            row["platforms_or_files"] = f"platform={d.get('platform')}; created_at={d.get('created_at')}"
            row["note"] = ("" if d["number"] == ver else f"VERSION MISMATCH registry={d['number']}") + ("; YANKED" if d.get("yanked") else "")
        # checked time = raw file mtime
        row["checked_utc"] = "see raw-file mtime"
    rows.append(row)

# library checked_utc: fetch timestamp recorded from raw mtimes (approx) -> use build time of the raw fetch session
lib_ts = os.environ.get("LIB_TS", "")
for r in rows:
    if r["checked_utc"] == "see raw-file mtime":
        r["checked_utc"] = lib_ts

with open(OUT, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["type", "position", "name", "version", "artifact", "digest_algorithm", "digest", "platforms_or_files", "checked_utc", "note"])
    w.writeheader()
    w.writerows(rows)
print(len(rows), "rows")
