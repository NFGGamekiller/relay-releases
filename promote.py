"""Verify a binary-only handoff and publish its immutable release before its channel pointer."""
import argparse, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
ROOT=Path(__file__).resolve().parent
def order(version):
    match=re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(beta|dev)\.([1-9]\d*))?",version)
    if not match: raise ValueError("Invalid version")
    lane=match[4];return tuple(map(int,match.group(1,2,3)))+({None:2,"beta":1,"dev":0}[lane],int(match[5] or 0))
def manifest(path,key):
    envelope=json.loads(path.read_bytes());raw=envelope["payload"].encode()
    key.verify(bytes.fromhex(envelope["signature"]),b"RELAY-FEED-v1\0"+raw)
    p=json.loads(raw);rank=order(p["version"])[3]
    if p["channel"]!=["development","beta","stable"][rank] or p["os"]!="windows" or p["arch"]!="x86_64" or p["schema"]!=1:
        raise ValueError("Unexpected channel or platform")
    key.verify(bytes.fromhex(p["signature"]),b"RELAY-MSI-v1\0"+bytes.fromhex(p["sha256"]))
    return p
def gh(*args,**kw):
    return subprocess.run(["gh","release",*map(str,args),"--repo",os.environ["GITHUB_REPOSITORY"]],check=True,**kw)
def main(delivery):
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex((ROOT/"public-key.hex").read_text().strip()))
    p=manifest(delivery/"channel.json",key);v=p["version"];lane=p["channel"];package=delivery/f"RELAY-{v}-windows-x64.msi"
    if package.stat().st_size!=p["size"] or hashlib.file_digest(package.open("rb"),"sha256").hexdigest()!=p["sha256"]:raise ValueError("Package digest mismatch")
    checksums = [f'{p["sha256"]}  {package.name}']
    extras = []
    if "setup_sha256" in p:
        setup = delivery / f"RELAY-{v}-Setup.exe"
        with setup.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest != p["setup_sha256"] or setup.stat().st_size != p["setup_size"]:
            raise ValueError("Setup executable differs from the signed manifest")
        checksums.append(f"{digest}  {setup.name}")
        extras.append(setup)
    if (delivery/(package.name+".sig")).read_text().strip()!=p["signature"] or (delivery/"SHA256SUMS.txt").read_text().splitlines()!=checksums:raise ValueError("Detached verification files differ")
    tag="v"+v;feed="feed-"+lane
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d);notes=tmp/"notes.md";notes.write_text(p["notes"],encoding="utf-8")
        # An API error must never be interpreted as an empty feed. The list call checks authority and connectivity.
        tags={r["tagName"] for r in json.loads(gh("list","--limit","1000","--json","tagName",capture_output=True,text=True).stdout)}
        if feed in tags:
            gh("download",feed,"--pattern","channel.json","--dir",tmp);previous=manifest(tmp/"channel.json",key)
            if previous["channel"]!=lane or order(v)<order(previous["version"]):raise ValueError("Refusing an older channel pointer")
            if previous["version"]==v and previous["sha256"]!=p["sha256"]:raise ValueError("Published versions are immutable")
        if tag in tags:
            existing=tmp/"immutable";existing.mkdir()
            gh("download",tag,"--pattern","channel.json","--dir",existing)
            if manifest(existing/"channel.json",key)!=p:raise ValueError("Version already exists with different contents")
        else:
            args=["create",tag,package,*extras,delivery/"channel.json",delivery/(package.name+".sig"),delivery/"SHA256SUMS.txt","--title","RELAY "+v,"--notes-file",notes]
            if lane!="stable":args+=["--prerelease","--latest=false"]
            gh(*args)
        if feed in tags:gh("upload",feed,delivery/"channel.json","--clobber")
        else:gh("create",feed,delivery/"channel.json","--title",lane.title()+" update feed","--notes","Signed metadata for the RELAY "+lane+" channel.","--prerelease","--latest=false")
    print(f"Published {v} to {lane}")
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("delivery",type=Path);main(ap.parse_args().delivery)
