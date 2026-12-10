"""Single-VPS worker. Sent over authenticated SSH, receives settings only on stdin."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import ipaddress
import itertools
import json
import os
import platform
import re
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen


VERSION = "v3.12.0"
ARCHIVES = {
    "x86_64": ("amd64", "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2"),
    "aarch64": ("arm64", "0c86dbb958849a92f0c80203267b74055cb1783066fba5570784ab30b82d10c3"),
}
PANEL_DIR = Path("/usr/local/x-ui")
DB = Path("/etc/x-ui/x-ui.db")
UNIT = Path("/etc/systemd/system/x-ui.service")
MENU = Path("/usr/bin/x-ui")
STATE = Path("/var/lib/codex-3x-ui")
ACME = Path("/etc/codex-3x-ui/acme")
TIMER = "codex-3x-ui-renew"


class Fault(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def run(args, code, timeout=45, *, ok=True, data=None):
    try:
        result = subprocess.run([str(a) for a in args], input=data or b"", stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout,
                                env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive"))
    except (OSError, subprocess.TimeoutExpired):
        raise Fault(code) from None
    if ok and result.returncode:
        raise Fault(code)
    return result


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data.encode())
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def unit_active(unit):
    return run(["systemctl", "is-active", "--quiet", unit], "SYSTEMD", ok=False).returncode == 0


def exists():
    if any(os.path.lexists(p) for p in (PANEL_DIR, DB.parent, UNIT, MENU)):
        return True
    unit = run(["systemctl", "show", "-p", "LoadState", "--value", "x-ui.service"], "SYSTEMD", ok=False)
    return unit.stdout.strip() not in (b"", b"not-found")


def docker_install():
    if not shutil.which("docker"):
        return None
    listing=run(["docker","ps","-a","--format","{{.Image}}\t{{.State}}"],"DOCKER",timeout=8,ok=False)
    for row in listing.stdout.decode(errors="replace").splitlines():
        image, sep, state = row.partition("\t")
        repo = image.split("@",1)[0].split(":",1)[0]
        if sep and repo in ("ghcr.io/mhsanaei/3x-ui","mhsanaei/3x-ui","docker.io/mhsanaei/3x-ui"):
            return {"kind":"existing","distribution":"Docker","running":state=="running"}
    return None


def settings():
    if not DB.is_file():
        return {}
    try:
        with contextlib.closing(sqlite3.connect(DB.as_uri()+"?mode=ro", uri=True, timeout=4)) as db:
            return dict(db.execute("SELECT key,value FROM settings WHERE key IN "
                                   "('webPort','webBasePath','webCertFile','webKeyFile','webListen','subEnable','subPort','subListen','mcpEnable')"))
    except sqlite3.Error:
        return {}


def status():
    cfg = settings()
    version = ""
    if (PANEL_DIR / "x-ui").is_file():
        raw = run([PANEL_DIR / "x-ui", "-v"], "VERSION", ok=False).stdout.decode(errors="replace")
        found = re.search(r"(?<!\d)v?(\d+\.\d+\.\d+(?:[-+][a-zA-Z0-9.-]+)?)", raw)
        version = "v"+found[1] if found else ""
    port = str(cfg.get("webPort", ""))
    path = str(cfg.get("webBasePath", ""))
    def cert_path(key):
        value = str(cfg.get(key, ""))
        return value if value.startswith("/") and not any(ord(c)<32 for c in value) else ""
    cert, key = cert_path("webCertFile"), cert_path("webKeyFile")
    leaf = ""
    if cert:
        try:
            with open(cert,encoding="ascii") as f:
                pem=f.read(128_000).partition("-----END CERTIFICATE-----")
            if pem[1]:
                leaf=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[0]+pem[1])).hexdigest()
        except (OSError,ValueError):
            pass
    sub = str(cfg.get("subPort", ""))
    return {"running": unit_active("x-ui"), "version": version, "port": int(port) if port.isdigit() and 0<int(port)<65536 else None,
            "path": "/"+path.strip("/")+"/" if path.strip("/") and re.fullmatch(r"/?[\w.~-]+(?:/[\w.~-]+)*/?", path, re.ASCII) else ("/" if path=="/" else ""),
            "cert": cert, "key": key, "leaf": leaf, "subPort": int(sub) if str(cfg.get("subEnable")).lower() in ("true","1") and sub.isdigit() else None,
            "renewal": bool(cert and cert.startswith(str(ACME)+"/live/") and unit_active(TIMER+".timer"))}


def ensure_ports(d):
    for port, code in [(80,"PORT80_BUSY"), (d["panelPort"],"PANEL_PORT_BUSY")]:
        if run(["ss", "-Hltn", "sport", "=", ":"+str(port)], "PORT_CHECK").stdout.strip():
            raise Fault(code)


def allow_port(port, enabled):
    if not enabled or not shutil.which("ufw"):
        return
    state = run(["ufw", "status"], "UFW").stdout
    if b"Status: active" in state:
        run(["ufw", "allow", str(port)+"/tcp"], "UFW")


def write_settings(fields):
    with contextlib.closing(sqlite3.connect(DB.as_uri()+"?mode=rw",uri=True,timeout=4)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        for name,value in fields.items():
            count=db.execute("UPDATE settings SET value=? WHERE key=?",(value,name)).rowcount
            if count==0:
                db.execute("INSERT INTO settings (key,value) VALUES (?,?)",(name,value))
            elif count!=1:
                raise Fault("CONFIG")
        if any(db.execute("SELECT value FROM settings WHERE key=?",(k,)).fetchone()!=(v,) for k,v in fields.items()):
            raise Fault("CONFIG")


def configure_subscriptions(panel_port, cert, key):
    # The version-pinned fresh database is offline. Preserve its generated subscription paths.
    listeners=run(["ss","-Hltn"],"PORT_CHECK").stdout.decode(errors="replace").splitlines()
    used={line.split()[3].rsplit(":",1)[-1] for line in listeners if len(line.split())>=4}
    candidates=itertools.chain(range(2096,65536),range(1024,2096))
    port=next((n for n in candidates if n!=panel_port and str(n) not in used),None)
    if port is None:
        raise Fault("SUB_PORT")
    write_settings({"subEnable":"true","subClashEnable":"true","subCertFile":cert,"subKeyFile":key,"subPort":str(port)})
    return port


def install_packages(names):
    apt = ["apt-get", "-o", "DPkg::Lock::Timeout=180"]
    run(apt+["update", "-q"], "APT", 480)
    run(apt+["install", "-y", "-q"]+names, "APT", 600)


def certbot_for(ip_mode, *, state=None):
    state = STATE if state is None else state
    system = shutil.which("certbot")
    if not system and not ip_mode:
        install_packages(["certbot","ca-certificates","openssl","curl"])
        system = shutil.which("certbot")
    private = state / "certbot/bin/certbot"
    for path in (system, str(private) if private.exists() else None):
        if not path:
            continue
        if not ip_mode:
            return path
        help_text = run([path,"--help","all"],"CERTBOT").stdout
        if all(flag in help_text for flag in (b"--ip-address",b"--required-profile")):
            return path
    if sys.version_info < (3,10):
        raise Fault("IP_CERTBOT_PYTHON")
    install_packages(["python3-venv","ca-certificates","openssl","curl"])
    run([sys.executable,"-m","venv",state/"certbot"],"CERTBOT",120)
    run([private.parent/"python","-m","pip","--isolated","install","--index-url","https://pypi.org/simple",
         "--disable-pip-version-check","--only-binary=:all:","certbot==5.8.0"],"CERTBOT",360)
    return str(private)


def cert_args(d, lineage):
    args = ["certonly","--standalone","--preferred-challenges","http","--non-interactive",
            "--agree-tos","--register-unsafely-without-email","--keep-until-expiring","--cert-name",lineage]
    return args + (["-d", d["domain"]] if d["domain"] else ["--required-profile","shortlived","--ip-address",d["ip"]])


def issue(d, *, state=None, acme=None, timer=None, service="x-ui.service", label="3X-UI"):
    state = STATE if state is None else state
    acme = ACME if acme is None else acme
    timer = TIMER if timer is None else timer
    identity = d["domain"] or d["ip"]
    lineage = "panel-"+hashlib.sha256(identity.encode()).hexdigest()[:18]
    cert = acme/"live"/lineage/"fullchain.pem"
    key = cert.with_name("privkey.pem")
    client = certbot_for(not d["domain"],state=state)
    missing = [cmd for cmd in ("openssl", "curl") if not shutil.which(cmd)]
    if missing:
        install_packages(missing+["ca-certificates"])
    args = [client, "--config-dir", acme, "--work-dir", state/"acme-work", "--logs-dir", state/"acme-log"]
    allow_port(80,d["ufw"])
    result = run(args+cert_args(d,lineage),"ACME",300,ok=False)
    if result.returncode:
        output = result.stdout.decode(errors="replace").lower()
        for signals, code in [(["rate limit","ratelimited","too many"],"ACME_RATE"),
                              (["timeout during connect","connection refused","timed out"],"ACME_PORT"),
                              (["unauthorized","incorrect response","nxdomain","dns problem"],"ACME_VALIDATION")]:
            if any(x in output for x in signals):
                raise Fault(code)
        raise Fault("ACME")
    check = "-checkhost" if d["domain"] else "-checkip"
    match = run(["openssl","x509","-in",cert,"-noout",check,identity],"CERT_ID").stdout
    if b"does match" not in match or not key.is_file() or not (acme/"renewal"/(lineage+".conf")).is_file():
        raise Fault("CERT_ID")
    run(["openssl","x509","-in",cert,"-noout","-checkend","3600"],"CERT_ID")
    hooks = acme/"renewal-hooks/deploy"
    hooks.mkdir(parents=True,exist_ok=True)
    atomic(hooks/"reload-panel", "#!/bin/sh\nset -eu\nsystemctl try-restart "+service+"\n", 0o700)
    unit = UNIT.parent
    atomic(unit/(timer+".service"), "[Unit]\nDescription=Renew "+label+" certificates\n[Service]\nType=oneshot\nExecStart="+
           " ".join(map(str,args))+" renew --quiet\n",0o644)
    atomic(unit/(timer+".timer"), "[Unit]\nDescription=Check "+label+" certificates every four hours\n[Timer]\n"+
           "OnCalendar=*-*-* 00,04,08,12,16,20:15:00\nRandomizedDelaySec=10m\nPersistent=true\n"+
           "[Install]\nWantedBy=timers.target\n",0o644)
    run(["systemctl","daemon-reload"],"RENEW")
    run(["systemctl","enable","--now",timer+".timer"],"RENEW")
    if not unit_active(timer+".timer"):
        raise Fault("RENEW")
    return str(cert), str(key)


def unpack(archive, destination, digest, root="x-ui"):
    check = hashlib.sha256()
    with archive.open("rb") as src:
        for block in iter(lambda: src.read(1024*1024),b""):
            check.update(block)
    if check.hexdigest() != digest:
        raise Fault("DIGEST")
    with tarfile.open(archive,"r:gz") as packed:
        for item in packed:
            rel = Path(item.name)
            if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts[0]!=root:
                raise Fault("ARCHIVE")
            target = destination/rel
            if item.isdir():
                target.mkdir(exist_ok=True,parents=True)
            elif item.isfile():
                target.parent.mkdir(exist_ok=True,parents=True)
                with packed.extractfile(item) as inp, target.open("xb") as out:
                    shutil.copyfileobj(inp,out)
                target.chmod(0o755 if item.mode&0o111 else 0o644)
            else:
                raise Fault("ARCHIVE")


def stage_binary(dest):
    arch, digest = ARCHIVES[platform.machine()]
    url = "https://github.com/MHSanaei/3x-ui/releases/download/"+VERSION+"/x-ui-linux-"+arch+".tar.gz"
    archive = dest/"release.tgz"
    try:
        with urlopen(url,timeout=60) as stream, archive.open("xb") as outfile:
            shutil.copyfileobj(stream,outfile)
    except OSError:
        raise Fault("RELEASE") from None
    unpack(archive,dest,digest)
    tree = dest/"x-ui"
    if not all((tree/p).is_file() for p in ("x-ui","x-ui.sh","x-ui.service.debian","bin/xray-linux-"+arch)):
        raise Fault("ARCHIVE")
    (tree/"x-ui.sh").chmod(0o755)
    return tree


def prepare_components(d, record, marker):
    timings = record.setdefault("timingsMs",{})

    def certificate():
        if not record.get("cert"):
            started = time.monotonic()
            cert, key = issue(d)
            timings["certificate"] = round((time.monotonic()-started)*1000)
            record.update(cert=cert,key=key)
            atomic(marker,json.dumps(record))

    def release(directory):
        started = time.monotonic()
        tree = stage_binary(directory)
        return tree, round((time.monotonic()-started)*1000)

    if PANEL_DIR.exists():
        certificate()
        return
    if not record.get("cert") and not ssl.create_default_context().cert_store_stats()["x509_ca"]:
        certificate()
    # Only private staging overlaps ACME. Publish the verified binary after the certificate checkpoint.
    with tempfile.TemporaryDirectory(prefix=".codex-xui-",dir=PANEL_DIR.parent) as tmp:
        with ThreadPoolExecutor(max_workers=1) as pool:
            staged=pool.submit(release,Path(tmp))
            certificate()
            tree, timings["package"] = staged.result()
            tree.rename(PANEL_DIR)
            atomic(marker,json.dumps(record))


def local_health(d, info):
    identity = d["domain"] or d["ip"]
    family = ipaddress.ip_address(d["ip"]).version
    host = "["+identity+"]" if ":" in identity else identity
    port = str(info["port"])
    # Verify the real SAN/chain for the requested DNS name or IP over loopback.
    connect = "::[::1]:"+port if family==6 else "::127.0.0.1:"+port
    args = ["curl","--noproxy","*","--silent","--output","/dev/null","--write-out","%{http_code}",
            "--proto","=https","--max-time","4","--connect-to",connect,"https://"+host+":"+port+info["path"]]
    for _ in range(6):
        r = run(args,"LOCAL_HTTPS",ok=False)
        if r.returncode==0 and r.stdout in (b"200", b"301", b"302", b"303", b"307", b"308", b"401", b"403"):
            return True
        time.sleep(.5)
    return False


def operate(d):
    import fcntl
    if os.geteuid()!=0 or not Path("/run/systemd/system").is_dir():
        raise Fault("ROOT_SYSTEMD")
    marker = STATE/"operation.json"
    # A single host lock also serializes different forms for the same server.
    with open("/run/lock/codex-3x-ui.lock","a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Fault("BUSY") from None
        record = json.loads(marker.read_text()) if marker.is_file() else {}
        own = record.get("id")==d["id"]
        if not own:
            native=exists()
            if record and not record.get("done") and (record.get("configured") or native):
                raise Fault("PRIOR_OPERATION")
            if native:
                info=status()
                return dict(info,kind="existing",incomplete=not info["version"] and not info["running"])
            container=docker_install()
            if container:
                return container
        if own and record.get("done"):
            info=status()
            return dict(info,kind="created",resumed=True,timingsMs=record.get("timingsMs",{}),
                        mcpPrepared=record.get("mcpPrepared",False) and settings().get("mcpEnable")=="true",
                        localHttps=bool(info["running"] and info["port"] and info["path"] and local_health(d,info)))
        release = Path("/etc/os-release").read_text()
        if not re.search(r'^ID=["\']?(debian|ubuntu)["\']?$',release,re.M) or platform.machine() not in ARCHIVES:
            raise Fault("PLATFORM")
        if not own:
            ensure_ports(d)
            if not record:
                for reserved in (ACME, UNIT.parent/(TIMER+".service"),UNIT.parent/(TIMER+".timer")):
                    if os.path.lexists(reserved):
                        raise Fault("ACME_CONFLICT")
            STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
            record = {"id": d["id"],"base":secrets.token_hex(12),"done":False}
            atomic(marker,json.dumps(record))
        prepare_components(d,record,marker)
        timings = record.setdefault("timingsMs",{})
        cli = PANEL_DIR/"x-ui"
        if not UNIT.exists():
            atomic(UNIT,(PANEL_DIR/"x-ui.service.debian").read_text(),0o644)
        if not MENU.exists():
            atomic(MENU,(PANEL_DIR/"x-ui.sh").read_text(),0o755)
        if not record.get("configured"):
            started = time.monotonic()
            if unit_active("x-ui"):
                raise Fault("CONFIG_CONFLICT")
            DB.parent.mkdir(exist_ok=True,mode=0o700)
            listen = "::" if ":" in d["ip"] else "0.0.0.0"
            args = [cli,"setting","-username",d["admin"],"-password",d["password"],"-port",d["panelPort"],
                    "-webBasePath","/"+record["base"]+"/","-listenIP",listen]
            answer = run(args,"CONFIG").stdout
            run([cli,"setting","-webCert",record["cert"],"-webCertKey",record["key"]],"CONFIG")
            if d.get("dualSubscriptions"):
                record["subscriptionPort"]=configure_subscriptions(d["panelPort"],record["cert"],record["key"])
            if d.get("autoMcp") is True:
                write_settings({"mcpEnable":"true"})
                record["mcpPrepared"] = True
            info = status()
            if (b"Username and password updated successfully" not in answer or info["version"]!=VERSION or
                    info["port"]!=d["panelPort"] or info["path"]!="/"+record["base"]+"/" or
                    info["cert"]!=record["cert"] or info["key"]!=record["key"] or settings().get("webListen")!=listen):
                raise Fault("CONFIG")
            record["configured"]=True
            timings["configuration"] = round((time.monotonic()-started)*1000)
            atomic(marker,json.dumps(record))
        started = time.monotonic()
        run(["systemctl","daemon-reload"],"SERVICE")
        run(["systemctl","enable","--now","x-ui.service"],"SERVICE")
        info = status()
        if not info["running"] or not info["renewal"] or not local_health(d,info):
            raise Fault("LOCAL_HTTPS")
        allow_port(d["panelPort"],d["ufw"])
        if record.get("subscriptionPort"):
            allow_port(record["subscriptionPort"],d["ufw"])
        timings["startupAndLocalHttps"] = round((time.monotonic()-started)*1000)
        record["done"]=True
        atomic(marker,json.dumps(record))
        return dict(info,kind="created",localHttps=True,timingsMs=timings,mcpPrepared=record.get("mcpPrepared",False))


if __name__=="__main__":
    try:
        request = json.load(sys.stdin)
        result = operate(request)
    except Fault as exc:
        result = {"kind":"failed","code":exc.code}
    except Exception:
        result = {"kind":"failed","code":"REMOTE_IO"}
    print(json.dumps(result,ensure_ascii=True))
