"""SSH worker for fresh S-UI and Hiddify Manager deployments."""
import contextlib
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import urlopen

import deploy_remote as core


SUI_VERSION = "v1.6.9"
SUI_ARCHIVES = {
    "x86_64":("amd64","a9c54c4b2f31c827150e712b4a1c54ebae5d2c50b072260c66a9b0ac436957bd"),
    "aarch64":("arm64","329bbd89ece7aa3df2670d900e91452443ed60df98e16567b931644a157fa5fa"),
}
SUI = Path("/usr/local/s-ui")
SUI_UNIT = Path("/etc/systemd/system/s-ui.service")
SUI_MENU = Path("/usr/bin/s-ui")
SUI_ACME = Path("/etc/codex-s-ui/acme")
SUI_TIMER = "codex-s-ui-renew"
HIDDIFY = Path("/opt/hiddify-manager")
HIDDIFY_VERSION = "v14.2.0"
HIDDIFY_REF = "0621a1b63841cee4cb5f9ebc295beb6dab10849f"
HIDDIFY_BOOTSTRAP = {
    "hiddify_installer.sh":"03a60aaa97608bd42b4952eaedcc17ab5a3c4e4c6ff4a49f22a617323983d6c0",
    "utils.sh":"0b1759bc8db3ca58aef4af79add3a37c4f09a409cce2e17ceac0ecccabbf7302",
}
STATES = {"s-ui":Path("/var/lib/codex-s-ui"),"hiddify":Path("/var/lib/codex-hiddify")}
HOST_LOCK = Path("/run/lock/codex-3x-ui.lock")


def fetch(url, dest, limit, digest=None):
    sha = hashlib.sha256()
    try:
        with urlopen(url,timeout=60) as source, dest.open("xb") as out:
            size=0
            while block:=source.read(1024*1024):
                size+=len(block)
                if size>limit:
                    raise core.Fault("RELEASE")
                sha.update(block)
                out.write(block)
    except OSError:
        raise core.Fault("RELEASE") from None
    if digest and sha.hexdigest()!=digest:
        raise core.Fault("DIGEST")


def stage_sui(dest, machine):
    arch,digest=SUI_ARCHIVES[machine]
    archive=dest/"release.tgz"
    fetch(f"https://github.com/alireza0/s-ui/releases/download/{SUI_VERSION}/s-ui-linux-{arch}.tar.gz",archive,100*1024**2)
    core.unpack(archive,dest,digest,"s-ui")
    tree=dest/"s-ui"
    if not all((tree/p).is_file() for p in ("sui","s-ui.sh","s-ui.service")):
        raise core.Fault("ARCHIVE")
    (tree/"sui").chmod(0o755)
    return tree


def check_port(port, code, *, udp=False):
    if core.run(["ss","-Hlun" if udp else "-Hltn","sport","=",":"+str(port)],"PORT_CHECK").stdout.strip():
        raise core.Fault(code)


def installed(unit, paths):
    if any(os.path.lexists(p) for p in paths):
        return True
    status=core.run(["systemctl","show","-p","LoadState","--value",unit],"SYSTEMD",ok=False)
    return status.stdout.strip() not in (b"",b"not-found")


def sui_installed():
    return installed("s-ui.service",(SUI,SUI_MENU,SUI_UNIT,Path("/etc/init.d/s-ui")))


def hiddify_installed():
    return installed("hiddify-panel.service",(HIDDIFY,Path("/opt/hiddify-config"),Path("/opt/hiddify-server"),Path("/usr/bin/hiddify")))


def sui_db():
    return SUI/"db/s-ui.db"


def configure_sui(d, record):
    # The pinned version uses this SQLite schema and Go bcrypt. Start the service
    # only after the offline config has been written and read back.
    if not re.fullmatch(r"\$2a\$12\$[./A-Za-z0-9]{53}",d["adminHash"]):
        raise core.Fault("CONFIG")
    db_file=sui_db()
    db_file.parent.mkdir(mode=0o700,exist_ok=True)
    if not db_file.is_file():
        # `migrate` intentionally skips an absent database. The settings CLI
        # initializes it offline, without starting any listener.
        core.run([SUI/"sui","setting","-show"],"CONFIG",90)
        if not db_file.is_file():
            raise core.Fault("CONFIG")
    db_file.chmod(0o600)
    cert,key=record["cert"],record["key"]
    values={"webPort":str(d["panelPort"]),"webPath":record["path"],"webCertFile":cert,"webKeyFile":key,
            "webListen":"::" if ":" in d["ip"] else "0.0.0.0","webDomain":d["domain"],
            "subListen":"127.0.0.1","subPort":str(record["localSubPort"])}
    with contextlib.closing(sqlite3.connect(db_file.as_uri()+"?mode=rw",uri=True,timeout=4)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        for k,v in values.items():
            rows=db.execute("UPDATE settings SET value=? WHERE key=?",(v,k)).rowcount
            if not rows:
                db.execute("INSERT INTO settings(key,value) VALUES (?,?)",(k,v))
            elif rows!=1:
                raise core.Fault("CONFIG")
        users=db.execute("SELECT id FROM users LIMIT 2").fetchall()
        if len(users)>1:
            raise core.Fault("CONFIG_CONFLICT")
        creds=(d["admin"],d["adminHash"])
        if users:
            db.execute("UPDATE users SET username=?,password=? WHERE id=?",creds+users[0])
        else:
            db.execute("INSERT INTO users(username,password,last_logins) VALUES (?,?,'')",creds)
        if any(db.execute("SELECT value FROM settings WHERE key=?",(k,)).fetchone()!=(v,) for k,v in values.items()):
            raise core.Fault("CONFIG")
        if db.execute("SELECT username,password FROM users").fetchall()!=[creds]:
            raise core.Fault("CONFIG")


def sui_status(*, own=False):
    running=core.unit_active("s-ui.service")
    info={"running":running,"incomplete":not running and not sui_db().is_file()}
    if not sui_db().is_file():
        return info
    try:
        with contextlib.closing(sqlite3.connect(sui_db().as_uri()+"?mode=ro",uri=True,timeout=4)) as db:
            cfg=dict(db.execute("SELECT key,value FROM settings WHERE key IN "
                                "('version','webPort','webPath','webCertFile','webKeyFile')"))
    except sqlite3.Error:
        return info
    version=cfg.get("version","")
    if isinstance(version,str) and re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",version):
        info["version"]="v"+version.lstrip("v")
    elif own:
        info["version"]=SUI_VERSION
    if not own:
        return info
    cert,key=cfg.get("webCertFile"),cfg.get("webKeyFile")
    leaf=""
    if cert:
        try:
            with open(cert,encoding="ascii") as source:
                pem,end,_=source.read(128000).partition("-----END CERTIFICATE-----")
            if end:
                leaf=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem+end)).hexdigest()
        except (OSError,ValueError):
            pass
    return dict(info,port=int(cfg.get("webPort") or 0),path=cfg.get("webPath"),cert=cert,key=key,leaf=leaf,
                renewal=bool(cert and core.unit_active(SUI_TIMER+".timer")))


def install_sui(d, record, marker, machine):
    if not record.get("configured"):
        if core.unit_active("s-ui.service"):
            raise core.Fault("CONFIG_CONFLICT")
        if not record.get("cert"):
            core.ensure_ports(d)
            cert,key=core.issue(d,state=marker.parent,acme=SUI_ACME,timer=SUI_TIMER,service="s-ui.service",label="S-UI")
            record.update(cert=cert,key=key)
            core.atomic(marker,json.dumps(record))
        if not SUI.exists():
            with tempfile.TemporaryDirectory(prefix=".codex-sui-",dir=SUI.parent) as scratch:
                stage_sui(Path(scratch),machine).rename(SUI)
        version=core.run([SUI/"sui","-v"],"CONFIG").stdout.decode(errors="replace")
        if re.search(r"(?<![\w.])v?"+re.escape(SUI_VERSION[1:])+r"(?![\w.])",version) is None:
            raise core.Fault("CONFIG")
        configure_sui(d,record)
        if not SUI_UNIT.exists():
            core.atomic(SUI_UNIT,(SUI/"s-ui.service").read_text(),0o644)
        if not SUI_MENU.exists():
            core.atomic(SUI_MENU,(SUI/"s-ui.sh").read_text(),0o755)
        record["configured"]=True
        core.atomic(marker,json.dumps(record))
    core.run(["systemctl","daemon-reload"],"SERVICE")
    core.run(["systemctl","enable","--now","s-ui.service"],"SERVICE")
    info=sui_status(own=True)
    if (not info.get("running") or not info.get("renewal") or not info.get("leaf") or
            info.get("port")!=d["panelPort"] or info.get("path")!=record["path"] or not core.local_health(d,info)):
        raise core.Fault("LOCAL_HTTPS")
    core.allow_port(d["panelPort"],d["ufw"])
    return dict(info,localHttps=True)


def hiddify_status(*, own=False):
    version=""
    with contextlib.suppress(OSError,ValueError):
        with (HIDDIFY/"VERSION").open(encoding="ascii") as src:
            raw=src.read(80).strip()
        if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?",raw):
            version="v"+raw.lstrip("v")
    running=core.unit_active("hiddify-panel.service") and core.unit_active("hiddify-haproxy.service")
    info={"running":running,"version":version,"incomplete":not version or not running}
    if not own:
        return info
    links=[]
    with contextlib.suppress(OSError,ValueError):
        with (HIDDIFY/"data/current.json").open(encoding="utf-8") as src:
            settings=json.loads(src.read(8*1024**2))
        candidates=settings.get("panel_links") if isinstance(settings,dict) else None
        if isinstance(candidates,list):
            links=[s for s in candidates[:16] if isinstance(s,str) and len(s)<=512]
    return dict(info,panelLinks=links,port=443)


def install_hiddify():
    # Run the upstream tag's unattended installer, with its companion verified
    # before either script is executed. Dependency installs are upstream-owned.
    with tempfile.TemporaryDirectory(prefix="codex-hiddify-") as tmp:
        folder=Path(tmp)
        for name,digest in HIDDIFY_BOOTSTRAP.items():
            url=f"https://raw.githubusercontent.com/hiddify/Hiddify-Manager/{HIDDIFY_REF}/scripts/common/{name}"
            fetch(url,folder/name,512*1024,digest)
        missing=[pkg for exe,pkg in (("curl","curl"),("lsb_release","lsb-release")) if not shutil.which(exe)]
        if missing:
            core.install_packages(missing+["ca-certificates"])
        try:
            subprocess.run(["bash",str(folder/"hiddify_installer.sh"),HIDDIFY_VERSION,"--no-gui"],
                           stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT,
                           env=dict(os.environ,LC_ALL="C",DEBIAN_FRONTEND="noninteractive"),check=True,timeout=3300)
        except (OSError,subprocess.SubprocessError):
            raise core.Fault("HIDDIFY_INSTALL") from None


def hiddify_cli(args, timeout, *, data=None, ok=True):
    # The official installer exposes hiddify-panel-cli as a shell function
    # with the panel's own virtualenv, user and configuration environment.
    bootstrap='source "$1" && activate_python_venv && { shift; hiddify-panel-cli "$@"; }'
    return core.run(["bash","-c",bootstrap,"codex-hiddify-panel",HIDDIFY/"scripts/common/utils.sh",*args],
                    "HIDDIFY_CERT",timeout,data=data,ok=ok)


def configure_hiddify_identity(d, identity):
    # Register the endpoint as in Quick Setup. Keep just the selected address
    # among installer defaults so a no-SNI client gets the intended IP cert.
    configure = f"""
import secrets
from hiddifypanel.acme import challenges, state
from hiddifypanel.acme.issue import _self_check
from hiddifypanel.database import db
from hiddifypanel.models import ConfigEnum, Domain, DomainType, FakeMode, set_hconfig
from hiddifypanel.panel.init_db import _default_domains

identity = {identity!r}
for bootstrap in _default_domains():
    if bootstrap != identity:
        for domain in Domain.query.filter_by(child_id=0, domain=bootstrap).all():
            db.session.delete(domain)
if not Domain.query.filter_by(child_id=0, domain=identity).first():
    Domain.add_or_update(commit=False, child_id=0, domain=identity, mode=DomainType.direct, fake_mode=FakeMode.valid)
if {ipaddress.ip_address(d["ip"]).version == 6!r}:
    set_hconfig(ConfigEnum.ipv6_enabled, True, commit=False)
db.session.commit()
# A first-start race can set a local failure before HAProxy is ready. Clear
# only that cooldown after a test challenge, never an actual CA rate limit.
failure = state.get_failure(identity)
if failure and not failure.rate_limited and failure.error and all(
        "HAProxy does not answer ACME challenges" in item for item in failure.error.split(" | ")):
    token = secrets.token_urlsafe(24)
    value = token + "." + secrets.token_urlsafe(24)
    try:
        if challenges.add(token, value) and _self_check(challenges.PREFIX + token, value) == "ok":
            state.clear_failure(identity)
    finally:
        challenges.remove(token)
print("CODEX_HIDDIFY_IDENTITY_CONFIGURED")
"""
    # A Flask shell can exit successfully even if the submitted statement failed.
    shell_input = ("exec("+repr(configure)+")\n").encode()
    result = hiddify_cli(["shell"],60,data=shell_input)
    if not any(line.removeprefix(b">>> ").strip()==b"CODEX_HIDDIFY_IDENTITY_CONFIGURED" for line in result.stdout.splitlines()):
        raise core.Fault("HIDDIFY_CERT")
    core.run(["bash",HIDDIFY/"scripts/apply_configs.sh","--no-gui","--no-log"],"HIDDIFY_CERT",660)


def hiddify_tls_leaf(ip, identity):
    # IP literals intentionally produce a ClientHello without SNI. This checks
    # the certificate HAProxy actually serves to a browser, including its SAN.
    loopback = "::1" if ipaddress.ip_address(ip).version==6 else "127.0.0.1"
    try:
        with socket.create_connection((loopback,443),timeout=7) as conn:
            with ssl.create_default_context().wrap_socket(conn,server_hostname=identity) as tls:
                return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
    except OSError:
        return ""


def hiddify_managed_status(d, identity):
    info=hiddify_status(own=True)
    chosen=[]
    hosts=set()
    for link in info["panelLinks"]:
        with contextlib.suppress(ValueError):
            url=urlsplit(link)
            if url.hostname:
                hosts.add(url.hostname)
            if url.scheme=="https" and url.hostname==identity and url.path not in ("","/"):
                chosen.append(link)
    leaf=hiddify_tls_leaf(d["ip"],identity) if chosen and info["running"] else ""
    return dict(info,panelLinks=chosen,certificateIdentity=identity,leaf=leaf,localHttps=bool(leaf)), hosts=={identity}


def finish_hiddify_tls(d, record, marker):
    identity=record["tlsIdentity"]
    info,selected_only=hiddify_managed_status(d,identity)
    if not record.get("identityConfigured"):
        if not (selected_only and info["localHttps"]):
            try:
                configure_hiddify_identity(d,identity)
            except core.Fault:
                # Upstream may signal a post-apply error after completing TLS.
                info,selected_only=hiddify_managed_status(d,identity)
                if not (selected_only and info["localHttps"]):
                    raise
            else:
                info,_=hiddify_managed_status(d,identity)
        record["identityConfigured"]=True
        core.atomic(marker,json.dumps(record))
    elif not info["localHttps"]:
        # The native worker observes its own renewal and cooldown state.
        issue=hiddify_cli(["issue-certificates","--timeout","180"],220,ok=False)
        if issue.returncode not in (0,3):
            raise core.Fault("HIDDIFY_CERT")
        info,_=hiddify_managed_status(d,identity)
    if not info["running"] or info["version"]!=HIDDIFY_VERSION or not info["panelLinks"]:
        raise core.Fault("HIDDIFY_HEALTH")
    if not info["localHttps"]:
        raise core.Fault("HIDDIFY_CERT")
    return info


def supported_platform(panel, release, machine):
    os_info=dict(re.findall(r'^([A-Z_]+)=["\']?([A-Za-z0-9.]+)["\']?$',release,re.M))
    if panel=="hiddify":
        if machine not in SUI_ARCHIVES or (os_info.get("ID")!="ubuntu" or os_info.get("VERSION_ID") not in ("22.04","24.04","26.04")):
            raise core.Fault("HIDDIFY_PLATFORM")
    elif machine not in SUI_ARCHIVES or os_info.get("ID") not in ("ubuntu","debian"):
        raise core.Fault("PLATFORM")


def operate(d):
    import fcntl
    panel=d["panel"]
    if os.geteuid()!=0 or not Path("/run/systemd/system").is_dir():
        raise core.Fault("ROOT_SYSTEMD")
    state=STATES[panel]
    marker=state/"operation.json"
    status=sui_status if panel=="s-ui" else hiddify_status
    with HOST_LOCK.open("a") as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise core.Fault("BUSY") from None
        record=json.loads(marker.read_text()) if marker.is_file() else {}
        own=record.get("id")==d["id"]
        if not own:
            if record and not record.get("done"):
                raise core.Fault("PRIOR_OPERATION")
            if (sui_installed() if panel=="s-ui" else hiddify_installed()):
                return dict(status(),kind="existing")
        if own and record.get("done"):
            if panel=="hiddify" and record.get("tlsIdentity"):
                info,_=hiddify_managed_status(d,record["tlsIdentity"])
                return dict(info,kind="created")
            info=status(own=True)
            local=panel=="s-ui" and info.get("running") and info.get("port") and info.get("path") and core.local_health(d,info)
            return dict(info,kind="created",localHttps=bool(local))
        machine=platform.machine()
        supported_platform(panel,Path("/etc/os-release").read_text(),machine)
        if not own:
            if panel=="s-ui":
                if hiddify_installed():
                    raise core.Fault("OTHER_PANEL")
                if any(os.path.lexists(p) for p in (SUI_ACME,SUI_UNIT.parent/(SUI_TIMER+".service"),SUI_UNIT.parent/(SUI_TIMER+".timer"))):
                    raise core.Fault("ACME_CONFLICT")
                core.ensure_ports(d)
                used=core.run(["ss","-Hltn"],"PORT_CHECK").stdout.decode(errors="replace").splitlines()
                ports={line.split()[3].rsplit(":",1)[-1] for line in used if len(line.split())>=4}
                local_sub=next((p for p in range(2096,65536) if p!=d["panelPort"] and str(p) not in ports),None)
                if local_sub is None:
                    raise core.Fault("SUB_PORT")
                record={"path":"/"+secrets.token_hex(12)+"/","localSubPort":local_sub}
            else:
                if sui_installed() or core.exists() or core.docker_install():
                    raise core.Fault("OTHER_PANEL")
                core.ensure_ports(d)
                check_port(443,"HIDDIFY_PORT",udp=True)
                check_port(9000,"HIDDIFY_PORT")
                record={"tlsIdentity":d["domain"] or d["ip"]}
            state.mkdir(mode=0o700,parents=True,exist_ok=True)
            record.update(id=d["id"],done=False)
            core.atomic(marker,json.dumps(record))
        if panel=="s-ui":
            info=install_sui(d,record,marker,machine)
        else:
            info=hiddify_status(own=True)
            if info["version"]!=HIDDIFY_VERSION or not info["running"] or not info["panelLinks"]:
                install_hiddify()
                info=hiddify_status(own=True)
            if not info["running"] or info["version"]!=HIDDIFY_VERSION or not info["panelLinks"]:
                raise core.Fault("HIDDIFY_HEALTH")
            if record.get("tlsIdentity"):
                info=finish_hiddify_tls(d,record,marker)
        record["done"]=True
        core.atomic(marker,json.dumps(record))
        return dict(info,kind="created")


if __name__=="__main__":
    try:
        result=operate(json.load(sys.stdin))
    except core.Fault as exc:
        result={"kind":"failed","code":exc.code}
    except sqlite3.Error:
        result={"kind":"failed","code":"CONFIG"}
    except Exception:
        result={"kind":"failed","code":"REMOTE_IO"}
    print(json.dumps(result,ensure_ascii=True))
