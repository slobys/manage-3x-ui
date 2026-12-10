"""SSH worker for fresh S-UI and Hiddify Manager deployments."""
from concurrent.futures import ThreadPoolExecutor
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
import time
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
HIDDIFY_INSTALL_SHA256 = "b31e7a373160435b8738729827b6ad8ff411c80299ba1da4503e61d6b806a351"
HIDDIFY_WHEEL_FILE = "hiddifypanel-14.2.0-py3-none-any.whl"
HIDDIFY_WHEEL_URL = ("https://files.pythonhosted.org/packages/99/97/"
                    "cbe59d73bcd252da55f8f502562eda317808b3d7b12b7f7a69e70f170630/"+HIDDIFY_WHEEL_FILE)
HIDDIFY_WHEEL_SHA256 = "d7a2965d10b01b089776a1b38f781ec3d197cf5ae745482741bbc2202c5eb05b"
HIDDIFY_SERVICE_NAMES = {"warp":"WARP","panel":"面板","haproxy":"HAProxy","hiddify-core":"Hiddify Core","xray":"Xray",
                         "mysql":"MySQL","redis":"Redis","wireguard":"WireGuard","firewall":"防火墙"}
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
    timings={}

    def add_certificate():
        if record.get("cert"):
            return
        started=time.monotonic()
        cert,key=core.issue(d,state=marker.parent,acme=SUI_ACME,timer=SUI_TIMER,service="s-ui.service",label="S-UI")
        record.update(cert=cert,key=key)
        core.atomic(marker,json.dumps(record))
        timings["certificate"]=round((time.monotonic()-started)*1000)

    def stage(scratch):
        started=time.monotonic()
        staged=stage_sui(scratch,machine)
        timings["package"]=round((time.monotonic()-started)*1000)
        return staged

    if not record.get("configured"):
        if core.unit_active("s-ui.service"):
            raise core.Fault("CONFIG_CONFLICT")
        if not record.get("cert"):
            core.ensure_ports(d)
        if not SUI.exists():
            if not record.get("cert") and not ssl.create_default_context().cert_store_stats()["x509_ca"]:
                add_certificate()
            with tempfile.TemporaryDirectory(prefix=".codex-sui-",dir=SUI.parent) as scratch:
                # Prepare privately while ACME runs. Publish only after both have passed.
                with ThreadPoolExecutor(max_workers=1) as pool:
                    staged=pool.submit(stage,Path(scratch))
                    add_certificate()
                    staged.result().rename(SUI)
        else:
            add_certificate()
        configured_at=time.monotonic()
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
        timings["configuration"]=round((time.monotonic()-configured_at)*1000)
    started=time.monotonic()
    core.run(["systemctl","daemon-reload"],"SERVICE")
    core.run(["systemctl","enable","--now","s-ui.service"],"SERVICE")
    info=sui_status(own=True)
    if (not info.get("running") or not info.get("renewal") or not info.get("leaf") or
            info.get("port")!=d["panelPort"] or info.get("path")!=record["path"] or not core.local_health(d,info)):
        raise core.Fault("LOCAL_HTTPS")
    core.allow_port(d["panelPort"],d["ufw"])
    timings["startupAndLocalHttps"]=round((time.monotonic()-started)*1000)
    return dict(info,localHttps=True,timingsMs=timings)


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


def hiddify_install_runner(folder):
    # Both upstream scripts are pinned. Only temporary execution copies are changed.
    launch='    bash "$install_script" --no-gui --no-log\n'
    installer=folder/"hiddify_installer.sh"
    original=installer.read_text(encoding="utf-8")
    build='                    install_panel_from_git "${package_mode}" "uv pip" || return 1\n'
    if original.count(launch)!=1 or original.count(build)!=1:
        raise core.Fault("HIDDIFY_INSTALL")
    wheel_install=r'''
                    codex_panel_started=$SECONDS
                    if [[ -n "${CODEX_HIDDIFY_WHEEL:-}" ]] && uv pip install "$CODEX_HIDDIFY_WHEEL"; then
                        printf 'CODEX_HIDDIFY_PANEL_WHEEL %s\n' "$((SECONDS-codex_panel_started))"
                    else
                        install_panel_from_git "${package_mode}" "uv pip" || return 1
                    fi
'''
    installer.write_text(original.replace(launch,'    python3 "$CODEX_HIDDIFY_RUNNER" "$install_script" --no-gui --no-log\n',1)
                         .replace(build,wheel_install,1),encoding="utf-8")
    first_settings=r'''
        codex_warp_deferred=false
        codex_settings_staged=false
        codex_first_started=$SECONDS
        codex_settings_output=$(hiddify-panel-cli shell <&"$CODEX_HIDDIFY_SETUP_FD" 2>&1)
        if printf '%s\n' "$codex_settings_output" | grep -Eq '^(>>> )?CODEX_HIDDIFY_IDENTITY_CONFIGURED [0-9]{1,5}[[:space:]]*$'; then
            codex_settings_staged=true
            printf 'CODEX_HIDDIFY_FIRST_SETTINGS %s\n' "$((SECONDS-codex_first_started))"
        else
            printf 'CODEX_HIDDIFY_FIRST_SETTINGS_UNAVAILABLE\n'
        fi
        unset codex_settings_output
'''
    defer_warp=r'''
        if [[ "$codex_settings_staged" == true && "$(hconfig warp_mode)" == disable ]]; then
            codex_warp_deferred=true
            printf 'CODEX_HIDDIFY_WARP_DEFERRED\n'
            codex_install_warp_files() { DO_NOT_RUN=true install_run "$@"; }
            add_task "Warp" codex_install_warp_files services/warp 1
        else
            add_task "Warp" install_run services/warp 1
        fi
'''
    # A WARP probe cannot stall the install a second time if the panel has WARP
    # disabled and nothing else failed. Port, service and TLS checks still run.
    warp_notice=r'''
        if [[ "${#FAILED_STEPS[@]}" == 1 && "${FAILED_STEPS[0]}" == "Warp" &&
              "$codex_settings_staged" == true && "$codex_warp_deferred" != true &&
              "$(hconfig warp_mode)" == disable ]]; then
            printf 'CODEX_HIDDIFY_WARP_OPTIONAL\n'
            return 0
        fi
'''
    runner=folder/"run_verified_install.py"
    runner.write_text(f"""import hashlib, os, sys
from pathlib import Path
original = Path(sys.argv[1])
selected = original
raw = original.read_bytes()
if hashlib.sha256(raw).hexdigest() == {HIDDIFY_INSTALL_SHA256!r}:
    source = raw.decode("utf-8")
    render_at = "        set_config_from_hpanel\\n"
    failure_at = '        error "Finished with errors in:'
    warp_at = '        add_task "Warp" install_run services/warp 1\\n'
    if source.count(render_at) == 1 and source.count(failure_at) == 1 and source.count(warp_at) == 1:
        source = source.replace(render_at, {first_settings!r} + render_at, 1)
        source = source.replace(warp_at, {defer_warp!r}, 1)
        source = source.replace(failure_at, {warp_notice!r} + failure_at, 1)
        selected = Path(__file__).with_name("first-install.sh")
        selected.write_text(source, encoding="utf-8")
if selected == original:
    print("CODEX_HIDDIFY_STOCK_INSTALL", flush=True)
os.execv("/bin/bash", ["bash", str(selected), *sys.argv[2:]])
""",encoding="utf-8")
    return runner


def hiddify_steps(stdout):
    text=stdout.decode("utf-8","replace")
    steps={}
    for service, seconds in re.findall(r"\}+==+services/([a-z0-9_-]+) \(took (\d{1,5})s\)",text):
        if service in HIDDIFY_SERVICE_NAMES:
            name=HIDDIFY_SERVICE_NAMES[service]
            steps[name]=max(steps.get(name,0),int(seconds))
    failed_warp = bool(re.search(r"(?m)(?:These steps reported an error|Finished with errors in): Warp(?:[,\s\x1b]|$)",text))
    return steps,failed_warp or "CODEX_HIDDIFY_WARP_OPTIONAL" in text


def stage_hiddify_wheel(folder):
    dest=folder/HIDDIFY_WHEEL_FILE
    try:
        result=core.run(["curl","-fsSL","--connect-timeout","5","--max-time","25","--max-filesize","32000000",
                         "-o",dest,HIDDIFY_WHEEL_URL],"HIDDIFY_INSTALL",30,ok=False)
        if result.returncode==0 and hashlib.sha256(dest.read_bytes()).hexdigest()==HIDDIFY_WHEEL_SHA256:
            return dest
    except (OSError,core.Fault):
        pass
    return None


def install_hiddify(d=None):
    # Run the upstream tag's unattended installer, with its companion verified
    # before either script is executed. Dependency installs are upstream-owned.
    start=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="codex-hiddify-") as tmp:
        folder=Path(tmp)
        for name,digest in HIDDIFY_BOOTSTRAP.items():
            url=f"https://raw.githubusercontent.com/hiddify/Hiddify-Manager/{HIDDIFY_REF}/scripts/common/{name}"
            fetch(url,folder/name,512*1024,digest)
        missing=[pkg for exe,pkg in (("curl","curl"),("lsb_release","lsb-release")) if not shutil.which(exe)]
        if missing:
            core.install_packages(missing+["ca-certificates"])
        timings={"bootstrapFiles":round((time.monotonic()-start)*1000)}
        opts={}
        env=dict(os.environ,LC_ALL="C",DEBIAN_FRONTEND="noninteractive")
        env.pop("CODEX_HIDDIFY_WHEEL",None)
        try:
            with tempfile.TemporaryFile(dir=folder) as log, tempfile.TemporaryFile(dir=folder) as setup:
                if d and d.get("hiddifySetup"):
                    started=time.monotonic()
                    wheel=stage_hiddify_wheel(folder)
                    timings["panelWheelDownload"]=round((time.monotonic()-started)*1000)
                    if wheel:
                        env["CODEX_HIDDIFY_WHEEL"]=str(wheel)
                    setup.write(hiddify_settings(d,d["domain"] or d["ip"],check_challenge=False))
                    setup.seek(0)
                    env.update(CODEX_HIDDIFY_RUNNER=str(hiddify_install_runner(folder)),CODEX_HIDDIFY_SETUP_FD=str(setup.fileno()))
                    opts["pass_fds"]=(setup.fileno(),)
                started=time.monotonic()
                subprocess.run(["bash",str(folder/"hiddify_installer.sh"),HIDDIFY_VERSION,"--no-gui"],
                               stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,env=env,
                               check=True,timeout=3300,**opts)
                timings["officialInstall"]=round((time.monotonic()-started)*1000)
                log.seek(max(0,log.seek(0,os.SEEK_END)-2_000_000))
                output=log.read()
        except (OSError,subprocess.SubprocessError):
            raise core.Fault("HIDDIFY_INSTALL") from None
        marks=re.findall(rb"(?m)^CODEX_HIDDIFY_FIRST_SETTINGS (\d{1,5})\r?$",output)
        wheels=re.findall(rb"(?m)^CODEX_HIDDIFY_PANEL_WHEEL (\d{1,5})\r?$",output)
        if marks:
            timings["firstSettings"]=int(marks[0])*1000
        if wheels:
            timings["panelWheelInstall"]=int(wheels[0])*1000
        services,warp_warning=hiddify_steps(output)
        return {"timingsMs":timings,"hiddifyServicesSeconds":services,"hiddifyWarpWarning":warp_warning,
                "hiddifyWarpDeferred":bool(re.search(rb"(?m)^CODEX_HIDDIFY_WARP_DEFERRED\r?$",output)),
                "settingsBeforeRender":bool(marks),"hiddifyPanelWheel":bool(wheels)}


def hiddify_cli(args, timeout, *, data=None, ok=True):
    # The official installer exposes hiddify-panel-cli as a shell function
    # with the panel's own virtualenv, user and configuration environment.
    bootstrap='source "$1" && activate_python_venv && { shift; hiddify-panel-cli "$@"; }'
    error="HIDDIFY_CERT" if args[0]=="issue-certificates" else "HIDDIFY_CONFIG"
    return core.run(["bash","-c",bootstrap,"codex-hiddify-panel",HIDDIFY/"scripts/common/utils.sh",*args],
                    error,timeout,data=data,ok=ok)


def hiddify_settings(d, identity, *, check_challenge):
    # Register the endpoint as in Quick Setup. Keep just the selected address
    # among installer defaults so a no-SNI client gets the intended IP cert.
    configure = f"""
import secrets
from hiddifypanel.acme import challenges, state
from hiddifypanel.acme.issue import _self_check
from hiddifypanel.database import db
from hiddifypanel.models import ConfigEnum, Domain, DomainType, FakeMode, hconfig, set_hconfig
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
setup = {d.get("hiddifySetup")!r}
udp_port = 0
if setup is not None:
    from hiddifypanel import admin_credentials as credentials
    from hiddifypanel.models.admin import AdminMode, AdminUser
    owner = AdminUser.by_id(1)
    password = {d.get("password")!r}
    if owner is None or owner.mode != AdminMode.super_admin:
        raise RuntimeError("Missing installation owner")
    if credentials.password_problems(password, avoid=credentials.admin_avoid(owner)):
        print("CODEX_HIDDIFY_PASSWORD_REJECTED")
        raise RuntimeError("Invalid installation password")
    switches = {{ConfigEnum.admin_lang: setup["language"], ConfigEnum.lang: setup["language"],
                ConfigEnum.vless_enable: setup["vless"], ConfigEnum.hysteria_enable: setup["hysteria2"]}}
    if not hconfig(ConfigEnum.first_setup):
        if owner.password != password or any(hconfig(k) != v for k, v in switches.items()):
            raise RuntimeError("First setup already completed")
    else:
        if owner.password not in (None, "", password):
            raise RuntimeError("Owner password already configured")
        # The pinned quick-setup API uses the same owner password field.
        owner.password = password
        for key, value in switches.items():
            set_hconfig(key, value, commit=False)
        set_hconfig(ConfigEnum.first_setup, False, commit=False)
    if setup["hysteria2"]:
        udp_port = int(hconfig(ConfigEnum.hysteria_port))
db.session.commit()
# A first-start race can set a local failure before HAProxy is ready. Clear
# only that cooldown after a test challenge, never an actual CA rate limit.
failure = state.get_failure(identity) if {check_challenge!r} else None
if failure and not failure.rate_limited and failure.error and all(
        "HAProxy does not answer ACME challenges" in item for item in failure.error.split(" | ")):
    token = secrets.token_urlsafe(24)
    value = token + "." + secrets.token_urlsafe(24)
    try:
        if challenges.add(token, value) and _self_check(challenges.PREFIX + token, value) == "ok":
            state.clear_failure(identity)
    finally:
        challenges.remove(token)
print("CODEX_HIDDIFY_IDENTITY_CONFIGURED", udp_port)
"""
    # A Flask shell can exit successfully even if the submitted statement failed.
    return ("exec("+repr(configure)+")\n").encode()


def write_hiddify_settings(d, identity):
    result = hiddify_cli(["shell"],60,data=hiddify_settings(d,identity,check_challenge=True),ok=False)
    lines=[line.removeprefix(b">>> ").strip() for line in result.stdout.splitlines()]
    if b"CODEX_HIDDIFY_PASSWORD_REJECTED" in lines:
        raise core.Fault("HIDDIFY_PASSWORD")
    match=next((re.fullmatch(rb"CODEX_HIDDIFY_IDENTITY_CONFIGURED ([0-9]{1,5})",line)
                for line in lines if line.startswith(b"CODEX_HIDDIFY_IDENTITY_CONFIGURED ")),None)
    if result.returncode or not match:
        raise core.Fault("HIDDIFY_CONFIG")
    return int(match[1])


def configure_hiddify_identity(d, identity):
    udp_port=write_hiddify_settings(d,identity)
    applied=core.run(["bash",HIDDIFY/"scripts/apply_configs.sh","--no-gui","--no-log"],"HIDDIFY_APPLY",660,ok=False)
    if applied.returncode:
        raise core.Fault("HIDDIFY_APPLY")
    return udp_port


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


def confirmed_hiddify_setup(d, info, selected_only, *, require_tls=True):
    setup=d.get("hiddifySetup")
    if (not setup or not selected_only or (require_tls and not info.get("localHttps"))
            or not info.get("running") or info.get("version")!=HIDDIFY_VERSION):
        return None
    try:
        with (HIDDIFY/"data/current.json").open(encoding="utf-8") as src:
            rendered=json.loads(src.read(8*1024**2))["chconfigs"]["0"]
        wanted={"first_setup":False,"admin_lang":setup["language"],"lang":setup["language"],
                "vless_enable":setup["vless"],"hysteria_enable":setup["hysteria2"]}
        if any(rendered.get(key)!=value for key,value in wanted.items()):
            return None
        port=int(rendered["hysteria_port"]) if setup["hysteria2"] else 0
        if setup["hysteria2"] and not 1<=port<=65535:
            return None
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        return None
    check=f"""
from secrets import compare_digest
from hiddifypanel.models.admin import AdminMode, AdminUser
from hiddifypanel.panel.commercial.restapi.v2.admin.quick_setup_api import needs_quick_setup
owner = AdminUser.by_id(1)
if owner is not None and owner.mode == AdminMode.super_admin and owner.password and not needs_quick_setup():
    if compare_digest(owner.password.encode(), {d["password"].encode()!r}):
        print("CODEX_HIDDIFY_SETUP_PRESENT")
"""
    try:
        result=hiddify_cli(["shell"],30,data=("exec("+repr(check)+")\n").encode())
    except core.Fault:
        return None
    if any(line.removeprefix(b">>> ").strip()==b"CODEX_HIDDIFY_SETUP_PRESENT" for line in result.stdout.splitlines()):
        return port
    return None


def finish_hiddify_tls(d, record, marker):
    identity=record["tlsIdentity"]
    started=time.monotonic()
    info,selected_only=hiddify_managed_status(d,identity)
    timings=record.setdefault("timingsMs",{})
    timings["localVerification"]=round((time.monotonic()-started)*1000)
    if not record.get("identityConfigured"):
        udp_port=confirmed_hiddify_setup(d,info,selected_only)
        if udp_port is None and record.get("settingsBeforeRender") and not info["localHttps"]:
            staged=confirmed_hiddify_setup(d,info,selected_only,require_tls=False)
            if staged is not None:
                started=time.monotonic()
                # The rendered settings already match. Refresh the HTTP-01
                # readiness check before using the native certificate worker.
                write_hiddify_settings(d,identity)
                hiddify_cli(["issue-certificates","--timeout","120"],150,ok=False)
                info,selected_only=hiddify_managed_status(d,identity)
                timings["certificateIssuance"]=round((time.monotonic()-started)*1000)
                udp_port=staged
        if udp_port is None and (d.get("hiddifySetup") or not (selected_only and info["localHttps"])):
            started=time.monotonic()
            try:
                udp_port=configure_hiddify_identity(d,identity)
            except core.Fault as error:
                # Core and optional services share the apply exit status.
                if error.code not in ("HIDDIFY_APPLY","HIDDIFY_CERT"):
                    raise
                info,selected_only=hiddify_managed_status(d,identity)
                udp_port=confirmed_hiddify_setup(d,info,selected_only)
                if udp_port is None and (d.get("hiddifySetup") or not (selected_only and info["localHttps"])):
                    raise
                record["hiddifyApplyRecovered"]=True
            else:
                info,_=hiddify_managed_status(d,identity)
            timings["configuration"]=round((time.monotonic()-started)*1000)
        if d.get("hiddifySetup"):
            record.update(setupApplied=True, hiddifyUdpPort=udp_port or None)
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
    return dict(info, setupApplied=record.get("setupApplied",False), hiddifyUdpPort=record.get("hiddifyUdpPort"))


def supported_platform(panel, release, machine):
    os_info=dict(re.findall(r'^([A-Z_]+)=["\']?([A-Za-z0-9.]+)["\']?$',release,re.M))
    if panel=="hiddify":
        if machine not in SUI_ARCHIVES or (os_info.get("ID")!="ubuntu" or os_info.get("VERSION_ID") not in ("22.04","24.04","26.04")):
            raise core.Fault("HIDDIFY_PLATFORM")
    elif machine not in SUI_ARCHIVES or os_info.get("ID") not in ("ubuntu","debian"):
        raise core.Fault("PLATFORM")


def hiddify_report(record):
    names=("timingsMs","hiddifyServicesSeconds","hiddifyWarpWarning","hiddifyWarpDeferred","settingsBeforeRender",
           "hiddifyApplyRecovered","hiddifyPanelWheel")
    return {key:record[key] for key in names if key in record}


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
                return dict(info,kind="created",setupApplied=record.get("setupApplied",False),
                            hiddifyUdpPort=record.get("hiddifyUdpPort"),**hiddify_report(record))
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
                record.update(install_hiddify(d) or {})
                core.atomic(marker,json.dumps(record))
                info=hiddify_status(own=True)
            if not info["running"] or info["version"]!=HIDDIFY_VERSION or not info["panelLinks"]:
                raise core.Fault("HIDDIFY_HEALTH")
            if record.get("tlsIdentity"):
                info=finish_hiddify_tls(d,record,marker)
            info.update(hiddify_report(record))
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
