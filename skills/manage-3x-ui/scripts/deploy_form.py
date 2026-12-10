"""Bind an encrypted form to this workspace. Only the submit command opens its contents."""
import base64
import ctypes
import ipaddress
import json
import os
import re
import secrets
import time
from ctypes import wintypes
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from card_file import script_json, write_fragment
from client_host import host_name


ASSETS = Path(__file__).resolve().parents[1] / "assets"
VERSION = "v3.12.0"
PANELS = {
    "3x-ui": ("3X-UI", VERSION),
    "s-ui": ("S-UI", "v1.6.9"),
    "hiddify": ("Hiddify Manager", "v14.2.0"),
}
HIDDIFY_COMMON_PASSWORDS = {"password","password1","passw0rd","123456789","1234567890","12345678","qwerty123",
                            "qwertyuiop","iloveyou","admin123","administrator","letmein123","welcome123",
                            "abc123456","hiddify","hiddify123"}


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def atomic(path, data):
    with NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        tmp = Path(f.name)
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def protect(data, opening=False):
    # POSIX uses the owner-only directory and mkstemp's mode 0600.
    if os.name != "nt":
        return data

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("ptr", ctypes.POINTER(ctypes.c_ubyte))]

    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source, dest = Blob(len(data), buffer), Blob()
    api = ctypes.windll.crypt32
    fn = api.CryptUnprotectData if opening else api.CryptProtectData
    if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(dest)):
        raise ValueError("Windows 凭据保护不可用")
    try:
        return ctypes.string_at(dest.ptr, dest.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(dest.ptr, ctypes.c_void_p))


def save_private(path, value):
    atomic(path, protect(json.dumps(value, ensure_ascii=False).encode()))


def read_private(path):
    return json.loads(protect(path.read_bytes(), opening=True))


def render(folder, asset, model, stem):
    template = (ASSETS / asset).read_text(encoding="utf-8")
    if "__SEAL_CARD__" in template:
        template=template.replace("__SEAL_CARD__",(ASSETS/"seal-card.js").read_text(encoding="utf-8"))
    markup = template.replace("__PANEL_CARD__", stem).replace("__PANEL_DATA__", script_json(model))
    return str(write_fragment(folder, markup, stem))


def new_form(state, visual, *, asset="panel-form.html", stem="panel-form", status="awaiting_deployment", display=None, binding=None):
    token = secrets.token_hex(16)
    folder = private_dir(state / token)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode("ascii")
    save_private(folder / "key.bin", {"pem": private_pem, "issued": int(time.time()),"binding":binding})
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    model = {"version": VERSION, **(display or {}),"id": token, "key": base64.b64encode(pub).decode(), "host":host_name()}
    return {"status":status,"visualPath":render(visual,asset,model,stem+"-"+token)}


def panel_form(state, visual, panel):
    label, version = PANELS[panel]
    return new_form(state, visual, display={"panel":panel,"label":label,"version":version,"hiddifySetup":panel=="hiddify"},
                    binding={"panel":panel} if panel != "3x-ui" else None)


def split_wire(wire, heading="部署 3X-UI"):
    if not isinstance(wire, str) or len(wire) > 18000:
        raise ValueError("部署提交格式无效")
    lines = wire.strip().splitlines()
    if len(lines) != 2:
        raise ValueError("需要原卡片提交的完整加密指令")
    match = re.fullmatch(re.escape(heading)+r" · ([0-9a-f]{32})", lines[0])
    data = re.fullmatch(r"XUI1\.([A-Za-z0-9_-]{342})\.([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{22,16000})", lines[1])
    if not match or not data:
        raise ValueError("部署提交格式无效")
    return match[1], [base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)) for b in data.groups()]


def open_form(folder, token, parts, panel="3x-ui"):
    fields,binding=decrypt_form(folder,token,parts)
    if binding != (None if panel=="3x-ui" else {"panel":panel}):
        raise ValueError("加密提交的面板类型与原卡不一致，请从原卡提交")
    if panel=="3x-ui":
        return validate(fields)
    if not isinstance(fields,dict) or {"autoMcp","dualSubscriptions"} & fields.keys():
        raise ValueError("此面板不支持 3X-UI 的 MCP 或订阅选项")
    setup=None
    if panel=="hiddify":
        setup=fields.get("hiddifySetup")
        if (type(fields.get("freshServer")) is not bool or not fields["freshServer"] or
                fields.get("admin") != "" or fields.get("ufw") is not False or
                fields.get("panelPort") != 443):
            raise ValueError("请确认使用干净的 Ubuntu VPS，并使用 Hiddify 的固定端口和官方管理员账号")
        if "hiddifySetup" in fields:
            if (not isinstance(setup,dict) or set(setup)!={"language","vless","hysteria2"} or
                    setup["language"] not in ("zh","en") or any(type(setup[key]) is not bool for key in ("vless","hysteria2"))):
                raise ValueError("请从原卡选择 Hiddify 面板语言和初始协议")
            password=fields.get("password")
            if (not isinstance(password,str) or len(password)<10 or len(set(password))<5 or "owner" in password.lower() or
                    password.lower() in HIDDIFY_COMMON_PASSWORDS or
                    any(not re.search(pattern,password) for pattern in ("[a-z]","[A-Z]","[0-9]"))):
                raise ValueError("请使用至少 10 位、含大小写字母和数字的强密码，并避开常用密码与账户名称")
        elif fields.get("password") != "":
            raise ValueError("请使用新版 Hiddify 部署表单设置管理员密码")
        fields={k:v for k,v in fields.items() if k not in ("freshServer","hiddifySetup")}
    d=validate(fields)
    if panel=="hiddify":
        if len(d["domain"])>64:
            raise ValueError("Hiddify 原生证书签发要求域名不超过 64 字符")
        d.pop("admin")
        if setup is None:
            d.pop("password")
        else:
            d["hiddifySetup"]=setup
    elif d["password"].lower() in {"admin","password"} or len(d["password"]) < 12:
        raise ValueError("S-UI 管理员密码需要至少 12 个字符；留空可自动生成")
    return {**d,"panel":panel}


def decrypt_form(folder, token, parts):
    if not (folder / "key.bin").is_file():
        raise ValueError("此部署卡不在当前工作区，请重新打开部署卡")
    record = read_private(folder / "key.bin")
    if time.time() - record["issued"] > 7 * 86400:
        raise ValueError("部署卡已过期，请打开新卡")
    try:
        pem = serialization.load_pem_private_key(record["pem"].encode(), password=None)
        key = pem.decrypt(parts[0], padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        fields = json.loads(AESGCM(key).decrypt(parts[1], parts[2], token.encode()))
    except Exception:
        raise ValueError("部署提交未通过完整性校验，请从原卡重新提交") from None
    return fields,record.get("binding")


def validate(fields):
    names = {"name", "ip", "domain", "sshUser", "sshPort", "auth", "sshPassword", "keyPath",
             "panelPort", "admin", "password", "ufw"}
    options = {"autoMcp", "dualSubscriptions"}
    if (not isinstance(fields, dict) or set(fields)-options != names or type(fields["ufw"]) is not bool
            or any(type(fields[k]) is not bool for k in options & fields.keys())):
        raise ValueError("部署字段不完整")
    d = dict(fields)
    for k in names - {"sshPort", "panelPort", "ufw"}:
        if not isinstance(d[k], str) or len(d[k]) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in d[k]):
            raise ValueError("字段包含无效字符或过长")
    try:
        address = ipaddress.ip_address(d["ip"].strip())
    except ValueError:
        raise ValueError("服务器地址必须是公网 IPv4 或 IPv6") from None
    if not address.is_global or address.is_multicast or "%" in str(address) or getattr(address, "ipv4_mapped", None):
        raise ValueError("服务器地址必须是公网单播 IP")
    d["ip"] = str(address)
    if d["domain"].strip():
        try:
            domain = d["domain"].strip().rstrip(".").encode("idna").decode().lower()
        except UnicodeError:
            raise ValueError("HTTPS 域名格式不正确") from None
        if (len(domain) > 253 or "." not in domain or domain.rsplit(".", 1)[1].isdigit() or
                not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split("."))):
            raise ValueError("请只填写 HTTPS 域名，不含协议、端口或路径")
        d["domain"] = domain
    else:
        d["domain"] = ""
    for k in ("sshPort", "panelPort"):
        if type(d[k]) is not int or not 1 <= d[k] <= 65535:
            raise ValueError("端口须在 1–65535 之间")
    if 80 in (d["panelPort"], d["sshPort"]) or d["sshPort"] == d["panelPort"]:
        raise ValueError("SSH、面板和证书验证（80）需要使用不同端口")
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9._-]{0,63}\$?", d["sshUser"]):
        raise ValueError("SSH 用户名格式不正确")
    if d["auth"] not in {"password", "key"} or (d["auth"] == "password" and (not d["sshPassword"] or d["keyPath"])):
        raise ValueError("请检查 SSH 登录方式和凭据")
    if len(d["name"]) > 80 or len(d["admin"].encode()) > 64 or len(d["password"].encode()) > 72:
        raise ValueError("服务器名称、管理员用户名或密码过长（面板密码最多 72 字节）")
    d["admin"] = d["admin"].strip() or "admin_" + secrets.token_hex(4)
    d["password"] = d["password"] or secrets.token_urlsafe(24)
    d["name"] = d["name"].strip()
    return d
