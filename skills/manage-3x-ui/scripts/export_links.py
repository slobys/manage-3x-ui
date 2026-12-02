"""Write the selected client import URIs from a JSON array on stdin, without echoing them."""
import argparse
import base64
import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


TYPE_CODES = {"vless": "VL", "vmess": "VM", "trojan": "TJ", "ss": "SS", "hysteria2": "HY2", "hy2": "HY2"}


def naming_parts(stamp, region):
    formats = {6: "%y%m%d", 10: "%y%m%d%H%M", 12: "%y%m%d%H%M%S"}
    if len(stamp) not in formats or not stamp.isascii() or not stamp.isdigit():
        raise ValueError("use YYMMDD, YYMMDDHHMM or YYMMDDHHMMSS")
    try:
        datetime.strptime(stamp, formats[len(stamp)])
    except ValueError:
        raise ValueError("invalid creation date or time") from None
    if len(region) != 2 or not region.isascii() or not region.isalpha():
        raise ValueError("use a two-letter region code")
    return stamp, region.upper()


def with_display_name(uri, scheme, name):
    original, fragment, _ = uri.partition("#")
    prefix, payload = original.split("://", 1)
    if scheme != "vmess" or "@" in payload:
        return original + "#" + name
    # v2rayN-style VMess stores its display name in the Base64 JSON payload.
    try:
        obj = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True))
    except (ValueError, UnicodeError):
        raise ValueError("unrecognized VMess share format for renaming") from None
    if not isinstance(obj, dict):
        raise ValueError("expected a VMess share object")
    if obj.get("ps") == name and not fragment:
        return uri
    obj["ps"] = name
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encoder = base64.urlsafe_b64encode if "-" in payload or "_" in payload else base64.b64encode
    return prefix + "://" + encoder(data).decode("ascii")


def check_ws_tls(uri, expected):
    fields = {"clientId", "endpoint", "port", "path", "sni", "host", "strictTls"}
    if not isinstance(expected, dict) or set(expected) - fields:
        raise ValueError("invalid fields in vlessWsTls expectation")
    if "strictTls" in expected and type(expected["strictTls"]) is not bool:
        raise ValueError("strictTls must be a boolean")
    if not uri.lower().startswith("vless://"):
        raise ValueError("selected link is not VLESS + WS + TLS")
    parts = urlsplit(uri)
    query = parse_qs(parts.query, keep_blank_values=True)
    if parts.scheme.lower() != "vless" or query.get("type") != ["ws"] or query.get("security") != ["tls"]:
        raise ValueError("selected link is not VLESS + WS + TLS")
    if any(len(query.get(key, [])) > 1 for key in ("path", "sni", "host")):
        raise ValueError("ambiguous WS or TLS parameters")
    if expected.get("strictTls", True):
        flags = {"insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"}
        if any(v.strip().lower() not in {"0", "false", "no", "off"} for k, vals in query.items() if k.lower() in flags for v in vals):
            raise ValueError("share link requests disabled certificate verification")
    host = parts.hostname
    actual = {"clientId": unquote(parts.username or ""), "endpoint": host, "port": parts.port,
              "path": query.get("path", ["/"])[0], "sni": query.get("sni", [host])[0],
              "host": query.get("host", [host])[0]}
    for field, observed in actual.items():
        if field not in expected:
            continue
        wanted = expected[field]
        if field in {"host", "sni", "endpoint"} and isinstance(wanted, str) and isinstance(observed, str):
            observed, wanted = observed.casefold(), wanted.casefold()
        if type(wanted) is not type(observed) or wanted != observed:
            raise ValueError(f"share link differs from the expected {field}")


def encode_links(items, expected=None, compact=None):
    if not isinstance(items, list) or not items:
        raise ValueError("expected a non-empty JSON array of selected node links")
    unique = {}
    names = {}
    for uri in items:
        if not isinstance(uri, str) or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in uri):
            raise ValueError("invalid characters in a node link")
        scheme, sep, content = uri.partition("://")
        if not sep or not content or scheme.lower() not in TYPE_CODES:
            raise ValueError("expected a supported node import link")
        if scheme.lower() not in {"vmess", "ss"}:
            try:
                parts = urlsplit(uri)
                valid = bool(parts.hostname)
                if scheme.lower() in {"vless", "trojan"}:
                    valid = valid and bool(parts.username) and parts.port is not None and parts.port > 0
                # Hysteria 2 also permits omitted auth, default ports and multi-port authorities.
            except ValueError:
                valid = False
            if not valid:
                raise ValueError("incomplete node URI")
        if expected is not None:
            check_ws_tls(uri, expected)
        if compact:
            stamp, region = compact
            name = f"{stamp}-{TYPE_CODES[scheme.lower()]}-{region}"
            uri = with_display_name(uri, scheme.lower(), name)
            if name in names and names[name] != uri:
                raise ValueError("distinct nodes share a name; use their creation times for disambiguation")
            names[name] = uri
        unique[uri] = None
    return ("\n".join(unique) + "\n").encode("utf-8"), len(unique)


def export(dest, data):
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(dir=dest.parent, prefix=".node-link-")
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            if os.name == "nt":
                os.rename(temp, dest)  # Windows rename refuses an existing destination.
            else:
                os.link(temp, dest)  # Atomic publication without replacing an existing name.
            status = "created"
        except FileExistsError:
            status = "unchanged"
        if dest.is_symlink() or not dest.is_file() or dest.stat().st_size != len(data) or dest.read_bytes() != data:
            raise ValueError("destination has different content; choose a new filename")
        return status
    finally:
        temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--compact", nargs=2, metavar=("STAMP", "REGION"),
                        help="name the selected node by creation date, protocol and region, e.g. 261202-HY2-HK")
    args = parser.parse_args()
    try:
        request = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
        if isinstance(request, dict):
            if set(request) != {"links", "vlessWsTls"} or not isinstance(request["vlessWsTls"], dict):
                raise ValueError("expected links and a vlessWsTls expectation object")
            items, expected = request["links"], request["vlessWsTls"]
        else:
            items, expected = request, None
        compact = naming_parts(*args.compact) if args.compact else None
        data, count = encode_links(items, expected, compact)
        status = export(args.output, data)
    except (UnicodeError, json.JSONDecodeError):
        print("Input must be a UTF-8 JSON array of links.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    except OSError as error:
        print(f"File I/O failed ({error.__class__.__name__}, errno={error.errno}).", file=sys.stderr)
        return 1
    print(json.dumps({"status": status, "links": count, "readback": True, "wsTlsParametersChecked": expected is not None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
