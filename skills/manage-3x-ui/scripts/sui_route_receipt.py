"""Render a route result using rule details and client-side exit samples."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from urllib.parse import quote

from deploy_form import render
from sui_nodes import SuiSession, find
from sui_probe import verify_node
from sui_subscriptions import public_base


PROTOCOLS = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "hysteria2": "Hysteria 2",
             "shadowsocks": "Shadowsocks", "tuic": "TUIC", "anytls": "AnyTLS"}
PROBE_DOMAIN = "www.cloudflare.com"
RECEIPT_VERSION = 5
REGIONS = {"US": "美国", "HK": "香港", "JP": "日本", "SG": "新加坡", "CN": "中国大陆",
           "TW": "台湾", "GB": "英国", "DE": "德国", "CA": "加拿大"}
EXPECTED_ERRORS = (HTTPException, OSError, ValueError, KeyError, TypeError, AttributeError)


def label_client(row):
    return str(row.get("desc") or f'用户 {row["id"]}').strip()[:48]


def label_inbound(row):
    return f'{PROTOCOLS.get(row["type"], row["type"])} · {row["listen_port"]}'


def plan_rule(plan):
    if plan.get("rule"):
        return plan["rule"]
    old = plan["before"].get("route", {}).get("rules", [])
    matching = [rule for rule in plan["after"]["route"]["rules"] if rule.get("outbound") == plan["tag"]]
    changed = [rule for rule in matching if rule not in old]
    if len(changed or matching) != 1:
        raise ValueError("无法定位这次分流规则")
    return (changed or matching)[0]


def probe_client(panel, choice, folder):
    summary, account = choice
    labels = {"user": label_client(account), "node": label_inbound(summary)}
    try:
        with SuiSession(panel) as session:
            client = find(session.rows("clients", account["id"]), "id", account["id"])
            inbound = find(session.rows("inbounds", summary["id"]), "id", summary["id"])
            if not client or not inbound or summary["id"] not in (client.get("inbounds") or []):
                return {**labels, "verified": False}
            link = next((row["uri"] for row in client.get("links", [])
                         if row.get("type") == "local" and row.get("remark") == inbound["tag"]), None)
            key = "shadowsocks16" if inbound.get("method") == "2022-blake3-aes-128-gcm" else inbound["type"]
            credential = client.get("config", {}).get(key)
            if not link or not credential:
                return {**labels, "verified": False}
            tls = find(session.rows("tls"), "id", inbound.get("tls_id")) or {}
            tls_client = tls.get("client") or {}
            base = public_base(session.request("settings"), session.host)
            sub = base + quote(client["name"], safe="") if base else None
            proof = verify_node(session, inbound, credential,
                                tls_client if (tls_client.get("reality") or {}).get("enabled") else None,
                                link, sub, folder)
            country = proof.get("country")
            return {**labels, "verified": proof["verified"], "httpStatus": proof.get("httpStatus"),
                    "country": REGIONS.get(country, country)}
    except EXPECTED_ERRORS:
        return {**labels, "verified": False}


def receipt(work, plan_id, plan, session, inventory):
    rule = plan_rule(plan)
    inbounds, clients, _ = inventory
    tags = rule.get("inbound") or [row["tag"] for row in inbounds.values()]
    names = rule.get("auth_user") or [client["name"] for client in clients.values()]
    affected = [(row, client) for client in clients.values() if client["name"] in names
                for row in inbounds.values() if row["tag"] in tags and row["id"] in client["inbounds"]]
    domains, suffixes = rule.get("domain") or [], rule.get("domain_suffix") or []
    by_domain = bool(domains or suffixes)
    model = {"name": session.receipt.get("name") or "S-UI", "outbound": plan["tag"], "added": bool(plan["new"]),
             "configVerified": plan["result"]["configVerified"], "delayMs": plan["result"]["outboundTest"].get("delayMs"),
             "byDomain": by_domain,
             "condition": " · ".join(filter(None, ["、".join(domains or suffixes),
                                                   "、".join(label_client(c) for c in clients.values()
                                                            if c["name"] in (rule.get("auth_user") or []))])),
             "inbounds": "、".join(dict.fromkeys(label_inbound(row) for row, _ in affected)),
             "order": plan.get("details", {}).get("order") or
                      f'第 {plan["after"]["route"]["rules"].index(rule) + 1} 条'}
    if plan.get("details"):
        model["condition"] = plan["details"]["condition"]
    model["target"] = {"node": model["inbounds"], "verified": False}
    # The standard client probe can verify a domain route's observed exit only when its trace host matches.
    matches_probe = PROBE_DOMAIN in domains or any(PROBE_DOMAIN.endswith(suffix) for suffix in suffixes)
    if affected and (not by_domain or matches_probe):
        primary = affected[0]
        other_paths = [(row, client) for client in clients.values() for row in inbounds.values()
                       if row["id"] in client["inbounds"] and (client["name"] not in names or row["tag"] not in tags)]
        tls = {row["id"]: ((row.get("server") or {}).get("reality") or {}).get("enabled")
               for row in session.rows("tls")}
        other_paths.sort(key=lambda choice: (choice[0]["id"] != primary[0]["id"],
                                             choice[0]["type"] != primary[0]["type"],
                                             tls.get(choice[0].get("tls_id")) != tls.get(primary[0].get("tls_id"))))
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(probe_client, session.receipt, primary, work)
            second = pool.submit(probe_client, session.receipt, other_paths[0], work) if other_paths else None
            model["target"] = first.result()
            if second:
                model["control"] = second.result()
    return render(work / "s-ui-route-cards", "sui-route-result.html", model, "sui-route-result-" + plan_id)
