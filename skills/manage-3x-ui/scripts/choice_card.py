"""Build native Codex questions and match submitted answers to the original menu."""
import hashlib
import json
import re


class ChoiceError(ValueError):
    """Safe to show to the user."""


EMPTY = "尚未选择"
NEW = "新建独立客户端"
REFRESH = "刷新客户端"
CANCEL = "取消创建"


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS node_cards(
        menu TEXT PRIMARY KEY, catalog TEXT NOT NULL, profile TEXT, client INTEGER, locked_profile TEXT)""")
    db.execute("""CREATE TABLE IF NOT EXISTS card_answers(
        thread TEXT NOT NULL, event TEXT NOT NULL, menu TEXT NOT NULL, answer TEXT NOT NULL,
        PRIMARY KEY(thread,event))""")
    db.execute("""CREATE TABLE IF NOT EXISTS card_titles(
        menu TEXT PRIMARY KEY, thread TEXT NOT NULL, base TEXT NOT NULL, title TEXT NOT NULL,
        UNIQUE(thread,title))""")


def card_subject(db, row, catalog):
    request = json.loads(row["request"])
    region = request["region"]
    region = {"HK": "香港", "US": "美国"}.get(region, region)
    if request.get("connection"):
        region += " · " + request["connection"]
    base = region + " " + catalog["family"]
    profiles = catalog["profiles"]
    if len(profiles) == 1 and profiles[0]["label"] != catalog["family"]:
        base += " · " + profiles[0]["label"]
    # Native replies echo the actual question title. Distinguish even two identical unsubmitted requests.
    number = db.execute("SELECT count(*) FROM card_titles WHERE thread=? AND base=?",
                        (row["thread"], base)).fetchone()[0] + 1
    while True:
        title = base if number == 1 else f"{base}（请求 {number}）"
        added = db.execute("INSERT OR IGNORE INTO card_titles VALUES (?,?,?,?)",
                           (row["id"], row["thread"], base, title))
        if added.rowcount:
            return title
        existing = db.execute("SELECT title FROM card_titles WHERE menu=?", (row["id"],)).fetchone()
        if existing:
            return existing["title"]
        number += 1


def ensure(db, row, catalog=None, saved_profile=None):
    current = db.execute("SELECT * FROM node_cards WHERE menu=?", (row["id"],)).fetchone()
    if current:
        saved = json.loads(current["catalog"])
        if "subject" in saved:
            return current
        saved["subject"] = card_subject(db, row, saved)
        db.execute("UPDATE node_cards SET catalog=? WHERE menu=?", (json.dumps(saved, ensure_ascii=False), row["id"]))
        return db.execute("SELECT * FROM node_cards WHERE menu=?", (row["id"],)).fetchone()
    # Menus saved by earlier skill versions already specified an exact protocol.
    if catalog is None:
        fixed = json.loads(row["request"])["profile"]
        catalog = {"family": fixed, "profiles": [{"key": fixed, "label": fixed}]}
    catalog = {**catalog, "subject": card_subject(db, row, catalog)}
    profiles = catalog["profiles"]
    selected = profiles[0]["key"] if len(profiles) == 1 else None
    if saved_profile in {p["key"] for p in profiles}:
        selected = saved_profile
    db.execute("INSERT INTO node_cards VALUES (?,?,?,?,?)",
               (row["id"], json.dumps(catalog, ensure_ascii=False), selected, row["selection"],
                selected if row["selection"] is not None else None))
    return db.execute("SELECT * FROM node_cards WHERE menu=?", (row["id"],)).fetchone()


def account_label(account):
    suffix = "" if account["status"] == "可用" else "，" + account["status"]
    return f"{account['email']}（{account['count']} 个节点{suffix}）"


def preset_label(profile, recommended):
    if not profile.get("combination"):
        return profile["label"]
    mark = "（推荐）" if profile["key"] == recommended else ""
    return f"{profile['title']}{mark} · {profile['combination']}"


def questions(row, card):
    catalog = json.loads(card["catalog"])
    profiles = catalog["profiles"]
    subject = catalog["subject"]
    recommended = catalog.get("recommendedProfile")
    protocols = {preset_label(p, recommended): p["key"] for p in profiles}
    clients = {account_label(c): c["number"] for c in json.loads(row["choices"])}
    return {
        "profile": (subject + " 用哪种协议组合？", protocols),
        "client": (subject + " 加到哪个客户端？", {**clients, NEW: 0, REFRESH: "refresh", CANCEL: "cancel"}),
    }


def public_menu(row, card, notice=None):
    request = json.loads(row["request"])
    catalog = json.loads(card["catalog"])
    fields = ("number", "email", "count", "enabled", "status")
    options = [{k: c[k] for k in fields} for c in json.loads(row["choices"])]
    pending = []
    for field, (title, choices) in questions(row, card).items():
        if card[field] is None:
            if field == "profile" and catalog.get("recommendedProfile") in choices.values():
                buttons = [*sorted(choices, key=lambda label: choices[label] != catalog["recommendedProfile"]), EMPTY, CANCEL]
            else:
                buttons = [EMPTY, *choices] + ([CANCEL] if field == "profile" else [])
            pending.append({"title": title, "options": buttons})
    status = "awaiting_choices" if card["profile"] is None else "awaiting_client"
    result = {"status": status if pending else "selection_submitted",
              "menuId": row["id"], "region": request["region"], "profile": card["profile"], "selectedClient": card["client"],
              "subject": catalog["subject"], "family": catalog["family"],
              "protocolOptions": catalog["profiles"], "recommendedProfile": catalog.get("recommendedProfile"), "options": options,
              "newOption": 0, "form": {"questions": pending}}
    if notice:
        result["notice"] = notice
    return result


def submitted(db, row, card, responses):
    if not isinstance(responses, list) or not 1 <= len(responses) <= 2:
        raise ChoiceError("等待点选卡片的实际提交结果")
    prompts = questions(row, card)
    by_title = {title: (key, options) for key, (title, options) in prompts.items()}
    answers, indices = {}, set()
    call = None
    for entry in responses:
        if not isinstance(entry, dict) or entry.get("question") not in by_title:
            raise ChoiceError("提交的问题与原卡片不符，请使用该节点的卡片")
        try:
            tool, call_id, index = json.loads(entry["questionItemId"])
        except (TypeError, KeyError, ValueError):
            raise ChoiceError("缺少已提交的点选回执") from None
        field, allowed = by_title[entry["question"]]
        if (tool != "request_user_input_async" or not isinstance(call_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{3,160}", call_id)
                or type(index) is not int or index not in (0, 1) or index in indices
                or (call is not None and call != call_id) or field in answers):
            raise ChoiceError("点选回执与同一张卡片不匹配")
        call = call_id
        indices.add(index)
        answer = entry.get("answer")
        if not isinstance(answer, str):
            raise ChoiceError("等待已提交的选项")
        answer = answer.strip()
        event = f"{call_id}/{index}"
        other_menu = db.execute("SELECT 1 FROM card_answers WHERE thread=? AND menu<>? AND event IN (?,?)",
                                (row["thread"], row["id"], f"{call_id}/0", f"{call_id}/1")).fetchone()
        if other_menu:
            raise ChoiceError("点选回执属于同一聊天中的另一张卡片")
        digest = hashlib.sha256((entry["question"] + "\n" + answer).encode()).hexdigest()
        old = db.execute("SELECT menu,answer FROM card_answers WHERE thread=? AND event=?",
                         (row["thread"], event)).fetchone()
        if old and (old["menu"], old["answer"]) != (row["id"], digest):
            raise ChoiceError("此回执已属于另一项选择，请使用原卡片")
        db.execute("INSERT OR IGNORE INTO card_answers VALUES (?,?,?,?)", (row["thread"], event, row["id"], digest))
        if answer in {CANCEL, "取消", "cancel"}:
            answers[field] = "cancel"
        elif answer in {EMPTY, ""}:
            answers[field] = None
        else:
            answers[field] = allowed.get(answer, answer)
    return answers


def resolve_profile(value, card):
    if not isinstance(value, str) or not value:
        return None
    catalog = json.loads(card["catalog"])
    return next((p["key"] for p in catalog["profiles"] if value in
                 (p["key"], p["label"], p.get("title"), p.get("combination"), preset_label(p, catalog.get("recommendedProfile")))), None)
