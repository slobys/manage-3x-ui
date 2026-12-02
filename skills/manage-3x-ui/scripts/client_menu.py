"""Thread-scoped client selection. Keep account names and identity fingerprints on disk."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
import choice_card
from choice_card import ChoiceError
import styled_picker


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fingerprint(sub_id):
    return digest(str(sub_id or ""))


def offer(db, data, thread, turn):
    request = json.dumps(data["request"], sort_keys=True, separators=(",", ":"))
    replaces = data.get("replaces")
    operation = thread + "/" + data["turnKey"] + "/" + request
    menu_id = digest(operation + ("/refresh/" + replaces if replaces else ""))[:32]
    saved_profile = None
    if replaces:
        previous = db.execute("SELECT * FROM menus WHERE id=? AND thread=?", (replaces, thread)).fetchone()
        if not previous or previous["request"] != request or previous["state"] not in {"open", "superseded"}:
            raise ChoiceError("原节点请求已发生变化，请按原选择续办")
        saved_profile = choice_card.ensure(db, previous)["profile"]
        db.execute("UPDATE menus SET state='superseded' WHERE id=?", (replaces,))
    choices = []
    for number, account in enumerate(data["rows"], 1):
        choices.append({"number": number, "email": account["email"], "count": account["count"],
                        "enabled": account["enabled"], "status": account["status"], "created": account["created"],
                        "sid": fingerprint(account["subId"]), "accountId": account.get("accountId")})
    db.execute("INSERT OR IGNORE INTO menus VALUES (?,?,?,?,?,?,?,'open',NULL,NULL)",
               (menu_id, thread, turn, request, data["panel"], data["target"], json.dumps(choices, ensure_ascii=False)))
    row = db.execute("SELECT * FROM menus WHERE id=?", (menu_id,)).fetchone()
    card = choice_card.ensure(db, row, data.get("dialog"), saved_profile)
    return choice_card.public_menu(row, card)


def choice_number(answer, choices):
    if type(answer) is int:
        return answer
    if answer in {"新建", choice_card.NEW}:
        return 0
    if re.fullmatch(r"0|[1-9][0-9]{0,8}", answer):
        return int(answer)
    name = answer.removeprefix("名称 ").strip()
    return next((option["number"] for option in choices
                 if option["email"] == name or choice_card.account_label(option) == name), -1)


def pick(db, row, data, turn):
    menu_id = row["id"]
    if row["state"] == "cancelled":
        return {"status": "cancelled"}
    card = choice_card.ensure(db, row)
    if data.get("cardReply") is not None and row["turn"] != turn:
        answers = styled_picker.read_reply(data["cardReply"], row, card)
    elif data.get("responses") is not None:
        answers = choice_card.submitted(db, row, card, data["responses"])
    elif row["turn"] != turn:
        answers = {"client": data.get("choice")}
        if data.get("profileChoice") is not None:
            answers["profile"] = data["profileChoice"]
    else:
        return choice_card.public_menu(row, card, "等待你在卡片中提交选择")
    if all(value is None or value == "" for value in answers.values()):
        return choice_card.public_menu(row, card, "等待你点选并提交")
    request = json.loads(row["request"])
    values = [v.strip() if isinstance(v, str) else v for v in answers.values()]
    cancel = any(v in ("取消", "cancel", choice_card.CANCEL) for v in values)
    refresh = any(v in ("刷新", "重新列出", "refresh", choice_card.REFRESH) for v in values)
    if cancel or refresh:
        if row["state"] != "open":
            raise ChoiceError("此请求已开始执行，请按原选择续办")
        if cancel:
            db.execute("UPDATE menus SET state='cancelled' WHERE id=?", (menu_id,))
            return {"status": "cancelled"}
        profile = choice_card.resolve_profile(answers.get("profile"), card)
        if profile:
            db.execute("UPDATE node_cards SET profile=? WHERE menu=?", (profile, menu_id))
        return {"status": "refresh_requested", "menuId": menu_id, "request": request}
    choices = json.loads(row["choices"])
    profile, number = card["profile"], card["client"]
    if answers.get("profile") is not None:
        profile = choice_card.resolve_profile(answers["profile"], card)
    if answers.get("client") is not None:
        value = answers["client"]
        number = choice_number(value if type(value) is int else str(value).strip(), choices)
        if not 0 <= number <= len(choices):
            number = None
    if profile is None and number is not None and "profile" not in answers:
        profile = choice_card.resolve_profile(json.loads(card["catalog"]).get("recommendedProfile"), card)
    if card["locked_profile"] and profile != card["locked_profile"]:
        raise ChoiceError("此请求已选定其他协议组合，请按原选择续办")
    if row["selection"] is not None and number != row["selection"]:
        raise ChoiceError("此请求已选定其他客户端，请按原选择续办")
    db.execute("UPDATE node_cards SET profile=?,client=? WHERE menu=?", (profile, number, menu_id))
    if profile is None or number is None:
        return choice_card.public_menu(row, choice_card.ensure(db, row), "点选剩余项目后提交即可")
    request = {k: v for k, v in request.items() if k not in {"family", "network", "security"}}
    request["profile"] = profile
    job = db.execute("SELECT job_id,started FROM binding_jobs WHERE menu_id=?", (menu_id,)).fetchone()
    # The panel retains completed attachment jobs for 15 minutes. After that, reconcile the actual binding.
    pending = job["job_id"] if job and time.time() - job["started"] < 900 else None
    return {"status": "picked", "number": number, "menuId": menu_id, "request": request,
            "panel": row["panel"], "target": row["target"], "jobId": pending,
            "email": choices[number - 1]["email"] if number else None}


def lock_choice(db, row, data, turn):
    number = data["number"]
    choices = json.loads(row["choices"])
    card = choice_card.ensure(db, row)
    profile = data.get("profile", card["profile"])
    received = db.execute("SELECT 1 FROM card_answers WHERE menu=? LIMIT 1", (row["id"],)).fetchone()
    if ((row["turn"] == turn and (not received or number != card["client"])) or row["state"] == "cancelled"
            or not profile or profile != card["profile"] or type(number) is not int or not 0 <= number <= len(choices)):
        raise ChoiceError("客户端选择无效或已经取消")
    if (row["panel"], row["target"]) != (data["panel"], data["target"]):
        raise ChoiceError("面板或目标实例已发生变化，请重新列出客户端")
    account_id = None
    if number:
        chosen = choices[number - 1]
        account = data["account"]
        account_id = account.get("id")
        if (not chosen["accountId"] and not chosen["created"] and chosen["sid"] == fingerprint("")):
            raise ChoiceError("面板没有提供足以区分同名客户端的身份信息，请另选客户端")
        if (account.get("email") != chosen["email"] or type(account_id) is not int or account_id <= 0
                or (chosen["accountId"] and chosen["accountId"] != account_id)
                or account.get("createdAt") != chosen["created"] or fingerprint(account.get("subId")) != chosen["sid"]):
            raise ChoiceError("所选客户端已更名、被替换或订阅已变更，请刷新清单")
    if row["selection"] is not None and (row["selection"], row["account_id"]) != (number, account_id):
        raise ChoiceError("清单已被另一项选择使用")
    if row["state"] == "open":
        db.execute("UPDATE menus SET state='chosen',selection=?,account_id=? WHERE id=?", (number, account_id, row["id"]))
        db.execute("UPDATE node_cards SET locked_profile=?,client=? WHERE menu=?", (profile, number, row["id"]))
    return {"locked": True}


def menu_action(data, root):
    if not data.get("threadKey") or not data.get("turnKey"):
        raise ChoiceError("没有当前聊天与消息的标识，无法安全续接编号")
    action, thread, turn = data["action"], digest(data["threadKey"]), digest(data["turnKey"])
    folder = Path(root) / "work" / "3x-ui-requests"
    folder.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(folder / "client-menus.sqlite3", timeout=5)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS menus(
            id TEXT PRIMARY KEY, thread TEXT NOT NULL, turn TEXT NOT NULL, request TEXT NOT NULL,
            panel TEXT NOT NULL, target TEXT NOT NULL, choices TEXT NOT NULL, state TEXT NOT NULL,
            selection INTEGER, account_id INTEGER)""")
        db.execute("""CREATE TABLE IF NOT EXISTS binding_jobs(
            menu_id TEXT PRIMARY KEY, job_id TEXT NOT NULL, started INTEGER NOT NULL)""")
        choice_card.initialize(db)
        db.execute("BEGIN IMMEDIATE")
        if action == "offer":
            return offer(db, data, thread, turn)
        menu_id = data.get("menuId")
        if action in ("pick","route") and data.get("cardReply") is not None:
            _, title, _ = styled_picker.split_reply(data["cardReply"])
            target = db.execute("SELECT menu FROM card_titles WHERE thread=? AND title=?", (thread, title)).fetchone()
            if not target or (menu_id is not None and target["menu"] != menu_id):
                raise ChoiceError("此选择与当前聊天的原卡片不匹配")
            menu_id = target["menu"]
        if menu_id is None and action in ("pick","route"):
            active = db.execute("SELECT id FROM menus WHERE thread=? AND state IN ('open','chosen')", (thread,)).fetchall()
            if len(active) != 1:
                raise ChoiceError("请依据原节点请求的清单继续，当前聊天没有唯一的待选节点")
            menu_id = active[0]["id"]
        if not isinstance(menu_id, str) or not re.fullmatch(r"[0-9a-f]{32}", menu_id):
            raise ChoiceError("缺少有效的客户端清单标识")
        row = db.execute("SELECT * FROM menus WHERE id=? AND thread=?", (menu_id, thread)).fetchone()
        if not row:
            raise ChoiceError("此客户端清单不属于当前聊天，请重新列出")
        if row["state"] == "superseded":
            raise ChoiceError("原清单已刷新，请使用新清单的编号")
        if action == "route":
            request = json.loads(row["request"])
            route = {"menuId": menu_id, "connection": request.get("connection"), "state": row["state"]}
            old_binding = folder / ("named-" + menu_id + ".bin")
            if request.get("custom") and request.get("nodeId") == 0 and not route["connection"] and old_binding.is_file():
                from deploy_form import read_private
                bound = read_private(old_binding)
                if not bound["local"] or bound["panel"] != row["panel"] or bound["panel"] != row["target"]:
                    raise ChoiceError("原卡绑定的面板身份不一致")
                route["connection"] = bound["alias"]
                if row["state"] == "done":
                    route["oldReceipt"] = True
                else:
                    job = folder / ("apply-" + menu_id)
                    if (job / "plan.bin").exists() or (job / "node.bin").exists():
                        raise ChoiceError("旧卡的写入已提交，请按原入站回读")
                    request.pop("custom")
                    request.pop("nodeId")
                    request.update(region=bound["region"], connection=bound["alias"])
                    db.execute("UPDATE menus SET request=? WHERE id=?",
                               (json.dumps(request, sort_keys=True, separators=(",", ":")), menu_id))
            return route
        if action == "pick":
            return pick(db, row, data, turn)
        if action == "reselect_client" and row["state"] == "open":
            db.execute("UPDATE node_cards SET client=NULL WHERE menu=?", (menu_id,))
            return choice_card.public_menu(row, choice_card.ensure(db, row), data["notice"])
        if action == "lock_choice":
            return lock_choice(db, row, data, turn)
        if row["state"] not in {"chosen", "done"}:
            raise ChoiceError("客户端清单状态无效")
        if action == "binding_job":
            job_id = data.get("jobId")
            if job_id is None:
                db.execute("DELETE FROM binding_jobs WHERE menu_id=?", (menu_id,))
            elif isinstance(job_id, str) and re.fullmatch(r"[0-9a-fA-F-]{36}", job_id):
                db.execute("INSERT OR REPLACE INTO binding_jobs VALUES (?,?,?)", (menu_id, job_id, int(time.time())))
            else:
                raise ChoiceError("面板绑定任务标识无效")
            return {"saved": True}
        if action == "finish_choice":
            db.execute("UPDATE menus SET state='done' WHERE id=?", (menu_id,))
            return {"complete": True}
        raise ChoiceError("客户端清单状态无效")
