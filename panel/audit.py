"""Структурированный журнал действий с серверными фильтрами."""
import re
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from flask import Blueprint, jsonify, request, session

from . import deps
from .common import login_required

bp=Blueprint("audit",__name__)
AUDIT_LOCK=Lock()
SHARE_COMMANDS={"create_share","remove_share","set_share_group","set_share_full_audit","set_share_quota","set_enforced_quota","set_share_backup","set_share_antivirus","empty_quarantine","set_share_veto","set_share_recycle","empty_recycle_bin","list_recycle_bin","restore_recycle_file","set_share_hosts","set_share_writable","set_share_shadow"}


def audit_log(action,ok,detail="",actor=None,ip=None):
    """Не позволяет сбою журнала отменить уже выполненную операцию."""
    try:
        timestamp=datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        try:
            username=actor or session.get("username","-")
            address=ip or request.remote_addr or "unknown"
        except RuntimeError:
            username=actor or "-";address=ip or "unknown"
        line=f"{timestamp} | {address} | {username:12} | {'OK' if ok else 'FAIL':4} | {action}"
        first=detail.strip().splitlines()[0] if detail and detail.strip() else ""
        if first:line+=f" | {first[:200]}"
        path=Path(deps.AUDIT_LOG_PATH)
        with AUDIT_LOCK:
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("a",encoding="utf-8") as stream:stream.write(line+"\n")
    except Exception:  # noqa: BLE001,S110
        pass

def parse_entry(line):
    parts=[part.strip() for part in line.rstrip("\n").split("|")]
    if len(parts)<5:return None
    action=parts[4]
    tokens=action.split()
    share=None
    if tokens and tokens[0] in SHARE_COMMANDS and len(tokens)>1:share=tokens[1]
    return {"timestamp":parts[0],"ip":parts[1],"admin":parts[2],"result":parts[3],"action":action,"detail":" | ".join(parts[5:]),"share":share}

def read_entries():
    path=Path(deps.AUDIT_LOG_PATH)
    try:
        with path.open(encoding="utf-8") as stream:lines=stream.readlines()[-5000:]
    except FileNotFoundError:return []
    entries=[parse_entry(line) for line in lines]
    return [entry for entry in entries if entry]

@bp.route("/api/audit_log")
@login_required
def api_audit_log():
    admin=(request.args.get("admin") or "").strip()
    share=(request.args.get("share") or "").strip()
    date_from=(request.args.get("date_from") or "").strip()
    date_to=(request.args.get("date_to") or "").strip()
    result=(request.args.get("result") or "").strip().upper()
    try:limit=min(500,max(1,int(request.args.get("limit",200))))
    except ValueError:return jsonify(ok=False,output="ERROR: limit должен быть целым числом"),400
    if result and result not in {"OK","FAIL"}:return jsonify(ok=False,output="ERROR: результат должен быть OK или FAIL"),400
    for value in (date_from,date_to):
        if not value:continue
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}",value):return jsonify(ok=False,output="ERROR: дата должна быть в формате ГГГГ-ММ-ДД"),400
        try:datetime.strptime(value,"%Y-%m-%d")
        except ValueError:return jsonify(ok=False,output="ERROR: указана несуществующая дата"),400
    entries=read_entries()
    facets={"admins":sorted({x["admin"] for x in entries if x["admin"]!="-"}),"shares":sorted({x["share"] for x in entries if x["share"]})}
    filtered=[]
    for entry in entries:
        day=entry["timestamp"][:10]
        if admin and entry["admin"]!=admin:continue
        if share and entry["share"]!=share:continue
        if result and entry["result"]!=result:continue
        if date_from and day<date_from:continue
        if date_to and day>date_to:continue
        filtered.append(entry)
    selected=list(reversed(filtered[-limit:]))
    output="".join(f"{x['timestamp']} | {x['ip']} | {x['admin']} | {x['result']} | {x['action']}"+(f" | {x['detail']}" if x['detail'] else "")+"\n" for x in selected)
    return jsonify(ok=True,output=output,entries=selected,total=len(filtered),facets=facets)
