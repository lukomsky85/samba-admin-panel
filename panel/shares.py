"""Общие папки, права, корзина, карантин и квоты."""
import ipaddress
import re

from flask import Blueprint, jsonify, request

from . import deps
from .common import login_required

bp=Blueprint("shares",__name__)
AD_GROUP_TOKEN_RE=re.compile(r"^[A-Za-z0-9_.-]+(\\[A-Za-z0-9_.-]+)?$")



def validate_hosts_field(hosts_str):
    """Проверяет список IP/подсетей через запятую, или 'ALL'. Возвращает (ok, normalized)."""
    hosts_str = (hosts_str or "ALL").strip()
    if not hosts_str or hosts_str.upper() == "ALL":
        return True, "ALL"
    tokens = [t.strip() for t in hosts_str.split(",") if t.strip()]
    if not tokens:
        return True, "ALL"
    for t in tokens:
        if not deps.HOST_TOKEN_RE.match(t):
            return False, None
        try:
            ipaddress.ip_network(t, strict=False)
        except ValueError:
            return False, None
    return True, ",".join(tokens)



def validate_veto_field(veto_str):
    """Проверяет список расширений через запятую, или 'NONE'. Возвращает (ok, normalized)."""
    veto_str = (veto_str or "NONE").strip()
    if not veto_str or veto_str.upper() == "NONE":
        return True, "NONE"
    tokens = [t.strip().lstrip(".") for t in veto_str.split(",") if t.strip()]
    if not tokens:
        return True, "NONE"
    for t in tokens:
        if not deps.VETO_TOKEN_RE.match(t):
            return False, None
    return True, ",".join(tokens)



def validate_retention_days(value):
    """0 = хранить вечно, N>0 = дней до автоочистки. Возвращает (ok, normalized_str)."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return False, None
    if n < 0 or n > 9999:
        return False, None
    return True, str(n)



def validate_quota_bytes(value):
    """0 = без лимита. Возвращает (ok, normalized_str). Мониторинговая квота,
    не ограничение файловой системы — см. README."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return False, None
    if n < 0 or n > 10**15:
        return False, None
    return True, str(n)



def validate_backup_flag(value):
    return "yes" if value else "no"



def validate_share_group_field(group):
    """Разрешает 'GUEST' (гостевой доступ без пароля), обычное локальное имя
    группы, 'AD:группа' или 'ADUSERS:user1,user2'. Возвращает (ok, normalized)."""
    group = (group or "").strip()
    if group == "GUEST":
        return True, "GUEST"
    if group.startswith("AD:"):
        adg = group[3:].strip()
        if not adg or not AD_GROUP_TOKEN_RE.match(adg):
            return False, None
        return True, f"AD:{adg}"
    if group.startswith("ADUSERS:"):
        adu = group[8:].strip()
        tokens = [t.strip() for t in adu.split(",") if t.strip()]
        if not tokens:
            return False, None
        for t in tokens:
            if not AD_GROUP_TOKEN_RE.match(t):
                return False, None
        return True, "ADUSERS:" + ",".join(tokens)
    if not deps.USERNAME_RE.match(group):
        return False, None
    return True, group


@bp.route('/api/create_share', methods=['POST'])
@login_required
def api_create_share():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    path = (data.get("path") or "").strip()
    group_ok, group = validate_share_group_field(data.get("group") or "sharegroup")
    writable = "yes" if data.get("writable", True) else "no"
    hosts_ok, hosts = validate_hosts_field(data.get("hosts"))
    veto_ok, veto = validate_veto_field(data.get("veto"))
    recycle = "yes" if data.get("recycle", False) else "no"
    retention_ok, retention = validate_retention_days(data.get("retention_days", 0))
    antivirus = "yes" if data.get("antivirus", False) else "no"
    quota_ok, quota = validate_quota_bytes(data.get("quota_bytes", 0))
    backup = validate_backup_flag(data.get("backup", False))
    full_audit = "yes" if data.get("full_audit", False) else "no"

    if not deps.SHARENAME_RE.match(name) or name.lower() in deps.RESERVED_SHARE_NAMES:
        return jsonify(ok=False, output="ERROR: недопустимое или зарезервированное имя шары")
    if not deps.SHAREPATH_RE.match(path) or ".." in path:
        return jsonify(ok=False, output="ERROR: недопустимый путь (нужен абсолютный путь без спецсимволов)")
    if not group_ok:
        return jsonify(ok=False, output="ERROR: недопустимое имя группы/AD-группы/AD-пользователей")
    if not hosts_ok:
        return jsonify(ok=False, output="ERROR: список IP/подсетей некорректен (пример: 192.168.1.0/24,10.0.0.5)")
    if not veto_ok:
        return jsonify(ok=False, output="ERROR: список расширений некорректен (пример: exe,bat,ps1)")
    if not retention_ok:
        return jsonify(ok=False, output="ERROR: срок хранения корзины должен быть числом дней от 0 до 9999")
    if not quota_ok:
        return jsonify(ok=False, output="ERROR: квота должна быть числом байт от 0")

    ok, output = deps.run_helper(["create_share", name, path, group, writable, hosts, veto, recycle, retention, antivirus, quota, backup, full_audit])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_group', methods=['POST'])
@login_required
def api_set_share_group():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    group_ok, group = validate_share_group_field(data.get("group") or "")

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not group_ok:
        return jsonify(ok=False, output="ERROR: недопустимое имя группы/AD-группы/AD-пользователей")

    ok, output = deps.run_helper(["set_share_group", name, group])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_full_audit', methods=['POST'])
@login_required
def api_set_share_full_audit():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    full_audit = "yes" if data.get("full_audit", False) else "no"

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["set_share_full_audit", name, full_audit])
    return jsonify(ok=ok, output=output)


@bp.route('/api/file_audit_log')
@login_required
def api_file_audit_log():
    ok, output = deps.run_helper(["file_audit_log"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_quota', methods=['POST'])
@login_required
def api_set_share_quota():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    quota_ok, quota = validate_quota_bytes(data.get("quota_bytes", 0))

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not quota_ok:
        return jsonify(ok=False, output="ERROR: квота должна быть числом байт от 0")

    ok, output = deps.run_helper(["set_share_quota", name, quota])
    return jsonify(ok=ok, output=output)


@bp.route('/api/check_quota_backend', methods=['POST'])
@login_required
def api_check_quota_backend():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    ok, output = deps.run_helper(["check_quota_backend", name])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_enforced_quota', methods=['POST'])
@login_required
def api_set_enforced_quota():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    enabled = data.get("enabled", False)
    mode = "yes" if enabled else "no"

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["set_enforced_quota", name, mode])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_backup', methods=['POST'])
@login_required
def api_set_share_backup():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    backup = validate_backup_flag(data.get("backup", False))

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["set_share_backup", name, backup])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_antivirus', methods=['POST'])
@login_required
def api_set_share_antivirus():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    antivirus = "yes" if data.get("antivirus", False) else "no"

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["set_share_antivirus", name, antivirus])
    return jsonify(ok=ok, output=output)


@bp.route('/api/empty_quarantine', methods=['POST'])
@login_required
def api_empty_quarantine():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["empty_quarantine", name])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_veto', methods=['POST'])
@login_required
def api_set_share_veto():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    veto_ok, veto = validate_veto_field(data.get("veto"))

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not veto_ok:
        return jsonify(ok=False, output="ERROR: список расширений некорректен (пример: exe,bat,ps1)")

    ok, output = deps.run_helper(["set_share_veto", name, veto])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_recycle', methods=['POST'])
@login_required
def api_set_share_recycle():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    recycle = "yes" if data.get("recycle", False) else "no"
    retention_ok, retention = validate_retention_days(data.get("retention_days", 0))

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not retention_ok:
        return jsonify(ok=False, output="ERROR: срок хранения корзины должен быть числом дней от 0 до 9999")

    ok, output = deps.run_helper(["set_share_recycle", name, recycle, retention])
    return jsonify(ok=ok, output=output)


@bp.route('/api/empty_recycle_bin', methods=['POST'])
@login_required
def api_empty_recycle_bin():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["empty_recycle_bin", name])
    return jsonify(ok=ok, output=output)


@bp.route('/api/list_recycle_bin', methods=['POST'])
@login_required
def api_list_recycle_bin():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["list_recycle_bin", name])
    return jsonify(ok=ok, output=output)


@bp.route('/api/restore_recycle_file', methods=['POST'])
@login_required
def api_restore_recycle_file():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    relpath_b64 = (data.get("relpath_b64") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not relpath_b64:
        return jsonify(ok=False, output="ERROR: не передан файл для восстановления")

    ok, output = deps.run_helper(["restore_recycle_file", name, relpath_b64])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_hosts', methods=['POST'])
@login_required
def api_set_share_hosts():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    hosts_ok, hosts = validate_hosts_field(data.get("hosts"))

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    if not hosts_ok:
        return jsonify(ok=False, output="ERROR: список IP/подсетей некорректен (пример: 192.168.1.0/24,10.0.0.5)")

    ok, output = deps.run_helper(["set_share_hosts", name, hosts])
    return jsonify(ok=ok, output=output)


@bp.route('/api/remove_share', methods=['POST'])
@login_required
def api_remove_share():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["remove_share", name])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_writable', methods=['POST'])
@login_required
def api_set_share_writable():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    writable = "yes" if data.get("writable", True) else "no"
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")

    ok, output = deps.run_helper(["set_share_writable", name, writable])
    return jsonify(ok=ok, output=output)


@bp.route('/api/list_shares')
@login_required
def api_list_shares():
    ok, output = deps.run_helper(["list_shares"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/active_connections')
@login_required
def api_active_connections():
    ok, output = deps.run_helper(["active_connections"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/disk_usage')
@login_required
def api_disk_usage():
    ok, output = deps.run_helper(["disk_usage"])
    return jsonify(ok=ok, output=output)

@bp.route("/api/shares_db/schema")
@login_required
def api_shares_db_schema():
    ok, output = deps.run_helper(["shares_db_status"])
    return jsonify(ok=ok, output=output)

@bp.route("/api/shares_db/migrate", methods=["POST"])
@login_required
def api_shares_db_migrate():
    ok, output = deps.run_helper(["shares_db_migrate"])
    return jsonify(ok=ok, output=output)
