"""Active Directory."""
import re

from flask import Blueprint, jsonify, request

from . import deps
from .common import login_required
from .operations import operation_manager

bp=Blueprint("ad",__name__)
AD_ADMIN_USER_RE=re.compile(r"^[A-Za-z0-9_.@\\-]{1,128}$")


@bp.route('/api/ad_status')
@login_required
def api_ad_status():
    ok, output = deps.run_helper(["ad_status"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/ad_join', methods=['POST'])
@login_required
def api_ad_join():
    data = request.get_json(force=True)
    workgroup = (data.get("workgroup") or "").strip()
    realm = (data.get("realm") or "").strip()
    range_start = str(data.get("range_start") or "10000").strip()
    range_end = str(data.get("range_end") or "999999").strip()
    admin_user = (data.get("admin_user") or "").strip()
    admin_password = data.get("admin_password") or ""

    if not workgroup or not realm:
        return jsonify(ok=False, output="ERROR: укажи домен (workgroup) и realm")
    if not admin_user or not AD_ADMIN_USER_RE.match(admin_user):
        return jsonify(ok=False, output="ERROR: недопустимое имя администратора домена")
    if not admin_password:
        return jsonify(ok=False, output="ERROR: укажи пароль администратора домена")

    operation = operation_manager.submit(
        "ad_join", "Присоединение к Active Directory",
        lambda: deps.run_helper(
            ["ad_join", workgroup, realm, range_start, range_end, admin_user],
            stdin_text=admin_password + "\n", timeout=600,
        ),
    )
    return jsonify(ok=True, output="OK: присоединение к домену добавлено в очередь", operation_id=operation["id"], operation=operation), 202


@bp.route('/api/ad_leave', methods=['POST'])
@login_required
def api_ad_leave():
    data = request.get_json(force=True)
    admin_user = (data.get("admin_user") or "").strip()
    admin_password = data.get("admin_password") or ""

    if not admin_user or not AD_ADMIN_USER_RE.match(admin_user):
        return jsonify(ok=False, output="ERROR: недопустимое имя администратора домена")
    if not admin_password:
        return jsonify(ok=False, output="ERROR: укажи пароль администратора домена")

    operation = operation_manager.submit(
        "ad_leave", "Выход из Active Directory",
        lambda: deps.run_helper(["ad_leave", admin_user], stdin_text=admin_password + "\n", timeout=300),
    )
    return jsonify(ok=True, output="OK: выход из домена добавлен в очередь", operation_id=operation["id"], operation=operation), 202


@bp.route('/api/ad_test')
@login_required
def api_ad_test():
    ok, output = deps.run_helper(["ad_test"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/ad_list_users')
@login_required
def api_ad_list_users():
    ok, output = deps.run_helper(["ad_list_users"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/ad_list_groups')
@login_required
def api_ad_list_groups():
    ok, output = deps.run_helper(["ad_list_groups"])
    return jsonify(ok=ok, output=output)