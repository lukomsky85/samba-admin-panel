"""Unix/Samba-пользователи."""
from flask import Blueprint, jsonify, request

from . import deps
from .common import login_required

bp=Blueprint("users",__name__)


@bp.route('/api/create_user', methods=['POST'])
@login_required
def api_create_user():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not deps.USERNAME_RE.match(username):
        return jsonify(ok=False, output="ERROR: недопустимое имя пользователя")
    if len(password) < 8:
        return jsonify(ok=False, output="ERROR: пароль должен быть минимум 8 символов")

    ok, output = deps.run_helper(["create_user", username], stdin_text=password + "\n")
    return jsonify(ok=ok, output=output)


@bp.route('/api/remove_user', methods=['POST'])
@login_required
def api_remove_user():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    if not deps.USERNAME_RE.match(username):
        return jsonify(ok=False, output="ERROR: недопустимое имя пользователя")

    ok, output = deps.run_helper(["remove_user", username])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_password', methods=['POST'])
@login_required
def api_set_password():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not deps.USERNAME_RE.match(username):
        return jsonify(ok=False, output="ERROR: недопустимое имя пользователя")
    if len(password) < 8:
        return jsonify(ok=False, output="ERROR: пароль должен быть минимум 8 символов")

    ok, output = deps.run_helper(["set_samba_password", username], stdin_text=password + "\n")
    return jsonify(ok=ok, output=output)


@bp.route('/api/toggle_access', methods=['POST'])
@login_required
def api_toggle_access():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    action = (data.get("action") or "").strip()

    if not deps.USERNAME_RE.match(username):
        return jsonify(ok=False, output="ERROR: недопустимое имя пользователя")
    if action not in ("on", "off"):
        return jsonify(ok=False, output="ERROR: действие должно быть on/off")

    ok, output = deps.run_helper(["toggle_share_access", username, action])
    return jsonify(ok=ok, output=output)


@bp.route('/api/list_users')
@login_required
def api_list_users():
    ok, output = deps.run_helper(["list_users"])
    return jsonify(ok=ok, output=output)