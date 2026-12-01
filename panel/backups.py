"""Резервные копии и теневые снимки."""
import base64
import os
import re

from flask import Blueprint, jsonify, request, send_from_directory

from . import deps
from .common import login_required
from .operations import operation_manager
from .shares import validate_backup_flag

bp=Blueprint("backups",__name__)


@bp.route('/api/get_backup_config')
@login_required
def api_get_backup_config():
    ok, output = deps.run_helper(["get_backup_config"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_backup_config', methods=['POST'])
@login_required
def api_set_backup_config():
    data = request.get_json(force=True)
    dest = (data.get("dest") or "").strip()
    retain = data.get("retain_count", 7)

    if not dest:
        return jsonify(ok=False, output="ERROR: укажи путь для бэкапов")
    try:
        retain_int = int(retain)
        if retain_int < 1:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify(ok=False, output="ERROR: количество хранимых архивов должно быть целым числом не меньше 1")

    dest_b64 = base64.b64encode(dest.encode()).decode()
    ok, output = deps.run_helper(["set_backup_config", dest_b64, str(retain_int)])
    return jsonify(ok=ok, output=output)


@bp.route('/api/run_backup_now', methods=['POST'])
@login_required
def api_run_backup_now():
    operation = operation_manager.submit(
        "backup", "Резервное копирование общих папок",
        lambda: deps.run_helper(["run_backup_now"], timeout=1800),
    )
    return jsonify(ok=True, output="OK: резервное копирование добавлено в очередь", operation_id=operation["id"], operation=operation), 202


@bp.route('/api/set_backup_schedule', methods=['POST'])
@login_required
def api_set_backup_schedule():
    data = request.get_json(force=True)
    time_str = (data.get("time") or "").strip()
    if not re.match(r"^([01][0-9]|2[0-3]):([0-5][0-9])$", time_str):
        return jsonify(ok=False, output="ERROR: время должно быть в формате ЧЧ:ММ (например 02:30)")
    ok, output = deps.run_helper(["set_backup_schedule", time_str])
    return jsonify(ok=ok, output=output)


@bp.route('/api/list_backup_files')
@login_required
def api_list_backup_files():
    ok, output = deps.run_helper(["list_backup_files"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/get_shadow_config')
@login_required
def api_get_shadow_config():
    ok, output = deps.run_helper(["get_shadow_config"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_share_shadow', methods=['POST'])
@login_required
def api_set_share_shadow():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    shadow = validate_backup_flag(data.get("shadow", False))
    retention = data.get("retention_count", 7)

    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    try:
        retention_int = int(retention)
        if retention_int < 1:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify(ok=False, output="ERROR: количество хранимых снапшотов должно быть целым числом не меньше 1")

    ok, output = deps.run_helper(["set_share_shadow", name, shadow, str(retention_int)])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_shadow_schedule', methods=['POST'])
@login_required
def api_set_shadow_schedule():
    data = request.get_json(force=True)
    interval = data.get("interval_hours", 1)
    try:
        interval_int = int(interval)
        if interval_int < 1 or interval_int > 168:
            raise ValueError
    except (ValueError, TypeError):
        return jsonify(ok=False, output="ERROR: интервал должен быть целым числом часов от 1 до 168")
    ok, output = deps.run_helper(["set_shadow_schedule", str(interval_int)])
    return jsonify(ok=ok, output=output)


@bp.route('/api/run_shadow_snapshots_now', methods=['POST'])
@login_required
def api_run_shadow_snapshots_now():
    operation = operation_manager.submit(
        "shadow", "Создание теневых копий",
        lambda: deps.run_helper(["run_shadow_snapshots_now"], timeout=1800),
    )
    return jsonify(ok=True, output="OK: создание теневых копий добавлено в очередь", operation_id=operation["id"], operation=operation), 202


@bp.route('/api/list_shadow_snapshots')
@login_required
def api_list_shadow_snapshots():
    name = (request.args.get("name") or "").strip()
    if not deps.SHARENAME_RE.match(name):
        return jsonify(ok=False, output="ERROR: недопустимое имя шары")
    ok, output = deps.run_helper(["list_shadow_snapshots", name])
    return jsonify(ok=ok, output=output)



def _read_backup_dest():
    """Читает BACKUP_DEST напрямую из backup.conf (файл 644, читаемый без
    привилегий) — не нужен лишний вызов привилегированного хелпера просто
    чтобы узнать путь перед отдачей файла на скачивание."""
    conf_path = "/etc/sambapanel/backup.conf"
    if not os.path.isfile(conf_path):
        return None
    dest = None
    try:
        with open(conf_path, "r", encoding="utf-8") as f:
            for line in f:
                m = re.match(r'^BACKUP_DEST="(.*)"$', line.strip())
                if m:
                    dest = m.group(1)
    except OSError:
        return None
    return dest


@bp.route('/api/download_backup/<path:filename>')
@login_required
def api_download_backup(filename):
    # Имя файла — строго наш собственный формат архива, ничего постороннего
    # (в частности, никаких "..", слэшей и т.д. — хотя send_from_directory
    # и сам по себе защищает от выхода за пределы базовой папки, лишняя
    # проверка на уровне формата не помешает).
    if not re.match(r"^[A-Za-z0-9_.-]+\.tar\.gz$", filename):
        return jsonify(ok=False, output="ERROR: недопустимое имя файла"), 400

    dest = _read_backup_dest()
    if not dest or not os.path.isdir(dest):
        return jsonify(ok=False, output="ERROR: папка бэкапов не настроена или не существует"), 400

    try:
        return send_from_directory(dest, filename, as_attachment=True)
    except FileNotFoundError:
        return jsonify(ok=False, output="ERROR: файл не найден"), 404