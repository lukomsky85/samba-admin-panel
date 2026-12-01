#!/usr/bin/env python3
"""Composition root Samba Admin Panel; доменная логика находится в panel/."""
import os
import re
import secrets
import subprocess

from flask import Flask, render_template
from flask_wtf.csrf import CSRFProtect

app=Flask(__name__)
app.secret_key=os.environ.get("SAMBAPANEL_SECRET") or secrets.token_hex(32)
app.config["SESSION_COOKIE_SECURE"]=True
app.config["SESSION_COOKIE_HTTPONLY"]=True
app.config["SESSION_COOKIE_SAMESITE"]="Lax"
csrf=CSRFProtect(app)
AUDIT_LOG_PATH=os.environ.get("SAMBAPANEL_AUDIT_LOG","/var/log/sambapanel/audit.log")
ADMIN_PASSWORD=os.environ.get("SAMBAPANEL_PASSWORD")
if not ADMIN_PASSWORD:
    raise RuntimeError("Задай переменную окружения SAMBAPANEL_PASSWORD перед запуском.")
ADMINS_DB_PATH=os.environ.get("SAMBAPANEL_ADMINS_DB","/opt/sambapanel/admins.db")
ADMIN_USERNAME_RE=re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
HELPER="/usr/local/sbin/samba-admin-helper.sh"
USERNAME_RE=re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
SHARENAME_RE=re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")
SHAREPATH_RE=re.compile(r"^/[A-Za-z0-9_./-]+$")
RESERVED_SHARE_NAMES={"global","homes","printers","print$","netlogon","profiles"}
HOST_TOKEN_RE=re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$")
VETO_TOKEN_RE=re.compile(r"^[a-zA-Z0-9]{1,10}$")
UPLOAD_STAGING_DIR="/opt/sambapanel/uploads"
ISO_FILENAME_RE=re.compile(r"^[A-Za-z0-9_.-]{1,200}\.iso$",re.IGNORECASE)
ISO_UPLOAD_CHUNK_MAX_BYTES=10*1024*1024
_READONLY_COMMANDS={"list_users","list_shares","active_connections","disk_usage"}

from panel.audit import audit_log
from panel.common import login_required


def run_helper(args, stdin_text=None, timeout=30):
    """Запускает хелпер через sudo. Возвращает (ok, output).

    Пароли никогда не попадают в args (только через stdin_text), поэтому
    весь args можно безопасно писать в журнал действий без редактирования.
    Read-only команды (списки, статус) в журнал не пишутся — иначе он
    захлёбывается обновлениями списков на каждый рефреш страницы, и
    реальные действия (создал/удалил/поменял) тонут в этом шуме.
    """
    try:
        proc = subprocess.run(
            ["sudo", "-n", HELPER] + args,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        ok = proc.returncode == 0
        output = output.strip()
        if args and args[0] not in _READONLY_COMMANDS:
            audit_log(" ".join(args), ok, output)
        return ok, output
    except subprocess.TimeoutExpired:
        audit_log(" ".join(args), False, "таймаут")
        return False, "ERROR: операция превысила таймаут"
    except FileNotFoundError:
        audit_log(" ".join(args), False, "sudo/хелпер не найден")
        return False, "ERROR: sudo или хелпер-скрипт не найден на сервере"


@app.route("/")
@login_required
def index():
    _ok, output = run_helper(["list_users"])
    try:
        with open("/opt/sambapanel/VERSION", "r", encoding="utf-8") as f:
            panel_version = f.read().strip()
    except OSError:
        panel_version = "неизвестно"
    return render_template("index.html", users_output=output, panel_version=panel_version)

from panel import ad, administration, audit, backups, disks, operations, shares, users
from panel.api import init_api

for blueprint in (administration.bp,users.bp,shares.bp,backups.bp,ad.bp,disks.bp,operations.bp,audit.bp):
    app.register_blueprint(blueprint)
init_api(app)
_load_admins=administration._load_admins
_save_admins_unlocked=administration._save_admins_unlocked
_save_admins=administration._save_admins
_ensure_bootstrap_admin=administration._ensure_bootstrap_admin
_ADMINS_LOCK=administration.ADMINS_LOCK
_login_attempts=administration._login_attempts
api_create_admin=administration.api_create_admin
validate_share_group_field=shares.validate_share_group_field
_load_upload_meta=disks._load_upload_meta
_ensure_bootstrap_admin()

if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000)
