"""Вход, администраторы, уведомления и обновления."""
import base64
import os
import re
import subprocess
import time
from collections import defaultdict
from datetime import UTC, datetime
from threading import Lock

from flask import (
    Blueprint,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from . import deps
from .common import login_required

bp=Blueprint("administration",__name__)
ADMINS_LOCK=Lock()
_ADMINS_LOCK=ADMINS_LOCK
_LOGIN_ATTEMPTS_LOCK=Lock()
_login_attempts=defaultdict(lambda:{"count":0,"blocked_until":0.0})
_LOGIN_BASE_DELAY=2
_LOGIN_MAX_DELAY=300
_LOGIN_RESET_AFTER=900
UPDATE_TAG_RE=re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
UPDATE_LOG_PATH="/var/log/sambapanel/update.log"



def _load_admins():
    """Возвращает {username: password_hash}. Пустой словарь, если файла ещё нет."""
    admins = {}
    if not os.path.isfile(deps.ADMINS_DB_PATH):
        return admins
    with open(deps.ADMINS_DB_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split("|")
            if len(parts) >= 2:
                admins[parts[0]] = parts[1]
    return admins



def _save_admins_unlocked(admins):
    """Записывает admins.db атомарно. Вызыватель должен держать _ADMINS_LOCK."""
    os.makedirs(os.path.dirname(deps.ADMINS_DB_PATH) or ".", exist_ok=True)
    tmp_path = deps.ADMINS_DB_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.writelines(f"{username}|{pw_hash}\n" for username, pw_hash in admins.items())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, deps.ADMINS_DB_PATH)



def _save_admins(admins):
    """Перезаписывает admins.db целиком через временный файл и атомарный rename."""
    with _ADMINS_LOCK:
        _save_admins_unlocked(admins)



def _ensure_bootstrap_admin():
    """При самом первом запуске после обновления (admins.db ещё не
    существует) создаёт одну учётку 'admin' из пароля, заданного при
    установке (SAMBAPANEL_PASSWORD) — иначе панели, уже работающие без
    единой именной учётки, потеряли бы доступ полностью после обновления."""
    if os.path.isfile(deps.ADMINS_DB_PATH):
        return
    _save_admins({"admin": generate_password_hash(deps.ADMIN_PASSWORD)})



def _client_ip():
    return request.remote_addr or "unknown"



def _login_check_blocked(ip):
    """Возвращает секунды до разрешённой следующей попытки (0, если можно пробовать)."""
    with _LOGIN_ATTEMPTS_LOCK:
        rec = _login_attempts[ip]
        remaining = rec["blocked_until"] - time.time()
        return max(0, remaining)



def _login_register_failure(ip):
    with _LOGIN_ATTEMPTS_LOCK:
        rec = _login_attempts[ip]
        now = time.time()
        # если давно не пытались — считаем это новой серией попыток
        if now - rec.get("last_attempt", 0) > _LOGIN_RESET_AFTER:
            rec["count"] = 0
        rec["count"] += 1
        rec["last_attempt"] = now
        delay = min(_LOGIN_BASE_DELAY * (2 ** (rec["count"] - 1)), _LOGIN_MAX_DELAY)
        rec["blocked_until"] = now + delay
        return delay



def _login_register_success(ip):
    with _LOGIN_ATTEMPTS_LOCK:
        _login_attempts.pop(ip, None)


@bp.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    ip = _client_ip()

    if request.method == "POST":
        wait = _login_check_blocked(ip)
        if wait > 0:
            error = f"слишком много неудачных попыток — подожди {int(wait)} сек. и попробуй снова"
        else:
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            admins = _load_admins()
            pw_hash = admins.get(username)
            if pw_hash and check_password_hash(pw_hash, password):
                _login_register_success(ip)
                session["authed"] = True
                session["username"] = username
                deps.audit_log("login", True)
                return redirect(url_for("index"))
            else:
                delay = _login_register_failure(ip)
                deps.audit_log("login", False, f"неверный логин/пароль (введено имя: {username or '?'})")
                error = f"неверный логин или пароль (следующая попытка через {int(delay)} сек.)"

    return render_template("login.html", error=error)


@bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for("administration.login"))


@bp.route('/api/list_admins')
@login_required
def api_list_admins():
    admins = _load_admins()
    return jsonify(ok=True, admins=sorted(admins.keys()), current=session.get("username"))


@bp.route('/api/create_admin', methods=['POST'])
@login_required
def api_create_admin():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""

    if not deps.ADMIN_USERNAME_RE.match(username):
        return jsonify(ok=False, output="ERROR: имя — только строчные латинские буквы/цифры/-/_, начинается с буквы")
    if len(password) < 8:
        return jsonify(ok=False, output="ERROR: пароль должен быть не короче 8 символов")

    # Хеширование выполняем до блокировки: оно заметно дороже файловой записи.
    # Весь цикл «прочитал → проверил → изменил → записал» должен быть атомарным,
    # иначе два параллельных запроса перезапишут изменения друг друга.
    pw_hash = generate_password_hash(password)
    with _ADMINS_LOCK:
        admins = _load_admins()
        if username in admins:
            return jsonify(ok=False, output=f"ERROR: администратор '{username}' уже существует")
        admins[username] = pw_hash
        _save_admins_unlocked(admins)
    deps.audit_log(f"create_admin {username}", True)
    return jsonify(ok=True, output=f"OK: администратор '{username}' создан")


@bp.route('/api/delete_admin', methods=['POST'])
@login_required
def api_delete_admin():
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip().lower()

    with _ADMINS_LOCK:
        admins = _load_admins()
        if username not in admins:
            return jsonify(ok=False, output=f"ERROR: администратор '{username}' не найден")
        if username == session.get("username"):
            return jsonify(ok=False, output="ERROR: нельзя удалить учётку, под которой вы сейчас вошли")
        if len(admins) <= 1:
            return jsonify(ok=False, output="ERROR: нельзя удалить последнего администратора — панель останется совсем без доступа")
        del admins[username]
        _save_admins_unlocked(admins)
    deps.audit_log(f"delete_admin {username}", True)
    return jsonify(ok=True, output=f"OK: администратор '{username}' удалён")


@bp.route('/api/change_own_password', methods=['POST'])
@login_required
def api_change_own_password():
    data = request.get_json(force=True)
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    username = session.get("username")
    with _ADMINS_LOCK:
        admins = _load_admins()
        pw_hash = admins.get(username)
        if not pw_hash or not check_password_hash(pw_hash, current_password):
            deps.audit_log("change_own_password", False, "неверный текущий пароль")
            return jsonify(ok=False, output="ERROR: текущий пароль указан неверно")
        if len(new_password) < 8:
            return jsonify(ok=False, output="ERROR: новый пароль должен быть не короче 8 символов")
        admins[username] = generate_password_hash(new_password)
        _save_admins_unlocked(admins)
    deps.audit_log("change_own_password", True)
    return jsonify(ok=True, output="OK: пароль изменён")


@bp.route('/api/get_notify_config')
@login_required
def api_get_notify_config():
    ok, output = deps.run_helper(["get_notify_config"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_notify_config', methods=['POST'])
@login_required
def api_set_notify_config():
    data = request.get_json(force=True)
    token = (data.get("telegram_token") or "").strip()
    chat_id = (data.get("telegram_chat_id") or "").strip()
    email = (data.get("notify_email") or "").strip()

    token_b64 = base64.b64encode(token.encode()).decode()
    chatid_b64 = base64.b64encode(chat_id.encode()).decode()
    email_b64 = base64.b64encode(email.encode()).decode()

    ok, output = deps.run_helper(["set_notify_config", token_b64, chatid_b64, email_b64])
    return jsonify(ok=ok, output=output)


@bp.route('/api/test_notify', methods=['POST'])
@login_required
def api_test_notify():
    ok, output = deps.run_helper(["test_notify"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/get_smtp_config')
@login_required
def api_get_smtp_config():
    ok, output = deps.run_helper(["get_smtp_config"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/set_smtp_config', methods=['POST'])
@login_required
def api_set_smtp_config():
    data = request.get_json(force=True)
    host = (data.get("host") or "").strip()
    port = (data.get("port") or "587").strip()
    from_addr = (data.get("from_addr") or "").strip()
    user = (data.get("user") or "").strip()
    password = data.get("password") or ""  # может быть пустым — тогда старый пароль сохранится

    host_b64 = base64.b64encode(host.encode()).decode()
    port_b64 = base64.b64encode(port.encode()).decode()
    from_b64 = base64.b64encode(from_addr.encode()).decode()
    user_b64 = base64.b64encode(user.encode()).decode()
    password_b64 = base64.b64encode(password.encode()).decode()

    ok, output = deps.run_helper(["set_smtp_config", host_b64, port_b64, from_b64, user_b64, password_b64])
    return jsonify(ok=ok, output=output)


@bp.route('/api/test_smtp_send', methods=['POST'])
@login_required
def api_test_smtp_send():
    data = request.get_json(force=True)
    email = (data.get("email") or "").strip()
    if not email:
        return jsonify(ok=False, output="ERROR: укажи адрес для теста")

    email_b64 = base64.b64encode(email.encode()).decode()
    ok, output = deps.run_helper(["test_smtp_send", email_b64])
    return jsonify(ok=ok, output=output)


@bp.route('/api/check_update')
@login_required
def api_check_update():
    ok, output = deps.run_helper(["check_update"])
    return jsonify(ok=ok, output=output)


@bp.route('/api/apply_update', methods=['POST'])
@login_required
def api_apply_update():
    # Обновление запускается АСИНХРОННО (Popen, не subprocess.run) и
    # намеренно "отвязано" от текущего запроса (start_new_session=True).
    # Полная переустановка через install.sh (пакеты, systemd) может идти
    # несколько минут — синхронно дождаться этого в рамках одного HTTP-
    # запроса означало бы упереться сразу в несколько таймаутов подряд
    # (nginx proxy_read_timeout, gunicorn --timeout), и раздувать их до
    # неприличных величин ради одной редкой операции не хочется. Хуже
    # того: и install.sh, и сам apply_update (после него, отдельно и
    # гарантированно) делают `systemctl restart sambapanel` — если бы
    # обновление шло синхронно внутри текущего процесса панели, этот самый
    # рестарт оборвал бы его самого на середине. Отвязанный процесс
    # переживает это спокойно.
    data = request.get_json(force=True)
    tag = (data.get("tag") or "").strip()
    if not tag or not UPDATE_TAG_RE.match(tag):
        return jsonify(ok=False, output="ERROR: некорректный номер версии")

    try:
        os.makedirs(os.path.dirname(UPDATE_LOG_PATH), exist_ok=True)
        with open(UPDATE_LOG_PATH, "a", encoding="utf-8") as log_f:
            log_f.write(
                f"\n\n=== Запуск обновления до {tag}, "
                f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')} ===\n"
            )
            log_f.flush()
            subprocess.Popen(
                ["sudo", "-n", deps.HELPER, "apply_update", tag],
                stdout=log_f,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
    except OSError as e:
        return jsonify(ok=False, output=f"ERROR: не удалось запустить обновление: {e}")

    deps.audit_log(f"apply_update {tag}", True, "запущено в фоне")
    return jsonify(
        ok=True,
        output=(
            f"Обновление до {tag} запущено в фоне. Это может занять несколько минут "
            f"(установка пакетов и т.п.) — панель может ненадолго перезапуститься "
            f"посреди процесса, это ожидаемо. Смотри прогресс в журнале обновления ниже."
        ),
    )


@bp.route('/api/update_log')
@login_required
def api_update_log():
    try:
        with open(UPDATE_LOG_PATH) as f:
            lines = f.readlines()
        tail = lines[-200:]
        return jsonify(ok=True, output="".join(tail))
    except FileNotFoundError:
        return jsonify(ok=True, output="(лога обновлений пока нет — обновление ещё не запускалось)")
    except OSError as e:
        return jsonify(ok=False, output=f"ERROR: не удалось прочитать лог обновления: {e}")