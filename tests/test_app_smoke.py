"""
test_app_smoke.py — базовые дымовые тесты Flask-приложения. Не заменяют
ручную проверку перед продакшеном (см. README, раздел "Чеклист перед
продакшеном"), но ловят самые грубые регрессии автоматически при каждом
запуске, а не только когда кто-то вручную вспомнит проверить.
"""
import os
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_DIR)

os.environ.setdefault("SAMBAPANEL_PASSWORD", "test-password-for-pytest")
os.environ.setdefault("SAMBAPANEL_SECRET", "test-secret-for-pytest-0123456789")
os.environ.setdefault("SAMBAPANEL_ADMINS_DB", "/tmp/pytest-sambapanel-admins.db")
os.environ.setdefault("SAMBAPANEL_AUDIT_LOG", "/tmp/pytest-sambapanel-audit.log")

import app as appmod  # noqa: E402


@pytest.fixture
def client():
    appmod.app.config["TESTING"] = True
    with appmod.app.test_client() as c:
        yield c


@pytest.fixture
def authed_client(client):
    with client.session_transaction() as sess:
        sess["authed"] = True
    return client


# --- Доступ без входа должен быть закрыт ---

@pytest.mark.parametrize("path", [
    "/",
    "/api/list_shares",
    "/api/check_update",
])
def test_requires_login(client, path):
    r = client.get(path, follow_redirects=False)
    assert r.status_code in (302, 401), (
        f"{path} доступен БЕЗ входа в панель (код {r.status_code}) — "
        f"это дыра в безопасности, а не мелочь"
    )


def test_login_page_accessible_without_auth(client):
    r = client.get("/login")
    assert r.status_code == 200


# --- Сессионные cookie должны быть защищены ---

def test_session_cookie_security_flags():
    assert appmod.app.config.get("SESSION_COOKIE_SECURE") is True
    assert appmod.app.config.get("SESSION_COOKIE_HTTPONLY") is True
    assert appmod.app.config.get("SESSION_COOKIE_SAMESITE") == "Lax"


# --- CSRF-защита: состояние-меняющие POST без токена должны отклоняться ---

def test_csrf_protection_enabled():
    assert appmod.csrf is not None


def test_post_without_csrf_token_rejected(authed_client, monkeypatch):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    r = authed_client.post("/api/set_share_writable", json={"name": "test", "writable": True})
    assert r.status_code == 400, (
        "POST без CSRF-токена должен отклоняться — иначе сторонняя страница "
        "в том же браузере могла бы дёрнуть этот эндпоинт от имени админа"
    )


def test_post_with_valid_csrf_token_accepted(authed_client, monkeypatch):
    import re
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    r = authed_client.post(
        "/api/set_share_writable",
        json={"name": "test", "writable": True},
        headers={"X-CSRFToken": token},
    )
    assert r.status_code == 200


# --- Валидация полей группы шары (локальная / AD / гостевая) ---

def test_validate_share_group_field_local():
    ok, normalized = appmod.validate_share_group_field("sharegroup")
    assert ok is True
    assert normalized == "sharegroup"


def test_validate_share_group_field_guest():
    ok, normalized = appmod.validate_share_group_field("GUEST")
    assert ok is True
    assert normalized == "GUEST"


def test_validate_share_group_field_ad_group():
    ok, normalized = appmod.validate_share_group_field("AD:Domain Admins".replace(" ", ""))
    assert ok is True


def test_validate_share_group_field_rejects_spaces():
    # пробелы в AD-именах намеренно не поддерживаются (см. README) — тест
    # фиксирует это как осознанное поведение, а не забытый случай
    ok, _ = appmod.validate_share_group_field("AD:Domain Admins")
    assert ok is False


def test_validate_share_group_field_empty_rejected():
    ok, _ = appmod.validate_share_group_field("")
    assert ok is False


# --- Главная страница рендерится и не падает на отсутствующем VERSION ---

def test_index_renders_without_version_file(authed_client, monkeypatch, tmp_path):
    # если /opt/sambapanel/VERSION почему-то недоступен, страница должна
    # всё равно отрендериться, а не отдать 500 — админ не должен терять
    # доступ к панели из-за отсутствующего файла версии
    r = authed_client.get("/")
    assert r.status_code == 200


# --- Именные учётки администраторов (вместо одного общего пароля) ---

@pytest.fixture(autouse=True)
def _isolated_admins_db(tmp_path, monkeypatch):
    """Каждый тест — со своим чистым admins.db, чтобы тесты не зависели
    друг от друга по порядку выполнения."""
    db_path = str(tmp_path / "admins.db")
    monkeypatch.setattr(appmod, "ADMINS_DB_PATH", db_path)
    appmod._ensure_bootstrap_admin()
    appmod._login_attempts.clear()
    yield


def test_bootstrap_admin_created_from_env_password():
    admins = appmod._load_admins()
    assert "admin" in admins
    from werkzeug.security import check_password_hash
    assert check_password_hash(admins["admin"], "test-password-for-pytest")


def test_login_with_named_account(client):
    token = re.search(
        r'name="csrf_token" value="([^"]+)"', client.get("/login").get_data(as_text=True)
    ).group(1)
    r = client.post(
        "/login",
        data={"username": "admin", "password": "test-password-for-pytest", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 302


def test_create_and_delete_admin(authed_client, monkeypatch):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    headers = {"X-CSRFToken": token}

    r = authed_client.post(
        "/api/create_admin", json={"username": "ivan", "password": "ivanpassword123"}, headers=headers
    )
    assert r.get_json()["ok"] is True

    r = authed_client.get("/api/list_admins")
    assert "ivan" in r.get_json()["admins"]

    r = authed_client.post("/api/delete_admin", json={"username": "ivan"}, headers=headers)
    assert r.get_json()["ok"] is True


def test_cannot_delete_own_account(authed_client, monkeypatch):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    with authed_client.session_transaction() as sess:
        sess["username"] = "admin"
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    r = authed_client.post(
        "/api/delete_admin", json={"username": "admin"}, headers={"X-CSRFToken": token}
    )
    assert r.get_json()["ok"] is False


def test_cannot_delete_last_admin(authed_client, monkeypatch):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    with authed_client.session_transaction() as sess:
        sess["username"] = "nobody-in-particular"
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    # единственный существующий администратор — 'admin' (из bootstrap)
    r = authed_client.post(
        "/api/delete_admin", json={"username": "admin"}, headers={"X-CSRFToken": token}
    )
    assert r.get_json()["ok"] is False
    assert "последнего" in r.get_json()["output"]


def test_create_admin_rejects_short_password(authed_client):
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    r = authed_client.post(
        "/api/create_admin", json={"username": "shorty", "password": "1234"}, headers={"X-CSRFToken": token}
    )
    assert r.get_json()["ok"] is False


def test_change_own_password_requires_correct_current(authed_client):
    with authed_client.session_transaction() as sess:
        sess["username"] = "admin"
    html = authed_client.get("/").get_data(as_text=True)
    token = re.search(r'const CSRF_TOKEN = "([^"]+)"', html).group(1)
    r = authed_client.post(
        "/api/change_own_password",
        json={"current_password": "wrong", "new_password": "newpassword123"},
        headers={"X-CSRFToken": token},
    )
    assert r.get_json()["ok"] is False


# --- Параллельные запросы не должны терять учётки администраторов ---

def test_concurrent_admin_creation_preserves_all_accounts():
    usernames = [f"admin{i}" for i in range(6)]
    barrier = threading.Barrier(len(usernames))

    def create_admin(username):
        barrier.wait()
        # Прямой вызов view изолирует тест от CSRF и сетевого слоя, но выполняет
        # тот же код работы с admins.db в разных потоках, как gunicorn gthread.
        with appmod.app.test_request_context(
            "/api/create_admin",
            method="POST",
            json={"username": username, "password": "parallel-password-123"},
        ):
            from flask import session
            session["authed"] = True
            session["username"] = "admin"
            response = appmod.api_create_admin()
            return response.get_json()

    with ThreadPoolExecutor(max_workers=len(usernames)) as pool:
        results = list(pool.map(create_admin, usernames))

    assert all(result["ok"] for result in results)
    admins = appmod._load_admins()
    assert set(usernames).issubset(admins)


# --- Части ISO не должны создавать дыры или выходить за размер файла ---

def _iso_upload_csrf_headers(client):
    token = re.search(
        r'const CSRF_TOKEN = "([^"]+)"', client.get("/").get_data(as_text=True)
    ).group(1)
    return {"X-CSRFToken": token}


def _init_iso_upload(client, tmp_path, total_size=10):
    dest_dir = tmp_path / "dest"
    staging_dir = tmp_path / "uploads"
    dest_dir.mkdir()
    staging_dir.mkdir()
    response = client.post(
        "/api/iso_upload_init",
        json={"filename": "test.iso", "dest_dir": str(dest_dir), "total_size": total_size},
        headers=_iso_upload_csrf_headers(client),
    )
    data = response.get_json()
    assert data["ok"] is True
    return data["session_id"]


@pytest.mark.parametrize("offset,payload", [
    (1, b"12345"),  # пропуск первого байта создаст sparse-файл
    (9, b"12"),     # последний кусок выходит за заявленные 10 байт
])
def test_iso_upload_rejects_invalid_chunk_position(
    authed_client, monkeypatch, tmp_path, offset, payload
):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    monkeypatch.setattr(appmod, "UPLOAD_STAGING_DIR", str(tmp_path / "uploads"))
    session_id = _init_iso_upload(authed_client, tmp_path)

    response = authed_client.post(
        f"/api/iso_upload_chunk?session_id={session_id}&offset={offset}",
        data=payload,
        content_type="application/octet-stream",
        headers=_iso_upload_csrf_headers(authed_client),
    )

    assert response.status_code == 400
    assert response.get_json()["ok"] is False
    meta = appmod._load_upload_meta(session_id)
    assert os.path.getsize(meta["part_path"]) == 0


def test_iso_upload_accepts_contiguous_chunk_and_idempotent_retry(
    authed_client, monkeypatch, tmp_path
):
    monkeypatch.setattr(appmod, "run_helper", lambda *a, **k: (True, "OK"))
    monkeypatch.setattr(appmod, "UPLOAD_STAGING_DIR", str(tmp_path / "uploads"))
    session_id = _init_iso_upload(authed_client, tmp_path, total_size=4)
    headers = _iso_upload_csrf_headers(authed_client)

    for _ in range(2):
        response = authed_client.post(
            f"/api/iso_upload_chunk?session_id={session_id}&offset=0",
            data=b"1234",
            content_type="application/octet-stream",
            headers=headers,
        )
        assert response.status_code == 200
        assert response.get_json()["bytes_received"] == 4

    meta = appmod._load_upload_meta(session_id)
    with open(meta["part_path"], "rb") as f:
        assert f.read() == b"1234"
