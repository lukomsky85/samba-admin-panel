"""Единый JSON-конверт ошибок API и идентификаторы запросов."""
import secrets

from flask import g, jsonify, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

_MESSAGES={
 "validation_error":"Проверьте заполненные поля и повторите действие.",
 "authentication_required":"Требуется вход в панель.",
 "permission_denied":"Недостаточно прав для этого действия.",
 "not_found":"Запрошенный объект не найден.",
 "payload_too_large":"Размер запроса превышает допустимый предел.",
 "rate_limited":"Слишком много попыток. Подождите и повторите действие.",
 "timeout":"Операция заняла слишком много времени. Проверьте состояние сервера.",
 "service_unavailable":"Системная служба временно недоступна. Проверьте состояние сервера.",
 "operation_failed":"Не удалось выполнить операцию. Подробности доступны в журнале.",
}

def public_message(output,code):
    first=(output or "").strip().splitlines()[0] if output else ""
    clean=first.removeprefix("ERROR:").strip()
    lower=clean.lower()
    if "csrf" in lower or "токен" in lower:
        return "Сессия формы устарела. Обновите страницу и повторите действие."
    if "таймаут" in lower or "превысила таймаут" in lower:
        return _MESSAGES["timeout"]
    if "sudo" in lower or "хелпер" in lower:
        return "Не удалось запустить системный помощник. Проверьте sudoers и установку панели."
    return clean or _MESSAGES.get(code,_MESSAGES["operation_failed"])

def error_code(status,output):
    text=(output or "").lower()
    if status==400:return "validation_error"
    if status==401:return "authentication_required"
    if status==403:return "permission_denied"
    if status==404:return "not_found"
    if status==413:return "payload_too_large"
    if status==429:return "rate_limited"
    if "таймаут" in text:return "timeout"
    if "sudo" in text or "хелпер" in text:return "service_unavailable"
    return "operation_failed"

def init_api(app):
    @app.before_request
    def request_id():
        g.request_id=secrets.token_hex(12)

    @app.after_request
    def normalize_api(response):
        rid=getattr(g,"request_id",secrets.token_hex(12))
        response.headers["X-Request-Id"]=rid
        if not request.path.startswith("/api/") or response.mimetype!="application/json":
            return response
        payload=response.get_json(silent=True)
        if not isinstance(payload,dict) or "ok" not in payload:
            return response
        ok=bool(payload["ok"])
        code=None if ok else error_code(response.status_code,payload.get("output"))
        message=public_message(payload.get("output"),code or "operation_failed") if not ok else (payload.get("output") or "Операция выполнена")
        payload.update(message=message,request_id=rid)
        if not ok:
            payload["error"]={"code":code,"message":message,"request_id":rid}
        else:
            payload["error"]=None
        response.set_data(jsonify(payload).get_data())
        return response

    @app.errorhandler(CSRFError)
    def csrf_error(error):
        if request.path.startswith("/api/"):
            return jsonify(ok=False,output="ERROR: CSRF-токен отсутствует или недействителен"),400
        return error.description,400

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path.startswith("/api/"):
            return jsonify(ok=False,output=f"ERROR: {error.description}"),error.code
        return error
