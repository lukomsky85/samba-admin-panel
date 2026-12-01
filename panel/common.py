"""Общие декораторы HTTP API."""
from functools import wraps

from flask import jsonify, redirect, request, session


def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not session.get("authed"):
            if request.path.startswith("/api/"):
                return jsonify(ok=False, output="ERROR: требуется вход в панель"), 401
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapped
