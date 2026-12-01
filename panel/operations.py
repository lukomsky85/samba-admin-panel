"""Локальная очередь длительных операций с атомарной персистентностью."""
import json
import os
import tempfile
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from flask import Blueprint, jsonify

from . import deps
from .common import login_required

bp=Blueprint("operations",__name__)
STATUSES={"queued","running","completed","error"}
MAX_OPERATIONS=100
MAX_OUTPUT=8000

def utcnow():
    return datetime.now(UTC).isoformat()

class OperationManager:
    def __init__(self,path=None,max_workers=3):
        self.path=Path(path or os.environ.get("SAMBAPANEL_OPERATIONS_DB","/opt/sambapanel/operations.json"))
        self.lock=threading.RLock()
        self.executor=ThreadPoolExecutor(max_workers=max_workers,thread_name_prefix="sambapanel-operation")
        self.items=self._load()
        interrupted=False
        for item in self.items.values():
            if item.get("status") in {"queued","running"}:
                item.update(status="error",error="Панель перезапущена во время операции",finished_at=utcnow())
                interrupted=True
        if interrupted:self._save()

    def _load(self):
        try:
            with self.path.open(encoding="utf-8") as stream:items=json.load(stream)
        except (FileNotFoundError,json.JSONDecodeError,OSError):return {}
        if isinstance(items,list):
            return {item["id"]:item for item in items if isinstance(item,dict) and isinstance(item.get("id"),str)}
        return items if isinstance(items,dict) else {}

    def _save(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        values=sorted(self.items.values(),key=lambda x:x.get("created_at",""))[-MAX_OPERATIONS:]
        self.items={item["id"]:item for item in values}
        fd,tmp=tempfile.mkstemp(prefix=self.path.name+".",dir=self.path.parent)
        try:
            with os.fdopen(fd,"w",encoding="utf-8") as stream:
                json.dump(values,stream,ensure_ascii=False,indent=2)
                stream.flush();os.fsync(stream.fileno())
            os.chmod(tmp,0o600);os.replace(tmp,self.path)
        finally:
            if os.path.exists(tmp):os.unlink(tmp)

    def _public(self,item):
        return dict(item)

    def submit(self,kind,title,worker,actor=None,ip=None):
        item={"id":uuid.uuid4().hex,"kind":kind,"title":title,"status":"queued","created_at":utcnow(),"started_at":None,"finished_at":None,"output":"","error":None,"actor":actor or self._actor(),"ip":ip or self._ip()}
        with self.lock:
            self.items[item["id"]]=item;self._save()
        self.executor.submit(self._run,item["id"],worker)
        return self._public(item)

    @staticmethod
    def _actor():
        try:
            from flask import session
            return session.get("username","-")
        except RuntimeError:return "-"
    @staticmethod
    def _ip():
        try:
            from flask import request
            return request.remote_addr or "unknown"
        except RuntimeError:return "unknown"

    def _run(self,operation_id,worker):
        with self.lock:
            item=self.items[operation_id];item.update(status="running",started_at=utcnow());self._save()
        try:
            ok,output=worker()
            status="completed" if ok else "error"
            error=None if ok else "Системная операция завершилась с ошибкой"
        except Exception as exc:  # noqa: BLE001 — граница фонового потока
            ok=False;output=str(exc);status="error";error="Не удалось выполнить фоновую операцию"
        with self.lock:
            item=self.items[operation_id]
            item.update(status=status,output=(output or "")[-MAX_OUTPUT:],error=error,finished_at=utcnow())
            self._save()
            if item.get("actor") not in (None,"-"):
                deps.audit_log(f"operation {item['kind']} {operation_id}",ok,item["output"],actor=item.get("actor"),ip=item.get("ip"))

    def list(self):
        with self.lock:return [self._public(x) for x in sorted(self.items.values(),key=lambda x:x.get("created_at",""),reverse=True)]

    def get(self,operation_id):
        with self.lock:
            item=self.items.get(operation_id)
            return self._public(item) if item else None

operation_manager=OperationManager()

@bp.route("/api/operations")
@login_required
def api_operations():
    return jsonify(ok=True,operations=operation_manager.list())

@bp.route("/api/operations/<operation_id>")
@login_required
def api_operation(operation_id):
    item=operation_manager.get(operation_id)
    if not item:return jsonify(ok=False,output="ERROR: операция не найдена"),404
    return jsonify(ok=True,operation=item)
