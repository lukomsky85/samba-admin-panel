#!/usr/bin/env python3
"""Версионированное хранилище shares.db и автономные миграции."""
import argparse
import fcntl
import json
import os
import tempfile
from pathlib import Path

SCHEMA_VERSION=1
FIELDS=("name","path","group","writable","hosts","veto","recycle","retention_days","antivirus","quota_bytes","backup_enabled","full_audit","enforced_quota")
DEFAULTS={"name":"","path":"","group":"sharegroup","writable":"yes","hosts":"ALL","veto":"NONE","recycle":"no","retention_days":"0","antivirus":"no","quota_bytes":"0","backup_enabled":"yes","full_audit":"no","enforced_quota":"no"}

class SharesDBError(ValueError):pass

def _atomic_write(path,text,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix=path.name+".",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as stream:
            stream.write(text);stream.flush();os.fsync(stream.fileno())
        os.chmod(tmp,mode);os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def _migrate_row(line,number):
    if len(line.split("|"))>len(FIELDS):raise SharesDBError(f"строка {number}: полей больше, чем поддерживает схема")
    original=line.rstrip("\n")
    parts=original.split("|")
    padded=parts+[""]*(len(FIELDS)-len(parts))
    normalized=[]
    changed=len(parts)!=len(FIELDS)
    for name,value in zip(FIELDS,padded):
        value=value.strip()
        if not value and name in DEFAULTS:
            default=DEFAULTS[name]
            changed=changed or value!=default
            value=default
        normalized.append(value)
    if normalized[0]=="":raise SharesDBError(f"строка {number}: пустое имя шары")
    return normalized,changed or original!="|".join(normalized)

class SharesDB:
    def __init__(self,path):self.path=Path(path)
    @property
    def schema_path(self):return self.path.with_name(self.path.name+".schema.json")
    @property
    def lock_path(self):return self.path.with_name(self.path.name+".lock")

    def inspect(self):
        version=0
        try:version=int(json.loads(self.schema_path.read_text(encoding="utf-8")).get("version",0))
        except (FileNotFoundError,json.JSONDecodeError,OSError,TypeError,ValueError):pass
        rows=[];rows_need_migration=False
        if self.path.is_file():
            with self.path.open(encoding="utf-8") as stream:
                for number,line in enumerate(stream,1):
                    if not line.strip() or line.lstrip().startswith("#"):continue
                    normalized,changed=_migrate_row(line,number)
                    rows_need_migration=rows_need_migration or changed
                    rows.append(dict(zip(FIELDS,normalized)))
        return {"version":version,"current_version":SCHEMA_VERSION,"needs_migration":version!=SCHEMA_VERSION or rows_need_migration,"fields":list(FIELDS),"shares":len(rows)}

    def migrate(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.lock_path.open("a+") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            status=self.inspect()
            if status["version"]>SCHEMA_VERSION:raise SharesDBError("схема новее версии, поддерживаемой панелью")
            if not status["needs_migration"]:return status
            lines=[]
            if self.path.exists():lines=self.path.read_text(encoding="utf-8").splitlines()
            output=[]
            for number,line in enumerate(lines,1):
                if not line.strip() or line.lstrip().startswith("#"):output.append(line);continue
                normalized,_=_migrate_row(line,number);output.append("|".join(normalized))
            _atomic_write(self.path,("\n".join(output)+"\n") if output else "")
            _atomic_write(self.schema_path,json.dumps({"version":SCHEMA_VERSION,"fields":list(FIELDS)},ensure_ascii=False,indent=2)+"\n")
            result=self.inspect();result["migrated"]=True
            return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("inspect","migrate"))
    parser.add_argument("--path",default="/etc/sambapanel/shares.db")
    args=parser.parse_args();store=SharesDB(args.path)
    try:result=store.inspect() if args.command=="inspect" else store.migrate()
    except (OSError,SharesDBError) as exc:parser.exit(1,json.dumps({"ok":False,"error":str(exc)},ensure_ascii=False)+"\n")
    print(json.dumps({"ok":True,**result},ensure_ascii=False))

if __name__=="__main__":main()
