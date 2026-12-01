# Архитектура и HTTP API

Для установки используйте [README](../README.md), для эксплуатации — [руководство администратора](administration.md).

## Доменные модули

`app.py` создаёт Flask-приложение, регистрирует blueprints и запускает helper. Прежние публичные имена оставлены как слой совместимости.

| Модуль | Ответственность |
|---|---|
| `panel/users.py` | Unix/Samba-пользователи и доступ |
| `panel/shares.py` | Шары, права, корзина, карантин, квоты |
| `panel/disks.py` | Диски, SMART, монтирование и загрузка ISO |
| `panel/backups.py` | Архивы и теневые копии |
| `panel/ad.py` | Active Directory |
| `panel/administration.py` | Вход, администраторы, уведомления, обновления |
| `panel/operations.py` | Очередь и персистентность операций |
| `panel/audit.py` | Запись и фильтрация журнала |
| `panel/api.py` | Единый формат ошибок и `X-Request-Id` |
| `panel/shares_db.py` | Схема и миграции `shares.db` |

`panel/deps.py` — переходный слой поздней привязки к composition root, без бизнес-логики.

## Версия shares.db

Текущая версия — `1`, всего 13 полей:

```text
name|path|group|writable|hosts|veto|recycle|retention_days|antivirus|quota_bytes|backup_enabled|full_audit|enforced_quota
```

Метаданные находятся рядом в `/etc/sambapanel/shares.db.schema.json`. Миграция 12-полевого формата добавляет `enforced_quota=no`, сохраняет исходные значения и записывает файл атомарно под блокировкой. Повторный запуск не меняет мигрированные файлы.

```bash
sudo python3 /opt/sambapanel/panel/shares_db.py inspect --path /etc/sambapanel/shares.db
sudo /usr/local/sbin/samba-admin-helper.sh shares_db_migrate
```

Доступны защищённые маршруты `GET /api/shares_db/schema` и `POST /api/shares_db/migrate`. Helper автоматически вызывает миграцию перед работой с базой.

## Единый ответ об ошибке

Прежние `ok` и `output` сохранены. JSON-ответы с полем `ok` дополнительно содержат `message` и `request_id`; ошибки — объект `error`:

```json
{
  "ok": false,
  "message": "Сессия формы устарела. Обновите страницу и повторите действие.",
  "request_id": "…",
  "error": {"code": "validation_error", "message": "…", "request_id": "…"}
}
```

Идентификатор также возвращается в `X-Request-Id`. `output` оставлен для диагностики, интерфейс предпочитает понятное `message`.

## Длительные операции

`POST /api/run_backup_now`, `POST /api/run_shadow_snapshots_now`, `POST /api/ad_join` и `POST /api/ad_leave` возвращают HTTP `202`, `operation_id` и объект операции.

```text
GET /api/operations
GET /api/operations/<operation_id>
```

Статусы: `queued`, `running`, `completed`, `error` — в интерфейсе «ожидает», «выполняется», «завершено», «ошибка». Последние 100 операций сохраняются в `/opt/sambapanel/operations.json` с правами `0600`. Путь переопределяется через `SAMBAPANEL_OPERATIONS_DB`.

Очередь рассчитана на один процесс Gunicorn. После перезапуска незавершённые элементы получают `error`, а не запускаются повторно автоматически.

## Фильтры журнала

`GET /api/audit_log` поддерживает `admin`, `share`, `date_from`, `date_to` (`YYYY-MM-DD`, UTC, включительно), `result` (`OK`/`FAIL`) и `limit` (1–500, по умолчанию 200).

Ответ включает текстовое `output`, структурированные `entries`, `total` и `facets.admins`/`facets.shares`. Фильтрация выполняется по последним 5000 записям.

## Доступность

Вкладки поддерживают стрелки, Home и End. Диалоги имеют `role=dialog`, удерживают фокус, закрываются по Escape и возвращают фокус вызвавшему элементу. Динамические списки доступны с клавиатуры. На узком экране touch-target не меньше 44 px, анимации отключаются через `prefers-reduced-motion`.
