"""Регрессионные тесты Bash-скриптов на временных файлах, без реального Samba."""
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

PROJECT_DIR = Path(__file__).resolve().parent.parent


def _write_patched_script(tmp_path, source_name, replacements):
    text = (PROJECT_DIR / source_name).read_text(encoding="utf-8")
    for old, new in replacements:
        assert old in text, f"В {source_name} не найден фрагмент для изоляции теста: {old}"
        text = text.replace(old, new)
    target = tmp_path / source_name
    target.write_text(text, encoding="utf-8")
    return target


def _fake_command(directory, name):
    path = directory / name
    path.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)


def test_full_audit_toggle_preserves_enforced_quota(tmp_path):
    """Переключение аудита не должно молча сбрасывать 13-е поле shares.db."""
    shares_db = tmp_path / "shares.db"
    panel_conf = tmp_path / "panel-shares.conf"
    shadow_db = tmp_path / "shadow_shares.db"
    share_path = tmp_path / "share"
    share_path.mkdir()
    shares_db.write_text(
        f"demo|{share_path}|sharegroup|yes|ALL|NONE|no|0|no|1073741824|no|no|yes\n",
        encoding="utf-8",
    )
    script = _write_patched_script(tmp_path, "samba-admin-helper.sh", [
        ('SHARES_DB="/etc/sambapanel/shares.db"', f'SHARES_DB="{shares_db}"'),
        ('PANEL_CONF="/etc/samba/panel-shares.conf"', f'PANEL_CONF="{panel_conf}"'),
        ('SHADOW_DB="/etc/sambapanel/shadow_shares.db"', f'SHADOW_DB="{shadow_db}"'),
    ])
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    _fake_command(fake_bin, "testparm")
    _fake_command(fake_bin, "systemctl")
    env = os.environ.copy()
    env["PATH"] = str(fake_bin) + os.pathsep + env["PATH"]

    result = subprocess.run(
        ["bash", str(script), "set_share_full_audit", "demo", "yes"],
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    fields = shares_db.read_text(encoding="utf-8").strip().split("|")
    assert len(fields) == 13
    assert fields[11] == "yes"  # full_audit изменился
    assert fields[12] == "yes"  # enforced_quota сохранился


def test_backup_excludes_shadow_snapshot_tree(tmp_path):
    """Архив содержит данные шары, но не дублирует служебные снапшоты."""
    share_path = tmp_path / "share"
    backup_dest = tmp_path / "backups"
    log_dir = tmp_path / "logs"
    share_path.mkdir()
    backup_dest.mkdir()
    log_dir.mkdir()
    (share_path / "user.txt").write_text("user data", encoding="utf-8")
    snapshot_dir = share_path / ".snapshots" / "@GMT-2026.01.01-00.00.00"
    snapshot_dir.mkdir(parents=True)
    (snapshot_dir / "old.txt").write_text("snapshot data", encoding="utf-8")

    shares_db = tmp_path / "shares.db"
    backup_conf = tmp_path / "backup.conf"
    shares_db.write_text(
        f"demo|{share_path}|sharegroup|yes|ALL|NONE|no|0|no|0|yes|no|no\n",
        encoding="utf-8",
    )
    backup_conf.write_text(
        f'BACKUP_DEST="{backup_dest}"\nRETAIN_COUNT=2\n', encoding="utf-8"
    )
    script = _write_patched_script(tmp_path, "samba-backup.sh", [
        ('SHARES_DB="/etc/sambapanel/shares.db"', f'SHARES_DB="{shares_db}"'),
        ('BACKUP_CONF="/etc/sambapanel/backup.conf"', f'BACKUP_CONF="{backup_conf}"'),
        ("/var/log/sambapanel", str(log_dir)),
    ])

    result = subprocess.run(
        ["bash", str(script)], text=True, capture_output=True, timeout=20, check=False
    )

    assert result.returncode == 0, result.stdout + result.stderr
    archives = list(backup_dest.glob("demo-*.tar.gz"))
    assert len(archives) == 1
    with tarfile.open(archives[0], "r:gz") as archive:
        names = archive.getnames()
    assert any(name.endswith("user.txt") for name in names)
    assert not any(".snapshots" in name for name in names)


@pytest.mark.parametrize("entry_count", [2000])
def test_restore_preview_survives_large_archive_listing(tmp_path, entry_count):
    """head раньше закрывал конвейер, и pipefail обрывал скрипт с SIGPIPE tar."""
    share_path = tmp_path / "share"
    backup_dest = tmp_path / "backups"
    share_path.mkdir()
    backup_dest.mkdir()
    archive_path = backup_dest / "demo-20260101-000000.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        for index in range(entry_count):
            info = tarfile.TarInfo(
                f"./bulk/file-{index:04d}-with-a-long-enough-name.txt"
            )
            info.size = 0
            archive.addfile(info)

    shares_db = tmp_path / "shares.db"
    backup_conf = tmp_path / "backup.conf"
    shares_db.write_text(
        f"demo|{share_path}|sharegroup|yes|ALL|NONE|no|0|no|0|yes|no|no\n",
        encoding="utf-8",
    )
    backup_conf.write_text(f'BACKUP_DEST="{backup_dest}"\n', encoding="utf-8")
    script = _write_patched_script(tmp_path, "samba-restore.sh", [
        ('BACKUP_CONF="/etc/sambapanel/backup.conf"', f'BACKUP_CONF="{backup_conf}"'),
        ('SHARES_DB="/etc/sambapanel/shares.db"', f'SHARES_DB="{shares_db}"'),
        # Для тестового просмотра архива root не нужен; извлечение не выполняется.
        ('if [[ "$EUID" -ne 0 ]]; then', "if false; then"),
    ])

    result = subprocess.run(
        ["bash", str(script), "demo", "latest"],
        input="нет\n",
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "и ещё" in result.stdout
    assert "Отменено" in result.stdout
