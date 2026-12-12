"""Portable checks for the uninitialized S4.3 disk-store foundation."""

import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from recon_cockpit_synthetic import authority

# The disk/FD boundary uses Linux O_PATH and /proc/self/fd. Unsupported hosts
# deselect these tests from portable CI instead of reporting false skipped evidence.
if sys.platform != 'linux':
    pytestmark = pytest.mark.integration


def _private_directory(tmp_path):
    directory = tmp_path / 'owned'
    directory.mkdir(mode=0o700)
    return directory


def _created(tmp_path):
    directory = _private_directory(tmp_path)
    assert authority.create_empty_store(directory) == 'uninitialized'
    return directory


def _refused(action):
    with pytest.raises(authority.AuthorityStoreUnavailable) as caught:
        action()
    assert str(caught.value) == 'authority_store_unavailable'


def _invalid_existing_store(directory):
    _refused(lambda: authority.verify_empty_store(directory))


def test_exact_ddl_is_embedded_without_runtime_inventory_lookup():
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    assert list(authority.DDL) == inventory['authority_sql_contract']['ddl_statements']
    assert len(authority.DDL) == 42


def test_create_and_reopen_private_empty_store(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}
    before = (database.read_bytes(), database.stat().st_mtime_ns)
    assert authority.verify_empty_store(directory) == 'uninitialized'
    assert (database.read_bytes(), database.stat().st_mtime_ns) == before
    with sqlite3.connect(database) as connection:
        assert connection.execute('SELECT count(*) FROM store_state').fetchone() == (0,)
        assert connection.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert connection.execute('PRAGMA page_size').fetchone() == (4096,)
        assert connection.execute('PRAGMA journal_mode').fetchone() == ('delete',)


def test_missing_or_preexisting_database_is_unavailable(tmp_path):
    directory = _private_directory(tmp_path)
    _invalid_existing_store(directory)
    assert authority.create_empty_store(directory) == 'uninitialized'
    _refused(lambda: authority.create_empty_store(directory))
    assert authority.verify_empty_store(directory) == 'uninitialized'


@pytest.mark.parametrize('variation', ['relative', 'directory_mode', 'directory_link',
                                      'database_mode', 'database_link', 'database_hardlink'])
def test_path_mode_and_link_refusals(tmp_path, variation):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    candidate = directory
    if variation == 'relative':
        candidate = Path('owned')
    elif variation == 'directory_mode':
        directory.chmod(0o755)
    elif variation == 'directory_link':
        candidate = tmp_path / 'alias'
        candidate.symlink_to(directory, target_is_directory=True)
    elif variation == 'database_mode':
        database.chmod(0o644)
    elif variation == 'database_link':
        moved = tmp_path / 'database-copy.sqlite3'
        database.rename(moved)
        database.symlink_to(moved)
    elif variation == 'database_hardlink':
        os.link(database, tmp_path / 'database-hardlink.sqlite3')
    _invalid_existing_store(candidate)


@pytest.mark.parametrize('extra_name', ['authority.sqlite3-journal', 'authority.sqlite3-wal',
                                       'unexpected'])
def test_unexpected_or_orphan_sidecar_is_unavailable(tmp_path, extra_name):
    directory = _created(tmp_path)
    (directory / extra_name).write_bytes(b'orphan')
    _invalid_existing_store(directory)


def test_fifo_database_name_refuses_without_blocking(tmp_path):
    directory = _private_directory(tmp_path)
    os.mkfifo(directory / authority.DATABASE_NAME, 0o600)
    script = (
        'import sys\n'
        'from recon_cockpit_synthetic.authority import '
        'AuthorityStoreUnavailable, verify_empty_store\n'
        'try:\n'
        '    verify_empty_store(sys.argv[1])\n'
        'except AuthorityStoreUnavailable as error:\n'
        '    assert str(error) == "authority_store_unavailable"\n'
        'else:\n'
        '    raise AssertionError("FIFO admitted")\n'
    )
    result = subprocess.run([sys.executable, '-c', script, str(directory)],
                            capture_output=True, text=True, timeout=3)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('mutation', ['extra_table', 'dropped_trigger', 'damaged_header'])
def test_schema_mutation_and_corruption_fail_closed(tmp_path, mutation):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    if mutation == 'damaged_header':
        with database.open('r+b') as output:
            output.write(b'corrupt SQLite db')
    else:
        with sqlite3.connect(database) as connection:
            if mutation == 'extra_table':
                connection.execute('CREATE TABLE injected(value TEXT)')
            else:
                connection.execute('DROP TRIGGER events_no_delete')
    _invalid_existing_store(directory)


def test_persistent_page_size_mismatch_is_unavailable(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA page_size=8192')
        connection.execute('VACUUM')
        assert connection.execute('PRAGMA page_size').fetchone() == (8192,)
    _invalid_existing_store(directory)


def test_persistent_journal_mode_mismatch_is_unavailable(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        assert connection.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}
    _invalid_existing_store(directory)
    with sqlite3.connect(database) as connection:
        assert connection.execute('PRAGMA journal_mode').fetchone() == ('wal',)


def test_same_byte_inode_replacement_during_connect_is_unavailable(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    replacement = tmp_path / 'replacement.sqlite3'
    shutil.copy2(database, replacement)
    original_connect = sqlite3.connect
    replaced = False

    def replace_before_sqlite_open(path, *args, **kwargs):
        nonlocal replaced
        if not replaced and str(path).startswith('file:/proc/self/fd/'):
            os.replace(replacement, database)
            replaced = True
        return original_connect(path, *args, **kwargs)

    monkeypatch.setattr(authority.sqlite3, 'connect', replace_before_sqlite_open)
    _invalid_existing_store(directory)
    assert replaced
