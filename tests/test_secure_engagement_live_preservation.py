"""Pin accepted implementations and the complete S4.2c validation inventory."""

import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
GATES = json.loads((ROOT / 'docs/stage4-engagement-live-gates.json').read_text())

_ACCEPTED_MANIFEST_SHA256 = '3a2ae8d0150fbf6f44ca2630508fc7f4199844df9805ffba39a39b62df637e54'
_MAIN_SYNC_PATH = 'docs/stage4-engagement-live-main-sync-20261116.json'
_MAIN_SYNC_SHA256 = '7d9c537c03b4624c8a77ee50ec1e0922a128fe973deaccc56632257c880bc446'
_LOCK_PROBE_AMENDMENT = {'path': 'tests/test_secure_engagement_dispatch_store.py',
 'mode': '100644',
 'scope_sha256': 'e32c67303a824c21236145bff3ea8fa0a97509f6328274e602af16198fc525cc',
 'before': {'bytes': 52977,
            'sha256': '88bc6177831716174801f655c36c1e36c241ee4267eb1742cd4b16318d5fa1b4',
            'git_blob': 'd912f57d956d2f6c29a26af15c440089935b5a61'},
 'after': {'bytes': 57091,
           'sha256': 'e8256dfdbd56a16e84302e5cdd6dbff56df6cc6a7fb29c63247b499cdbd06bbd',
           'git_blob': '4cb52f74309ad688aaaa0069355508bfeafadc05'},
 'replacements': [{'before_text': 'from pathlib import Path\nimport sqlite3\n',
                   'after_text': 'from pathlib import Path\nimport select\nimport sqlite3\n'},
                  {'before_text': 'def test_preserves_real_external_sqlite_lock(store,tmp_path):\n'
                                  '    from '
                                  'recon_cockpit.secure_agent.engagement_dispatch_inspection '
                                  'import inspect_export,read_roe_file\n'
                                  '    from recon_cockpit.secure_agent.engagement_store import '
                                  'EngagementStore\n'
                                  '    from recon_cockpit.secure_agent.engagement_contract import '
                                  'EngagementError\n'
                                  '    script="""\n'
                                  'import sqlite3,sys\n'
                                  'c=sqlite3.connect(sys.argv[1],timeout=.05,isolation_level=None)\n'
                                  'try:\n'
                                  " c.execute('BEGIN IMMEDIATE')\n"
                                  'except sqlite3.OperationalError as e:\n'
                                  ' assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY\n'
                                  " print('blocked')\n"
                                  'else:\n'
                                  " print('acquired');c.rollback()\n"
                                  'finally:c.close()\n'
                                  '"""\n'
                                  '    parent=tmp_path/"v1_parent";parent.mkdir(mode=0o700)\n'
                                  '    with '
                                  'EngagementStore.create(parent/"store",engagement_id=uid(),roe=ROE,event_id=uid()) '
                                  'as v1:\n'
                                  '        for active,own_class,foreign_class,foreign_error in '
                                  '((store,DispatchLedger,EngagementStore,EngagementError),\n'
                                  '                '
                                  '(v1,EngagementStore,DispatchLedger,DispatchLedgerError)):\n'
                                  '            path=active.directory/module.DATABASE\n'
                                  '            def probe():\n'
                                  '                '
                                  'r=subprocess.run([sys.executable,"-c",script,str(path)],capture_output=True,text=True,timeout=10)\n'
                                  '                assert r.returncode==0 and not r.stderr\n'
                                  '                return r.stdout.strip()\n'
                                  '            other=own_class.open(active.directory)\n'
                                  '            try:\n'
                                  '                with active._transaction(write=True):\n'
                                  '                    assert probe()=="blocked"\n'
                                  '                    other.close();assert probe()=="blocked"\n'
                                  '                    for reader in '
                                  '(read_roe_file,inspect_export):\n'
                                  '                        with '
                                  'pytest.raises(DispatchLedgerError):reader(path)\n'
                                  '                        assert probe()=="blocked"\n'
                                  '                    with '
                                  'pytest.raises(foreign_error):foreign_class.open(active.directory)\n'
                                  '                    assert probe()=="blocked"\n'
                                  '                assert probe()=="acquired"\n'
                                  '            finally:other.close()\n',
                   'after_text': '_LOCK_PROBE_SCRIPT = """\n'
                                 'import sqlite3,sys\n'
                                 "print('ready',flush=True)\n"
                                 "assert sys.stdin.buffer.read(2)==b'G'\n"
                                 'c=sqlite3.connect(sys.argv[1],timeout=.05,isolation_level=None)\n'
                                 'try:\n'
                                 " c.execute('BEGIN IMMEDIATE')\n"
                                 'except sqlite3.OperationalError as e:\n'
                                 ' assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY\n'
                                 " result='blocked'\n"
                                 'else:\n'
                                 " c.rollback();result='acquired'\n"
                                 'finally:c.close()\n'
                                 'print(result,flush=True)\n'
                                 '"""\n'
                                 '\n'
                                 '\n'
                                 'def _read_lock_probe_ready(process, deadline):\n'
                                 '    ready = b""\n'
                                 '    while len(ready) < 6:\n'
                                 '        remaining = deadline - time.monotonic()\n'
                                 '        if remaining <= 0 or not select.select([process.stdout], '
                                 '[], [], remaining)[0]:\n'
                                 '            raise TimeoutError("lock probe readiness timed '
                                 'out")\n'
                                 '        chunk = os.read(process.stdout.fileno(), 7 - '
                                 'len(ready))\n'
                                 '        assert chunk, "lock probe EOF before readiness"\n'
                                 '        ready += chunk\n'
                                 '    assert ready == b"ready\\n", "malformed lock probe '
                                 'readiness"\n'
                                 '\n'
                                 '\n'
                                 'def _finish_lock_probe(process):\n'
                                 '    deadline = time.monotonic() + 10\n'
                                 '    assert process.stdin.write(b"G") == 1\n'
                                 '    process.stdin.close()\n'
                                 '    pending = {process.stdout: (32, bytearray()), '
                                 'process.stderr: (4096, bytearray())}\n'
                                 '    outputs = {stream: data for stream, (_, data) in '
                                 'pending.items()}\n'
                                 '    while pending:\n'
                                 '        remaining = deadline - time.monotonic()\n'
                                 '        if remaining <= 0:\n'
                                 '            raise TimeoutError("lock probe response timed out")\n'
                                 '        readable = select.select(list(pending), [], [], '
                                 'remaining)[0]\n'
                                 '        if not readable:\n'
                                 '            raise TimeoutError("lock probe response timed out")\n'
                                 '        for stream in readable:\n'
                                 '            limit, data = pending[stream]\n'
                                 '            chunk = os.read(stream.fileno(), limit + 1 - '
                                 'len(data))\n'
                                 '            if not chunk:\n'
                                 '                del pending[stream]\n'
                                 '            else:\n'
                                 '                data.extend(chunk)\n'
                                 '                assert len(data) <= limit, "oversized lock probe '
                                 'output"\n'
                                 '    remaining = deadline - time.monotonic()\n'
                                 '    if remaining <= 0:\n'
                                 '        raise TimeoutError("lock probe exit timed out")\n'
                                 '    assert process.wait(timeout=remaining) == 0, "nonzero lock '
                                 'probe exit"\n'
                                 '    assert not outputs[process.stderr], "unexpected lock probe '
                                 'stderr"\n'
                                 '    result = bytes(outputs[process.stdout])\n'
                                 '    assert result in (b"blocked\\n", b"acquired\\n"), '
                                 '"unexpected lock probe response"\n'
                                 '    return result.decode().rstrip("\\n")\n'
                                 '\n'
                                 '\n'
                                 '@contextmanager\n'
                                 'def _prestarted_external_lock_probes(path):\n'
                                 '    processes = []\n'
                                 '    failure = None\n'
                                 '    cleanup_failures = []\n'
                                 '    try:\n'
                                 '        deadline = time.monotonic() + 10\n'
                                 '        for _ in range(6):\n'
                                 '            process = subprocess.Popen(\n'
                                 '                [sys.executable, "-c", _LOCK_PROBE_SCRIPT, '
                                 'str(path)],\n'
                                 '                stdin=subprocess.PIPE, stdout=subprocess.PIPE, '
                                 'stderr=subprocess.PIPE,\n'
                                 '                close_fds=True, bufsize=0)\n'
                                 '            processes.append(process)\n'
                                 '            _read_lock_probe_ready(process, deadline)\n'
                                 '        consumed = 0\n'
                                 '\n'
                                 '        def probe():\n'
                                 '            nonlocal consumed\n'
                                 '            assert consumed < len(processes), "too many lock '
                                 'probes"\n'
                                 '            process = processes[consumed]\n'
                                 '            consumed += 1\n'
                                 '            return _finish_lock_probe(process)\n'
                                 '\n'
                                 '        yield probe\n'
                                 '        assert consumed == 6, "unconsumed lock probes"\n'
                                 '    except BaseException as exc:\n'
                                 '        failure = exc\n'
                                 '    finally:\n'
                                 '        for process in processes:\n'
                                 '            try:\n'
                                 '                if process.poll() is None:\n'
                                 '                    process.terminate()\n'
                                 '            except BaseException as exc:\n'
                                 '                cleanup_failures.append(exc)\n'
                                 '            try:\n'
                                 '                process.wait(timeout=2)\n'
                                 '            except subprocess.TimeoutExpired:\n'
                                 '                pass  # Escalate only this owned child to kill, '
                                 'then reap below.\n'
                                 '            except BaseException as exc:\n'
                                 '                cleanup_failures.append(exc)\n'
                                 '            if process.returncode is None:\n'
                                 '                try:\n'
                                 '                    process.kill()\n'
                                 '                except BaseException as exc:\n'
                                 '                    cleanup_failures.append(exc)\n'
                                 '                try:\n'
                                 '                    process.wait(timeout=2)\n'
                                 '                except BaseException as exc:\n'
                                 '                    cleanup_failures.append(exc)\n'
                                 '            for stream in (process.stdin, process.stdout, '
                                 'process.stderr):\n'
                                 '                try:\n'
                                 '                    stream.close()\n'
                                 '                except BaseException as exc:\n'
                                 '                    cleanup_failures.append(exc)\n'
                                 '    if cleanup_failures:\n'
                                 '        raise BaseExceptionGroup("lock probe cleanup failed",\n'
                                 '                                 ([failure] if failure is not '
                                 'None else []) + cleanup_failures)\n'
                                 '    if failure is not None:\n'
                                 '        raise failure\n'
                                 '\n'
                                 '\n'
                                 'def test_preserves_real_external_sqlite_lock(store,tmp_path):\n'
                                 '    from '
                                 'recon_cockpit.secure_agent.engagement_dispatch_inspection import '
                                 'inspect_export,read_roe_file\n'
                                 '    from recon_cockpit.secure_agent.engagement_store import '
                                 'EngagementStore\n'
                                 '    from recon_cockpit.secure_agent.engagement_contract import '
                                 'EngagementError\n'
                                 '    parent=tmp_path/"v1_parent";parent.mkdir(mode=0o700)\n'
                                 '    with '
                                 'EngagementStore.create(parent/"store",engagement_id=uid(),roe=ROE,event_id=uid()) '
                                 'as v1:\n'
                                 '        for active,own_class,foreign_class,foreign_error in '
                                 '((store,DispatchLedger,EngagementStore,EngagementError),\n'
                                 '                '
                                 '(v1,EngagementStore,DispatchLedger,DispatchLedgerError)):\n'
                                 '            path=active.directory/module.DATABASE\n'
                                 '            with _prestarted_external_lock_probes(path) as '
                                 'probe:\n'
                                 '                other=own_class.open(active.directory)\n'
                                 '                try:\n'
                                 '                    with active._transaction(write=True):\n'
                                 '                        assert probe()=="blocked"\n'
                                 '                        other.close();assert probe()=="blocked"\n'
                                 '                        for reader in '
                                 '(read_roe_file,inspect_export):\n'
                                 '                            with '
                                 'pytest.raises(DispatchLedgerError):reader(path)\n'
                                 '                            assert probe()=="blocked"\n'
                                 '                        with '
                                 'pytest.raises(foreign_error):foreign_class.open(active.directory)\n'
                                 '                        assert probe()=="blocked"\n'
                                 '                    assert probe()=="acquired"\n'
                                 '                finally:other.close()\n'}]}
_APPROVED_SOURCE_CHANGES = {'pyproject.toml': {'after_bytes': 745,
                    'after_git_blob': '3f2135c18703c6d8b8ffdb5dcce600c612839a2f',
                    'after_sha256': '3989fe11357acb3144ea7c5e0dc87aebe970e325f32e1a9fbbb1f82954574832',
                    'after_text': 'test = ["pytest==9.1.1"]\n',
                    'before_bytes': 741,
                    'before_git_blob': '1605ee799fa1690b2d0296d007bb41c3056970b3',
                    'before_sha256': '3af7f08a9be31b066518afbffcc72512ab6f10aa7ff18bc4489b19a08498c8d1',
                    'before_text': 'test = ["pytest>=8"]\n',
                    'id': 'S42C-A11',
                    'mode': '100644',
                    'path': 'pyproject.toml'},
 'tests/test_secure_engagement_dispatch_preservation.py': {'after_bytes': 12140,
                                                           'after_git_blob': 'da635c0265257b996363677cbd6347122e362dc3',
                                                           'after_sha256': '1b1c50e2d1d3738c5199951eba0ebb303d9de305dcbb3ea22035c0a39f01c16a',
                                                           'after_text': '        raw = '
                                                                         'path.read_bytes()\n'
                                                                         '        '
                                                                         'exact_dependency_changes = '
                                                                         "{'pyproject.toml': "
                                                                         "('3989fe11357acb3144ea7c5e0dc87aebe970e325f32e1a9fbbb1f82954574832',\n"
                                                                         '                            '
                                                                         "b'test = "
                                                                         '["pytest>=8"]\\n\',\n'
                                                                         '                            '
                                                                         "b'test = "
                                                                         '["pytest==9.1.1"]\\n\'),\n'
                                                                         "         'uv.lock': "
                                                                         "('51eb36224d55e0b365af284f76933350082f184f23a12d53b4c4dff3e3a62eb8',\n"
                                                                         "                     b'    { "
                                                                         'name = "pytest", marker = '
                                                                         '"extra == \\\'test\\\'", '
                                                                         'specifier = ">=8" },\\n\',\n'
                                                                         "                     b'    { "
                                                                         'name = "pytest", marker = '
                                                                         '"extra == \\\'test\\\'", '
                                                                         'specifier = "==9.1.1" '
                                                                         "},\\n')}\n"
                                                                         '        if name in '
                                                                         'exact_dependency_changes:\n'
                                                                         '            after_sha256, '
                                                                         'before, after = '
                                                                         'exact_dependency_changes[name]\n'
                                                                         '            assert '
                                                                         'hashlib.sha256(raw).hexdigest() '
                                                                         '== after_sha256\n'
                                                                         '            assert '
                                                                         'raw.count(after) == 1 and '
                                                                         'before not in raw\n'
                                                                         '            restored = '
                                                                         'raw.replace(after, before)\n'
                                                                         '            assert '
                                                                         'restored.count(before) == 1 '
                                                                         'and after not in restored\n'
                                                                         '            assert '
                                                                         'restored.replace(before, '
                                                                         'after) == raw\n'
                                                                         '            raw = restored\n'
                                                                         '        assert '
                                                                         'hashlib.sha256(raw).hexdigest() '
                                                                         '== expected["sha256"], name\n',
                                                           'before_bytes': 11132,
                                                           'before_git_blob': '3fdfa78356f85981a85b7f2c66aaa1f4967ca04c',
                                                           'before_sha256': 'f4bb2fbabceddc15e6d1ab33c9c8c8e3edf36cd26e14f21f9b2d3e9da053b003',
                                                           'before_text': '        assert '
                                                                          'hashlib.sha256(path.read_bytes()).hexdigest() '
                                                                          '== expected["sha256"], '
                                                                          'name\n',
                                                           'id': 'S42C-A11-preservation-check',
                                                           'mode': '100644',
                                                           'path': 'tests/test_secure_engagement_dispatch_preservation.py'},
 'uv.lock': {'after_bytes': 6991,
             'after_git_blob': 'a22aa0896ef455ecef53c55977763d742ca122e2',
             'after_sha256': '51eb36224d55e0b365af284f76933350082f184f23a12d53b4c4dff3e3a62eb8',
             'after_text': '    { name = "pytest", marker = "extra == \'test\'", specifier = "==9.1.1" '
                           '},\n',
             'before_bytes': 6987,
             'before_git_blob': 'd142ce204b9fef4cf8c7a10012e1563f5726bbba',
             'before_sha256': '10b4fdf0e79e5878ef92641f9537ea5068331de1d1599caa6ab3ab0267ba2b26',
             'before_text': '    { name = "pytest", marker = "extra == \'test\'", specifier = ">=8" '
                            '},\n',
             'id': 'S42C-A11-lock-metadata',
             'mode': '100644',
             'path': 'uv.lock'}}

def _restore_approved_source_change(raw, mode, change):
    # Exact literal transformations retain both original accepted-source pins.
    assert change == _APPROVED_SOURCE_CHANGES[change['path']]
    assert mode == change['mode']
    assert len(raw) == change['after_bytes']
    assert hashlib.sha256(raw).hexdigest() == change['after_sha256']
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == change['after_git_blob']
    before, after = change['before_text'].encode(), change['after_text'].encode()
    assert raw.count(after) == 1 and before not in raw
    restored = raw.replace(after, before)
    assert restored.count(before) == 1 and after not in restored
    assert restored.replace(before, after) == raw
    assert len(restored) == change['before_bytes']
    assert hashlib.sha256(restored).hexdigest() == change['before_sha256']
    assert hashlib.sha1(b'blob ' + str(len(restored)).encode() + b'\0' + restored).hexdigest() == change['before_git_blob']
    return restored



def _new_paths():
    allowed = GATES['change_allowlist']
    return set(allowed['proposed_new_production'] + allowed['confirmed_new_tests_and_helpers']
               + allowed['new_contracts'])


def _main_sync():
    path = ROOT / _MAIN_SYNC_PATH
    mode = path.lstat().st_mode
    assert stat.S_ISREG(mode) and not mode & 0o111
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _MAIN_SYNC_SHA256
    amendment = json.loads(raw)
    assert amendment['accepted_manifest_sha256'] == _ACCEPTED_MANIFEST_SHA256
    return amendment


def _check_sync_bytes(raw, expected):
    assert len(raw) == expected['bytes']
    assert hashlib.sha256(raw).hexdigest() == expected['sha256']
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == expected['git_blob']


def _restore_main_sync_dispatch(raw, mode, change):
    # Undo only the upstream documentation guard before applying original A11.
    assert mode == change['mode']
    _check_sync_bytes(raw, change['after'])
    before, after = change['before_text'].encode(), change['after_text'].encode()
    assert raw.count(after) == 1 and before not in raw
    restored = raw.replace(after, before)
    assert restored.count(before) == 1 and after not in restored
    assert restored.replace(before, after) == raw
    _check_sync_bytes(restored, change['before'])
    return restored


def _restore_fixture_change(raw, mode, change):
    # Reverse the separately pinned fixture/guard edits before historical checks.
    assert mode == change['mode']
    _check_sync_bytes(raw, change['after'])
    restored = raw
    for edit in reversed(change['replacements']):
        before, after = edit['before_text'].encode(), edit['after_text'].encode()
        assert restored.count(after) == 1
        original = restored.replace(after, before)
        assert original.count(before) == 1 and after not in original
        assert original.replace(before, after) == restored
        restored = original
    _check_sync_bytes(restored, change['before'])
    return restored


def test_exact_accepted_source_and_change_allowlist():
    baseline = GATES['source_baseline']['complete_tracked_manifest']
    allowed = GATES['change_allowlist']
    assert len(baseline) == 1101 and len(_new_paths()) == 39
    status = set(allowed['existing_status_only'])
    assert len(status) == 8 and 'pyproject.toml' not in status
    assert allowed['other_existing_changes'] is False
    changes = {row['path']: row for row in (allowed['approved_test_dependency_change'],
                                           allowed['approved_lock_metadata_change'],
                                           allowed['approved_preservation_test_change'])}
    assert changes == _APPROVED_SOURCE_CHANGES
    assert not status & changes.keys()
    assert GATES['source_baseline']['complete_tracked_manifest_sha256'] == _ACCEPTED_MANIFEST_SHA256
    encoded = json.dumps(baseline, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
    assert hashlib.sha256(encoded).hexdigest() == _ACCEPTED_MANIFEST_SHA256
    assert GATES['source_baseline']['accepted_nonstatus_unchanged_required'] == 1090
    assert GATES['source_baseline']['accepted_nonstatus_approved_test_dependency_changes_required'] == 1
    assert GATES['source_baseline']['accepted_nonstatus_approved_preservation_test_changes_required'] == 1
    assert GATES['source_baseline']['accepted_nonstatus_approved_lock_metadata_changes_required'] == 1
    # Keep the historical manifest/A11 records intact; main synchronization is
    # separately pinned and never supplies acceptance credit for the new tree.
    sync = _main_sync()
    refreshed = {row['path']: row for row in sync['refreshed_documents']}
    assert len(refreshed) == 4 and not refreshed.keys() & (status | changes.keys())
    dispatch_change = sync['dispatch_preservation_change']
    assert dispatch_change['path'] == 'tests/test_secure_engagement_dispatch_preservation.py'
    fixture_change = sync['approval_failure_fixture_change']
    assert fixture_change['path'] == 'tests/test_name_tls_approval_failure.py'
    assert fixture_change['path'] not in status | changes.keys() | refreshed.keys()
    fixture_guard = sync['approval_failure_dispatch_guard_change']
    assert fixture_guard['path'] == dispatch_change['path']
    assert fixture_guard['before'] == dispatch_change['after']
    lock_change = _LOCK_PROBE_AMENDMENT
    assert lock_change['path'] == 'tests/test_secure_engagement_dispatch_store.py'
    assert lock_change['path'] not in status | changes.keys() | refreshed.keys() | {fixture_change['path']}
    checked = 0
    amended = set()
    refreshed_checked = set()
    fixture_checked = set()
    lock_fixture_checked = set()
    fixture = ROOT / "tests/desktop_engagement_preservation.py"
    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "a67f03f78bca6932bd8474f105c9e0075bcf20547cfcdb011e2d67e7c8ea78f7"
    from importlib.util import find_spec
    assert Path(find_spec("desktop_engagement_preservation").origin).resolve() == fixture
    from desktop_engagement_preservation import (
        ARCHIVE_GUI_RECIPES, CATALOG_RECIPES, DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,
        SAVED_ASSET_RECIPES, SAVED_PROGRESS_RECIPES, SAVED_RETEST_RECIPES, SAVED_REVIEW_RECIPES, restore,
    )
    assert set(FINDINGS_GUI_RECIPES) == set(LEDGER_GUI_RECIPES) == set(GUI_RECIPES) == {"recon_cockpit/gui/controller.py", "recon_cockpit/gui/window.py"}
    dispatch_archive_edit = (
        (16438, '8f011ff114ed8d1be75698b599cf592055fd51aee47121892ca89fbbb41ee26c', 'c7a6845fb5cabee29a2fbd35c9f3ce1c60e03542'),
        (16557, '9e14da57d239000188f14cbf0809e71d513d6d5a3068ed4998636f714726b7cc', '4635309c47e2975f923498bf73c9ee1a29ed7c13'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "6eb269365d10d0b8b9b46b1f67a58355f38a1c47c026a8230c71b94f77a4fa73"\n'
             '    from importlib.util import find_spec\n'),
            (35, 38,
             '    from desktop_engagement_preservation import (\n'
             '        CATALOG_RECIPES, DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,\n'
             '        SAVED_ASSET_RECIPES, SAVED_PROGRESS_RECIPES, SAVED_RETEST_RECIPES, SAVED_REVIEW_RECIPES, restore,\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name in CATALOG_RECIPES:\n'),
        ),
    )
    dispatch_catalog_edit = (
        (16331, 'aefd14d68525d9b148e8511da13cdbc81b68dd06ec9ba5c187eda5da779a1ee4', '61444dfd36daa97feb7365c71079db51ca07e11b'),
        (16438, '8f011ff114ed8d1be75698b599cf592055fd51aee47121892ca89fbbb41ee26c', 'c7a6845fb5cabee29a2fbd35c9f3ce1c60e03542'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "afd5e0fa23aa17b1afe4756c61934ecf0372682e65e5dd36f9bc42407abd11a8"\n'
             '    from importlib.util import find_spec\n'),
            (35, 38,
             '    from desktop_engagement_preservation import (\n'
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,\n'
             '        SAVED_ASSET_RECIPES, SAVED_PROGRESS_RECIPES, SAVED_RETEST_RECIPES, SAVED_REVIEW_RECIPES, restore,\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name in SAVED_PROGRESS_RECIPES:\n'),
        ),
    )
    dispatch_progress_edit = (
        (16203, 'c4d9948130f83211cf39709896403c0b2ae3e9d4a30fcf7ab0ec0a1fd9073b18', '2c2f39feaf19667d7f6f86be7b6127e4a8e18cc6'),
        (16331, 'aefd14d68525d9b148e8511da13cdbc81b68dd06ec9ba5c187eda5da779a1ee4', '61444dfd36daa97feb7365c71079db51ca07e11b'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "116b91c918e0f922f37a191fa15369d563abb4d5175b6d4bb1214e61051ac10a"\n'
             '    from importlib.util import find_spec\n'),
            (36, 39,
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,\n'
             '        SAVED_ASSET_RECIPES, SAVED_RETEST_RECIPES, SAVED_REVIEW_RECIPES, restore,\n'
             '    )\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name in SAVED_REVIEW_RECIPES:\n'),
        ),
    )
    dispatch_review_edit = (
        (16081, '1ad37ba5ce0c20c677c284541811a7b6466452faf1ea58b939df7edf8742e016', '85d5be75a508ac638a766c3e79537449ad55ef6f'),
        (16203, 'c4d9948130f83211cf39709896403c0b2ae3e9d4a30fcf7ab0ec0a1fd9073b18', '2c2f39feaf19667d7f6f86be7b6127e4a8e18cc6'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "5ba00bf9a59b2d32db32eb3f6cd7e198e53df8b25eff5e26e5f373d74994d5c1"\n'
             '    from importlib.util import find_spec\n'),
            (36, 39,
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,\n'
             '        SAVED_ASSET_RECIPES, SAVED_RETEST_RECIPES, restore,\n'
             '    )\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name in SAVED_ASSET_RECIPES:\n'),
        ),
    )
    dispatch_asset_edit = (
        (15962, '3d0de45ed15de8c64897994eba1ec887e85ad38a3896e8868f9ffed920e7d55a', '83c1d2ca631511411b184f115c82469c59b5c8a7'),
        (16081, '1ad37ba5ce0c20c677c284541811a7b6466452faf1ea58b939df7edf8742e016', '85d5be75a508ac638a766c3e79537449ad55ef6f'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "d2d59cb5d51b5cd30e559fc6a311d44b4c800f5686e4865dedad9197b14da4f2"\n'
             '    from importlib.util import find_spec\n'),
            (36, 39,
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES,\n'
             '        SAVED_RETEST_RECIPES, restore,\n'
             '    )\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name in SAVED_RETEST_RECIPES:\n'),
        ),
    )
    dispatch_retest_edit = (
        (15832, 'f8487b0bea2eeaced795816ef3f7cdf06e7d5e7b8bf985cd7bd45b0775bb4037', 'aab1d48034d7fb8cf0b083bc76ce86e4c8c15383'),
        (15962, '3d0de45ed15de8c64897994eba1ec887e85ad38a3896e8868f9ffed920e7d55a', '83c1d2ca631511411b184f115c82469c59b5c8a7'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "2f01305733745bf40dc0bdcaac586e58b29226037f44ec4f079e6322570f3265"\n'
             '    from importlib.util import find_spec\n'),
            (35, 39,
             '    from desktop_engagement_preservation import (\n'
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_FOCUS, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES, restore,\n'
             '    )\n'),
            (43, 47,
             '        raw = path.read_bytes()\n'
             '        if name == "docs/desktop-gui.md":\n'),
        ),
    )
    dispatch_focus_edit = (
        (15719, '5e64fc220258db280fb7e8b37f146d40cc4af0e4ca5f23f12a757a5eea1e584e', '5fadb3f40f534ab038d4924e637fb58ef8eb444a'),
        (15832, 'f8487b0bea2eeaced795816ef3f7cdf06e7d5e7b8bf985cd7bd45b0775bb4037', 'aab1d48034d7fb8cf0b083bc76ce86e4c8c15383'),
        (
            (31, 34,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "c26480826164b41d8ac7571a27d0366f780083cd277676dd2ae97fee7b22ff85"\n'
             '    from importlib.util import find_spec\n'),
            (35, 38,
             '    from desktop_engagement_preservation import (\n'
             '        DESKTOP_FINDINGS_GUIDE, FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES, restore,\n'
             '    )\n'),
            (44, 48,
             '            raw = restore(raw, DESKTOP_FINDINGS_GUIDE)\n'
             '        if name in GUI_RECIPES:\n'),
        ),
    )
    dispatch_desktop_guide_edit = (
        (15581, '4eaf7ee172708fb2ca04f2d6918b63427304b8329d1261d927ac9fda78414bf0', '088fcb3e7f1602894b10fc0b35157d462d2d12fc'),
        (15719, '5e64fc220258db280fb7e8b37f146d40cc4af0e4ca5f23f12a757a5eea1e584e', '5fadb3f40f534ab038d4924e637fb58ef8eb444a'),
        (
            (31, 39,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "c6a633b3db2b3df537eac96c103bcb0f322ec424e93150dfeb9cd6f80173a382"\n'
             '    from importlib.util import find_spec\n'
             '    assert Path(find_spec("desktop_engagement_preservation").origin).resolve() == fixture\n'
             '    from desktop_engagement_preservation import FINDINGS_GUI_RECIPES, GUI_RECIPES, LEDGER_GUI_RECIPES, restore\n'
             '    assert set(FINDINGS_GUI_RECIPES) == set(LEDGER_GUI_RECIPES) == set(GUI_RECIPES) == {"recon_cockpit/gui/controller.py", "recon_cockpit/gui/window.py"}\n'),
            (42, 46,
             '        raw = path.read_bytes()\n'
             '        if name in GUI_RECIPES:\n'),
        ),
    )
    dispatch_findings_edit = (
        (15471, '03b7ac9a4ed8e4a26c3b8b18196bbfdf0af6d4234e577575ff266d310526b500', '2637347bb7d4064ab77eb38ff6e02635bcd87f5c'),
        (15581, '4eaf7ee172708fb2ca04f2d6918b63427304b8329d1261d927ac9fda78414bf0', '088fcb3e7f1602894b10fc0b35157d462d2d12fc'),
        (
            (31, 38,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "f338b468abe3b78942418a12f71fd4f2ad6255e550024580b96010cd90b603d8"\n'
             '    from importlib.util import find_spec\n'
             '    assert Path(find_spec("desktop_engagement_preservation").origin).resolve() == fixture\n'
             '    from desktop_engagement_preservation import GUI_RECIPES, LEDGER_GUI_RECIPES, restore\n'
             '    assert set(LEDGER_GUI_RECIPES) == set(GUI_RECIPES) == {"recon_cockpit/gui/controller.py", "recon_cockpit/gui/window.py"}\n'
             '    for name in paths:\n'),
            (41, 44,
             '        if name in GUI_RECIPES:\n'
             '            raw = restore(raw, LEDGER_GUI_RECIPES[name])\n'),
        ),
    )
    dispatch_ledger_edit = (
        (15367, 'f9112be8aacff5ddf294157520fc97090437b6487b78d8bc7b9ea626a2c51563', 'c9146557780dfc71182245e192f036ff23842e20'),
        (15471, '03b7ac9a4ed8e4a26c3b8b18196bbfdf0af6d4234e577575ff266d310526b500', '2637347bb7d4064ab77eb38ff6e02635bcd87f5c'),
        (
            (31, 38,
             '    assert fixture.is_file() and not fixture.is_symlink() and not fixture.stat().st_mode & 0o111\n'
             '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "24ea974bbba5cb895c2a6dc1ae1739b22ac17abf9e4b9c6302dd4f8e8c9370e6"\n'
             '    from importlib.util import find_spec\n'
             '    assert Path(find_spec("desktop_engagement_preservation").origin).resolve() == fixture\n'
             '    from desktop_engagement_preservation import GUI_RECIPES, restore\n'
             '    assert set(GUI_RECIPES) == {"recon_cockpit/gui/controller.py", "recon_cockpit/gui/window.py"}\n'
             '    for name in paths:\n'),
            (41, 44,
             '        if name in GUI_RECIPES:\n'
             '            raw = restore(raw, GUI_RECIPES[name])\n'),
        ),
    )
    dispatch_desktop_edit = (
        (14696, '01217d62cd922fed260f18cf4b9f287db1a5152fafe60286c02263a2a352980a', '82e2fd7f3340e2bd36dc30bacbadf8996f205f8d'),
        (15367, 'f9112be8aacff5ddf294157520fc97090437b6487b78d8bc7b9ea626a2c51563', 'c9146557780dfc71182245e192f036ff23842e20'),
        (
            (29, 38,
             '    manifest = {r["path"]: r for r in _gates()["source_baseline"]["complete_tracked_manifest"]}\n'
             '    for name in paths:\n'),
            (40, 44,
             '        raw = path.read_bytes()\n'
             "        exact_dependency_changes = {'pyproject.toml': ('3989fe11357acb3144ea7c5e0dc87aebe970e325f32e1a9fbbb1f82954574832',\n"),
        ),
    )
    desktop_restorations = {**SAVED_PROGRESS_RECIPES, **CATALOG_RECIPES, **ARCHIVE_GUI_RECIPES,
                            dispatch_change["path"]: dispatch_archive_edit}
    for row in baseline:
        path = ROOT / row['path']
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode)
        assert ('100755' if info.st_mode & 0o111 else '100644') == row['mode']
        if row['path'] not in status:
            raw = path.read_bytes()
            if row["path"] in desktop_restorations:
                recipe = desktop_restorations[row["path"]]
                raw = restore(raw, recipe)
                staged = subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", row["path"]], cwd=ROOT)
                assert staged == f"100644 {recipe[1][2]} 0\t{row['path']}\0".encode()
            if row["path"] in ARCHIVE_GUI_RECIPES:
                previous = CATALOG_RECIPES.get(row["path"]) or SAVED_PROGRESS_RECIPES[row["path"]]
                raw = restore(raw, previous)
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_catalog_edit)
            if row["path"] in CATALOG_RECIPES:
                raw = restore(raw, SAVED_PROGRESS_RECIPES[row["path"]])
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_progress_edit)
            if row["path"] in SAVED_REVIEW_RECIPES:
                raw = restore(raw, SAVED_REVIEW_RECIPES[row["path"]])
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_review_edit)
            if row["path"] in SAVED_ASSET_RECIPES:
                raw = restore(raw, SAVED_ASSET_RECIPES[row["path"]])
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_asset_edit)
            if row["path"] in SAVED_RETEST_RECIPES:
                raw = restore(raw, SAVED_RETEST_RECIPES[row["path"]])
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_retest_edit)
            if row["path"] == "docs/desktop-gui.md":
                raw = restore(raw, DESKTOP_FINDINGS_GUIDE)
            if row["path"] == "recon_cockpit/gui/window.py":
                raw = restore(raw, FINDINGS_FOCUS)
            if row["path"] == dispatch_change["path"]:
                raw = restore(raw, dispatch_focus_edit)
            if row['path'] in GUI_RECIPES:
                raw = restore(raw, FINDINGS_GUI_RECIPES[row['path']])
                raw = restore(raw, LEDGER_GUI_RECIPES[row['path']])
                raw = restore(raw, GUI_RECIPES[row['path']])
            if row['path'] in refreshed:
                change = refreshed[row['path']]
                assert change['mode'] == row['mode']
                assert change['before']['sha256'] == row['sha256']
                assert change['before']['git_blob'] == row['git_blob']
                _check_sync_bytes(raw, change['after'])
                refreshed_checked.add(row['path'])
                continue
            if row['path'] == fixture_change['path']:
                assert fixture_change['before']['sha256'] == row['sha256']
                assert fixture_change['before']['git_blob'] == row['git_blob']
                raw = _restore_fixture_change(raw, row['mode'], fixture_change)
                fixture_checked.add(row['path'])
            if row['path'] == lock_change['path']:
                assert lock_change['before']['sha256'] == row['sha256']
                assert lock_change['before']['git_blob'] == row['git_blob']
                raw = _restore_fixture_change(raw, row['mode'], lock_change)
                lock_fixture_checked.add(row['path'])
            if row['path'] == dispatch_change['path']:
                raw = restore(raw, dispatch_desktop_guide_edit)
                raw = restore(raw, dispatch_findings_edit)
                raw = restore(raw, dispatch_ledger_edit)
                raw = restore(raw, dispatch_desktop_edit)
                raw = _restore_fixture_change(raw, row['mode'], fixture_guard)
                raw = _restore_main_sync_dispatch(raw, row['mode'], dispatch_change)
            if row['path'] in changes:
                raw = _restore_approved_source_change(raw, row['mode'], changes[row['path']])
                amended.add(row['path'])
            elif row['path'] not in fixture_checked | lock_fixture_checked:
                checked += 1
            assert hashlib.sha256(raw).hexdigest() == row['sha256'], row['path']
            assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == row['git_blob']
    assert checked == 1084 and amended == set(_APPROVED_SOURCE_CHANGES)
    assert refreshed_checked == refreshed.keys()
    assert fixture_checked == {fixture_change['path']}
    assert lock_fixture_checked == {lock_change['path']}
    assert checked + len(lock_fixture_checked) + len(refreshed_checked) + len(fixture_checked) == 1090
    assert sync['source_accounting']['unchanged_nonstatus_files'] == checked + len(lock_fixture_checked)
    assert sync['source_accounting']['approved_portable_fixture_changes'] == len(fixture_checked)
    backup = sync['upstream_readme_backup']
    original = next(row for row in baseline if row['path'] == backup['original_baseline_path'])
    path = ROOT / backup['path']
    mode = path.lstat().st_mode
    assert stat.S_ISREG(mode)
    assert ('100755' if mode & 0o111 else '100644') == backup['mode'] == original['mode']
    _check_sync_bytes(path.read_bytes(), backup)
    assert backup['sha256'] == original['sha256'] and backup['git_blob'] == original['git_blob']
    sync_additions = {_MAIN_SYNC_PATH, backup['path']}
    assert len(sync_additions) == 2 and not sync_additions & _new_paths()
    # Each reviewed design document has its own exact path and digest.
    environment_proposal = 'docs/professional-v1-release-environment.md'
    reviewed_documents = {
        environment_proposal: '020fd3c5323dad959acdece5d2a93c65004a8aaefbf414e5c2cc9341017909de',
        'docs/stage4-synthetic-custody.md': 'a55710bf771810f750708474d3d733cf4c88fe53f6ad791c9607f735226ca8a6',
        'docs/stage4-synthetic-custody-gates.json': '96307238c9aac040005aefa40e39db091e8cf9ad39453586504aeb8621a95f3e',
        'docs/stage4-synthetic-decision-ingress.md': 'dcfb977b47dcc4378af9ce8dd1989341437f078636f0ea9b326d14c7c9312484',
        'docs/stage4-synthetic-authority-store.md': '87b6155beb29f9a390e810c4fed516722a9f92d5d4d86f6fed595c731e2766aa',
        'docs/stage4-synthetic-integrated-runtime.md': 'eb195e100bd63565e166d95b11e39e5dd08e2d9414a6bb59fa75a3274cf4d3df',
    }
    for name, expected_sha256 in reviewed_documents.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha256, name
    proposal_entry = subprocess.check_output(
        ['git', 'ls-files', '--stage', '-z', '--', environment_proposal], cwd=ROOT
    )
    assert proposal_entry == f'100644 fa3c1732bcedfc5374d660e2c8af2d85f920361f 0\t{environment_proposal}\0'.encode()
    strategy = 'docs/stage4-synthetic-custody.md'
    gates = json.loads((ROOT / 'docs/stage4-synthetic-custody-gates.json').read_bytes())
    assert (gates['contract'], gates['contract_sha256']) == (strategy, reviewed_documents[strategy])
    # Independently reviewed intrinsic codec slice: exact paths, never a package wildcard.
    s43_codec_files = {
        'recon_cockpit_synthetic/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        'recon_cockpit_synthetic/contract.py': 'bafa09249e47e0183d6c8f10285a8096afc6c0fc13dfe8acf87469e5998edfc7',
        'recon_cockpit_synthetic/codec.py': 'b5ad1fac427712972eb964fac55da83857449309f7f7bea75e8a408b2348effe',
        'tests/test_secure_synthetic_custody_contract.py': '4283deae8bd83fd3804f96e53114cf7b130eebd26364e1f29cd9568d4f959c72',
    }
    s43_codec_imports = {
        'recon_cockpit_synthetic/__init__.py': set(),
        'recon_cockpit_synthetic/contract.py': set(),
        'recon_cockpit_synthetic/codec.py': {'datetime', 'hashlib', 'json', 're', 'recon_cockpit_synthetic.contract'},
        'tests/test_secure_synthetic_custody_contract.py': {'json', 'sys', 'pytest', 'recon_cockpit_synthetic.codec'},
    }
    forbidden = {'__import__', 'eval', 'exec', 'compile', 'globals', 'locals',
                 'vars', 'getattr', 'setattr', 'delattr', 'open', 'input'}
    for name, expected_sha256 in s43_codec_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        tree = ast.parse(raw)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden, (name, node.id)
            elif isinstance(node, ast.Attribute):
                assert node.attr not in forbidden, (name, node.attr)
        assert imports == s43_codec_imports[name], name
        for node in tree.body:
            if isinstance(node, ast.Assign):
                ast.literal_eval(node.value)  # No executable module-level initializers.
            elif isinstance(node, ast.Expr):
                assert isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
            else:
                assert isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef))
        if name == 'recon_cockpit_synthetic/__init__.py':
            assert raw == b''
    # Independently reviewed later S4.3 scope: inert authority storage only.
    amendment = gates['source_scope']['later_authority_storage_amendment']
    assert amendment['new_paths'] == [
        'docs/stage4-synthetic-authority-store.md',
        'recon_cockpit_synthetic/authority.py',
        'tests/test_secure_synthetic_custody_authority.py',
    ]
    assert amendment['modified_paths'] == [
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert amendment['execution_and_acceptance_unchanged'] is True
    storage_scope = gates['source_scope']['later_ext4_storage_compatibility']
    assert storage_scope['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert storage_scope['modified_paths'] == [
        'recon_cockpit_synthetic/authority.py',
        'tests/test_secure_synthetic_custody_authority.py',
        'docs/stage4-synthetic-custody.md',
        'docs/stage4-synthetic-integrated-runtime.md',
        'docs/stage4-synthetic-authority-store.md',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert storage_scope['new_paths'] == []
    assert storage_scope['implementation_authorized_for_this_slice_only'] is True
    assert storage_scope['native_execution_and_acceptance_unchanged'] is True
    assert storage_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/authority.py': 'c8b1684fa991d5d5d5e328422da535309770eecd04b4fcffdc1ac9615493acc8',
        'tests/test_secure_synthetic_custody_authority.py': '61312831b6111c0a7d3f281d1f143e428e666ad75db0735f0561603bef0fdad3',
        'docs/stage4-synthetic-custody.md': '024f16d4a36d6a0a6800bf5b95141ad08751b6e76f98ed086889c06762890e89',
        'docs/stage4-synthetic-integrated-runtime.md': 'a4943e3dea0746c1455f443dd1f5a7418bdb0fe8c3c92b09fc0ad3ffb941e73a',
        'docs/stage4-synthetic-authority-store.md': 'f4a015a094b67bab009f49b99e4f57383d0268b67360c2ae39b5906e9f5f99bd',
        'docs/stage4-synthetic-custody-gates.json': '5075e95656e0f6f774e7a50dac048e3347e273a1a592d8ffe38af428fafb0037',
        'tests/test_secure_engagement_live_preservation.py': '4a7df10a824a71a29bfe3887d8cba0e9b8b7f93bdfb66b58fc85670ea7b40ee4',
    }
    s43_authority_files = {
        'recon_cockpit_synthetic/authority.py': '3b13580ef594af0c75b94e1b5b95d20d4ff5bacf2fcf4acb7245764dd6cf3498',
        'tests/test_secure_synthetic_custody_authority.py': '61ae30194884fe5406f0f239142502e187a3e0baf5a3a70bb658ac8ad0dc5730',
    }
    s43_authority_imports = {
        'recon_cockpit_synthetic/authority.py': {
            'fcntl', 'hashlib', 'json', 'os', 'recon_cockpit_synthetic', 'sqlite3', 'stat', 'uuid',
        },
        'tests/test_secure_synthetic_custody_authority.py': {
            'hashlib', 'json', 'os', 'pathlib', 'pytest', 'recon_cockpit_synthetic',
            'shutil', 'sqlite3', 'stat', 'subprocess', 'sys', 'uuid',
        },
    }
    for name, expected_sha256 in s43_authority_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == s43_authority_imports[name], name
    # Reviewed K07 intrinsic classifier and receipt grammar; no public dispatch.
    k07_amendment = gates['source_scope']['later_k07_offline_amendment']
    assert k07_amendment['new_paths'] == [
        'docs/stage4-synthetic-decision-ingress.md',
        'recon_cockpit_synthetic/source.py',
        'recon_cockpit_synthetic/protocol.py',
        'tests/test_secure_synthetic_custody_source.py',
    ]
    assert k07_amendment['modified_paths'] == [
        'docs/stage4-synthetic-custody-gates.json',
        'recon_cockpit_synthetic/contract.py',
        'recon_cockpit_synthetic/codec.py',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert k07_amendment['execution_and_acceptance_unchanged'] is True
    s43_k07_files = {
        'recon_cockpit_synthetic/source.py': '1c3af0c6108a1be9d1c3e6e156d405eb6ec95b1aab57649557dfee07e2db15b0',
        'recon_cockpit_synthetic/protocol.py': 'c3eb3045d4df12eecb8e4b14f04ed5ca691659a8cbbadd7e03fa5833c0447de2',
        'tests/test_secure_synthetic_custody_source.py': '69bb4f7ab80c3e0fb39b2eab3d276ad4ff41affd7b2d1ac61c423208de549127',
    }
    s43_k07_imports = {
        'recon_cockpit_synthetic/source.py': {
            'recon_cockpit_synthetic.contract', 'recon_cockpit_synthetic.protocol',
        },
        'recon_cockpit_synthetic/protocol.py': {
            'recon_cockpit_synthetic.contract', 'recon_cockpit_synthetic.codec',
        },
        'tests/test_secure_synthetic_custody_source.py': {
            'ast', 'builtins', 'json', 'os', 'pathlib', 'pytest',
            'recon_cockpit_synthetic', 'socket',
        },
    }
    for name, expected_sha256 in s43_k07_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == s43_k07_imports[name], name
    # Reviewed later read-only populated authority verifier; no mutation API.
    cold_amendment = gates['source_scope']['later_authority_cold_verifier_amendment']
    assert cold_amendment['modified_paths'] == [
        'docs/stage4-synthetic-authority-store.md',
        'docs/stage4-synthetic-custody-gates.json',
        'recon_cockpit_synthetic/authority.py',
        'tests/test_secure_synthetic_custody_authority.py',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert cold_amendment['execution_and_acceptance_unchanged'] is True
    # Reviewed later offline archive: literal paths, digests and imports only.
    archive_amendment = gates['source_scope']['later_k07_offline_archive_amendment']
    assert archive_amendment['new_paths'] == [
        'recon_cockpit_synthetic/evidence.py',
        'recon_cockpit_synthetic/inspect.py',
        'tests/test_secure_synthetic_custody_archive.py',
    ]
    assert archive_amendment['modified_paths'] == [
        'docs/stage4-synthetic-decision-ingress.md',
        'docs/stage4-synthetic-custody-gates.json',
        'recon_cockpit_synthetic/contract.py',
        'recon_cockpit_synthetic/codec.py',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert archive_amendment['execution_and_acceptance_unchanged'] is True
    s43_archive_files = {
        'recon_cockpit_synthetic/evidence.py': 'e8a4d7365c057d3090157f54a3335cf531ee11676966f99d009a76317dc2708f',
        'recon_cockpit_synthetic/inspect.py': 'f3901817604ffda59a0148e1a807a83fa7ad66fc95f4de2b327f746018c6029f',
        'tests/test_secure_synthetic_custody_archive.py': '6e6bfee589be28d41eecac212cf36a14a57fa65ad418c37cbad2eaae0030c5d2',
    }
    s43_archive_imports = {
        'recon_cockpit_synthetic/evidence.py': {
            'dataclasses', 'hashlib', 'os', 'recon_cockpit_synthetic.codec',
            'recon_cockpit_synthetic.contract', 'stat',
        },
        'recon_cockpit_synthetic/inspect.py': {
            'dataclasses', 'hashlib', 'os', 'recon_cockpit_synthetic.codec',
            'recon_cockpit_synthetic.contract', 'recon_cockpit_synthetic.evidence',
            'stat', 'sys', 'time',
        },
        'tests/test_secure_synthetic_custody_archive.py': {
            'hashlib', 'json', 'os', 'pytest', 'recon_cockpit_synthetic', 'sys',
        },
    }
    for name, expected_sha256 in s43_archive_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == s43_archive_imports[name], name
    public_copy_scope = gates['source_scope']['later_v04_public_copy_file_consistency']
    assert public_copy_scope['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert public_copy_scope['modified_paths'] == [
        'recon_cockpit_synthetic/inspect.py',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert public_copy_scope['new_paths'] == [
        'tests/test_secure_synthetic_public_copy_inspect.py',
    ]
    assert public_copy_scope['implementation_authorized_for_this_slice_only'] is True
    assert public_copy_scope['native_execution_and_acceptance_unchanged'] is True
    assert public_copy_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/inspect.py': '939e30976195d4edee6e7a48232cad57fdf2318702089b8ebad2699fcb48936a',
        'docs/stage4-synthetic-custody-gates.json': 'ae681345f2787c09b6fbe330d087be91dcb2433eddf4203d3d540ac45ec37bc0',
    }
    public_copy_files = {
        'tests/test_secure_synthetic_public_copy_inspect.py': '515a17894bc0f34bda5242c7486daf346df0625456a9767f13266b221c3cc1af',
    }
    for name, expected_sha256 in public_copy_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == {
            'hashlib', 'json', 'os', 'pytest', 'recon_cockpit_synthetic',
            'shutil', 'stat', 'subprocess', 'sys',
        }, name
    progress_scope = gates['source_scope']['later_public_copy_progress_integrity']
    assert progress_scope['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert progress_scope['modified_paths'] == [
        'recon_cockpit_synthetic/codec.py',
        'recon_cockpit_synthetic/inspect.py',
        'tests/test_secure_synthetic_public_copy_inspect.py',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert progress_scope['new_paths'] == []
    assert progress_scope['implementation_authorized_for_this_slice_only'] is True
    assert progress_scope['native_execution_and_acceptance_unchanged'] is True
    assert progress_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/codec.py': 'e4b1f0920509b758d72cb0b34f3036574a832673a34fcd35ea008ca41b083c1c',
        'recon_cockpit_synthetic/inspect.py': '2854d2f0f3ef8f8f01f1fbbac50c3329189df56cc3d3e1e5988c9421f72ea843',
        'tests/test_secure_synthetic_public_copy_inspect.py': '09da66a66bf00ecc5f6d217b36a561d24ddcc2620ae029a20a8802069438ae7f',
        'docs/stage4-synthetic-custody-gates.json': 'f0481864aac1c039b7254a212e4a2035270bb8349d924050792d86a09600df14',
        'tests/test_secure_engagement_live_preservation.py': '30f93282d735fb686cc3c96eb8a20708428013a74e58594aeab0286b9e0edb52',
    }
    integrated = gates['source_scope']['later_integrated_runtime_amendment']
    assert integrated['status'] == 'integrated_offline_design_review_passed_native_and_acceptance_locked'
    assert integrated['new_paths'] == [
        'docs/stage4-synthetic-integrated-runtime.md',
        'recon_cockpit_synthetic/linux.py',
        'recon_cockpit_synthetic/driver.py',
        'recon_cockpit_synthetic/broker.py',
        'tests/test_secure_synthetic_custody_runtime.py',
        'tests/test_secure_synthetic_custody_broker.py',
    ]
    assert integrated['modified_paths'] == [
        'docs/stage4-synthetic-custody-gates.json',
        'recon_cockpit_synthetic/contract.py',
        'recon_cockpit_synthetic/codec.py',
        'recon_cockpit_synthetic/protocol.py',
        'recon_cockpit_synthetic/authority.py',
        'tests/test_secure_synthetic_custody_authority.py',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert integrated['native_execution_and_acceptance_unchanged'] is True
    integrated_files = {
        'recon_cockpit_synthetic/linux.py': 'fc8ccc57ab3baf1451ba85aedc1e43d63a3e3855319f2a333007b3078d97e84a',
        'recon_cockpit_synthetic/driver.py': '351c4555bae008a1be695c71b1d252b258600c234d0f2bbee8fb271a4137e357',
        'recon_cockpit_synthetic/broker.py': '3df2759529d8b10d2dfb396fe0dd828617fdcd64acb5077c5985a9e451ffe365',
        'tests/test_secure_synthetic_custody_runtime.py': '9306462fc39ca9134135e7c2e3de3083d2614bde5ecf8971de9797c47fb06389',
        'tests/test_secure_synthetic_custody_broker.py': '70b8acab6c1d1caa728ea4a42d24db14af5042c0297451013c22bbc674540f92',
    }
    integrated_imports = {
        'recon_cockpit_synthetic/linux.py': {
            'hashlib', 'os', 'recon_cockpit_synthetic', 'select', 'socket', 'struct', 'time',
        },
        'recon_cockpit_synthetic/driver.py': {
            'hashlib', 'os', 'recon_cockpit_synthetic', 'socket', 'stat', 'uuid',
        },
        'recon_cockpit_synthetic/broker.py': {
            'datetime', 'hashlib', 'os', 'recon_cockpit_synthetic', 'select', 'socket',
            'struct', 'time',
        },
        'tests/test_secure_synthetic_custody_runtime.py': {
            'hashlib', 'os', 'pytest', 'recon_cockpit_synthetic', 'socket', 'struct',
            'subprocess', 'sys', 'tempfile', 'time',
        },
        'tests/test_secure_synthetic_custody_broker.py': {
            'hashlib', 'json', 'os', 'pathlib', 'pytest', 'recon_cockpit_synthetic',
            'select', 'socket', 'subprocess', 'sys', 'time', 'traceback', 'uuid',
        },
    }
    for name, expected_sha256 in integrated_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == integrated_imports[name], name
    monitor_scope = gates['source_scope']['later_supervisor_monitor_amendment']
    assert monitor_scope['status'] == 'independent_narrow_scope_review_passed_native_and_acceptance_locked'
    assert monitor_scope['new_paths'] == [
        'recon_cockpit_synthetic/supervisor.py',
        'tests/test_secure_synthetic_custody_supervisor.py',
    ]
    assert monitor_scope['modified_paths'] == [
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert monitor_scope['implementation_authorized_for_this_slice_only'] is True
    assert monitor_scope['native_execution_and_acceptance_unchanged'] is True
    inert_bootstrap_scope = gates['source_scope']['later_k07_inert_bootstrap_proposal']
    assert inert_bootstrap_scope == {
        'status': 'independent_nonoperative_detail_review_passed',
        'paths': [
            'docs/stage4-synthetic-custody.md',
            'docs/stage4-synthetic-custody-gates.json',
            'docs/stage4-synthetic-integrated-runtime.md',
            'tests/test_secure_engagement_live_preservation.py',
        ],
        'implementation_authorized': False,
        'execution_authorized': False,
        'historical_evidence_and_acceptance_unchanged': True,
    }
    assert gates['k07_inert_bootstrap_proposal']['implementation_authorized'] is False
    assert gates['k07_inert_bootstrap_proposal']['staging_authorized'] is False
    assert gates['k07_inert_bootstrap_proposal']['native_execution_authorized'] is False
    assert gates['k07_inert_bootstrap_proposal']['status'] == (
        'independent_detail_review_passed_nonoperative_native_gates_pending')
    bootstrap_scope = gates['source_scope']['later_k07_bootstrap_frame_codec']
    assert bootstrap_scope['status'] == 'independent_narrow_offline_scope_review_passed'
    assert bootstrap_scope['new_paths'] == [
        'recon_cockpit_synthetic/bootstrap.py',
        'tests/test_secure_synthetic_bootstrap.py',
    ]
    assert bootstrap_scope['modified_paths'] == [
        'docs/stage4-synthetic-custody.md',
        'docs/stage4-synthetic-custody-gates.json',
        'docs/stage4-synthetic-integrated-runtime.md',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert bootstrap_scope['implementation_authorized_for_this_slice_only'] is True
    assert bootstrap_scope['native_execution_and_acceptance_unchanged'] is True
    bootstrap_files = {
        'recon_cockpit_synthetic/bootstrap.py': '1b07278d334756a9b70f04bb672d7af79d0d35d73a27b3b81547781476f991c0',
        'tests/test_secure_synthetic_bootstrap.py': '0f47ffcf2b3467366a229fff80ee36fbf8ed48d9eb9102a1ba9fb36ae8fddb6a',
    }
    bootstrap_imports = {
        'recon_cockpit_synthetic/bootstrap.py': set(),
        'tests/test_secure_synthetic_bootstrap.py': {'pytest', 'recon_cockpit_synthetic'},
    }
    for name, expected_sha256 in bootstrap_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden, (name, node.id)
        assert imports == bootstrap_imports[name], name
    birth_handoff_scope = gates['source_scope']['later_source_birth_pidfd_handoff_amendment']
    assert birth_handoff_scope['status'] == 'independent_narrow_scope_review_passed_native_and_acceptance_locked'
    assert birth_handoff_scope['modified_paths'] == [
        'recon_cockpit_synthetic/supervisor.py',
        'tests/test_secure_synthetic_custody_supervisor.py',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert birth_handoff_scope['implementation_authorized_for_this_slice_only'] is True
    assert birth_handoff_scope['native_execution_and_acceptance_unchanged'] is True
    assert birth_handoff_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/supervisor.py': '173d5738c92588e6e5cc4a92967b2c1816eeeb700554f3724217fddd0acda371',
        'tests/test_secure_synthetic_custody_supervisor.py': '6c1b9f9aef9c9af15b2370fd4c7aa1d82646d4056b883de87f77442c4faf8fd0',
    }
    inert_fd_scope = gates['source_scope']['later_source_inert_fd_observer']
    assert inert_fd_scope['status'] == 'independent_narrow_scope_review_passed_native_and_acceptance_locked'
    assert inert_fd_scope['modified_paths'] == [
        'recon_cockpit_synthetic/supervisor.py',
        'tests/test_secure_synthetic_custody_supervisor.py',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert inert_fd_scope['implementation_authorized_for_this_slice_only'] is True
    assert inert_fd_scope['native_execution_and_acceptance_unchanged'] is True
    assert inert_fd_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/supervisor.py': '88bb1cfd59df50679666a8a16552ff4388f633f5c8e59efdb669b36cd0513de3',
        'tests/test_secure_synthetic_custody_supervisor.py': '6b2d6b3a37c67b86c1b44b59209c9665093f08c8c9cc1ce7554eb5ae2b6b0113',
    }
    monitor_files = {
        'recon_cockpit_synthetic/supervisor.py': '17e58dc13779ff06a4cfdf30268dc70d392d66e2a6c00724a1cdf07a82a231d7',
        'tests/test_secure_synthetic_custody_supervisor.py': '62aeec35ab74a1de45f50d5ab5e14433da7f906b284e6a2b3200db5186db5257',
    }
    monitor_imports = {
        'recon_cockpit_synthetic/supervisor.py': {
            'dataclasses', 'os', 'recon_cockpit_synthetic', 'select', 'signal',
            'stat', 'time', 'uuid',
        },
        'tests/test_secure_synthetic_custody_supervisor.py': {
            'array', 'os', 'pytest', 'recon_cockpit_synthetic', 'select', 'signal',
            'socket', 'subprocess', 'sys', 'time',
        },
    }
    for name, expected_sha256 in monitor_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == monitor_imports[name], name
    response_scope = gates['source_scope']['later_response_boundary']
    assert response_scope['status'] == (
        'independent_narrow_scope_review_passed_native_and_acceptance_locked')
    assert response_scope['new_paths'] == [
        'recon_cockpit_synthetic/http.py',
        'tests/test_secure_synthetic_http.py',
    ]
    assert response_scope['modified_paths'] == [
        'docs/stage4-synthetic-custody.md',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert response_scope['implementation_authorized_for_this_slice_only'] is True
    assert response_scope['native_execution_and_acceptance_unchanged'] is True
    assert response_scope['previous_sha256'] == {
        'docs/stage4-synthetic-custody.md': 'cd168e352cc1542b8b8a30df03e13f43b0bf9783fbe96dd4bba7bfc5619e3100',
        'docs/stage4-synthetic-custody-gates.json': 'de649171eabd3961d951811f44ab99848030ca8a0b992912eede556818816afd',
    }
    response_files = {
        'recon_cockpit_synthetic/http.py': 'ba6f58abf12230bc3d7e3b3e09fb8bb1443cc8e5b3bf080076f62a66575cd5bc',
        'tests/test_secure_synthetic_http.py': 'fb46dec0f820d5612eada8b99080fad73918d0e8444b26fa1e230e31e186d847',
    }
    response_imports = {
        'recon_cockpit_synthetic/http.py': {'typing'},
        'tests/test_secure_synthetic_http.py': {
            'base64', 'pytest', 'recon_cockpit_synthetic.http',
        },
    }
    for name, expected_sha256 in response_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden, (name, node.id)
        assert imports == response_imports[name], name
    fixture_scope = gates['source_scope']['later_owned_fixture_memfd']
    assert fixture_scope['status'] == (
        'independent_narrow_scope_review_passed_native_and_acceptance_locked')
    assert fixture_scope['new_paths'] == [
        'recon_cockpit_synthetic/fixture.py',
        'tests/test_secure_synthetic_fixture.py',
    ]
    assert fixture_scope['modified_paths'] == [
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert fixture_scope['implementation_authorized_for_this_slice_only'] is True
    assert fixture_scope['native_execution_and_acceptance_unchanged'] is True
    assert fixture_scope['previous_sha256'] == {
        'docs/stage4-synthetic-custody-gates.json': '6c256a8a993f50bb9910231a7bf89824d11f9f4b0d85e7391d00068535f2aece',
    }
    fixture_files = {
        'recon_cockpit_synthetic/fixture.py': '8a0f9cd0ddd4d8dd9914e73bfda6c0c7f4da9c511d370ed823516408d6d3249f',
        'tests/test_secure_synthetic_fixture.py': '00800a158b2019da92900802118c5af0aeb93e597b8076fc2aac0c7bad7d28b7',
    }
    fixture_imports = {
        'recon_cockpit_synthetic/fixture.py': {'fcntl', 'os', 'stat'},
        'tests/test_secure_synthetic_fixture.py': {
            'errno', 'fcntl', 'json', 'os', 'pathlib', 'pytest',
            'recon_cockpit_synthetic', 'stat', 'sys',
        },
    }
    for name, expected_sha256 in fixture_files.items():
        path = ROOT / name
        mode = path.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected_sha256, name
        imports = set()
        for node in ast.walk(ast.parse(raw)):
            if isinstance(node, ast.Import):
                imports.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and all(alias.name != '*' for alias in node.names)
                imports.add(node.module)
        assert imports == fixture_imports[name], name
    tracked = set(subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().rstrip('\0').split('\0'))
    desktop_files = {
        "tests/desktop_engagement_preservation.py": "a67f03f78bca6932bd8474f105c9e0075bcf20547cfcdb011e2d67e7c8ea78f7",
        "tests/test_gui_saved_engagement.py": "2ff9526ecbc9190f98ad69beffab5343f4db7cdc172ff8847caf003124cd8006",
    }
    disposition_files = {
        "recon_cockpit/finding_disposition.py": "fb3f4d8d739e16aa998b23ff82a0cb9763ed4d176aea0ea4e6eddb590c1cbcac",
        "tests/test_finding_disposition.py": "dfdefc04e05a08d05963a6a728a2c8a745c420374012092064ad5ab2101dca07",
        "docs/finding-disposition.md": "ed56d76ad64776253a5e3d99c3ae99eca8f0e29c8f0ac3e0d5e918f453f79b23",
    }
    finding_report_files = {
        "tests/test_install_check.py": "f6d2cf1302901668235b12987c6d6235576e2ad2b89c09b4f4ecfe493d28b8ab",
        "recon_cockpit/install_check.py": "74ed05719f611bd441f6dd0209974277d60c250e6d038c1ce9b8e8f0a9b3e839",
        "recon_cockpit/_saved_files.py": "66086ba70327691c869a9ebc42ba99da50fc0a9e812c1834f9c38588fa239f58",
        "recon_cockpit/engagement_report.py": "70ce1e873da99b0da8cae2929b2c66f1ee28723fa95443c48d2dc772474809fa",
        "tests/test_engagement_report.py": "6b81572ceb04008658c14450406da5c3c08799c39397866efd349320f008de73",
        "recon_cockpit/finding_retest.py": "10ace436169d6cb75e9630037f4a5558a2b4fbaff022e96399c5382be20a0992",
        "tests/test_finding_retest.py": "b187ca43117ba7f75e8657d93a0e03f2d990138c8e95eb269a1bf68123ea78f9",
        "recon_cockpit/finding_report.py": "4eab333d33c68c98a69a475bc72ebb0d56ff075fb2de8d19eb80fe0417fbece2",
        "tests/test_finding_report.py": "b77a6c622f1f29de02be9958164d4d8c6b36984f7f5b916e29b6d3910db5668d",
        "recon_cockpit/finding_archive.py": "d0a550734adcad0c2b3714b95fedd19248a75fea4accdb7e5ff6cf07b0425beb",
        "tests/test_finding_archive.py": "eb30077da7e772e617fb4e942a40bfc7dbe278d26bae706c903d40bde1f01f88",
        "docs/finding-report.md": "49c6f86241456514586020eb1be286207a07da6b6334cdaf11a10c1982860a99",
    }
    for name, digest in (*desktop_files.items(), *disposition_files.items(), *finding_report_files.items()):
        path = ROOT / name
        assert stat.S_ISREG(path.lstat().st_mode) and not path.stat().st_mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest, name
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        assert subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", name], cwd=ROOT) == (
            f"100644 {blob} 0\t{name}\0".encode())
    assert tracked <= {row['path'] for row in baseline} | _new_paths() | sync_additions | reviewed_documents.keys() | s43_codec_files.keys() | s43_authority_files.keys() | s43_k07_files.keys() | s43_archive_files.keys() | public_copy_files.keys() | integrated_files.keys() | monitor_files.keys() | bootstrap_files.keys() | response_files.keys() | fixture_files.keys() | desktop_files.keys() | disposition_files.keys() | finding_report_files.keys()
    assert all((ROOT / name).is_file() for name in _new_paths())


def test_historical_contracts_and_profile_recipes_remain_pinned():
    historical = {row['path']: row for row in GATES['source_baseline']['complete_tracked_manifest']
                  if row['path'].startswith(('docs/stage4-', 'recon_cockpit/secure_agent/engagement_',
                                             'recon_cockpit/secure_agent/configurable_'))}
    assert historical
    assert 'recon_cockpit/secure_agent/engagement_dispatch_contract.py' in historical
    assert 'recon_cockpit/secure_agent/configurable_contract.py' in historical
    for name, row in historical.items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == row['sha256']
    from recon_cockpit.secure_agent import engagement_live_contract as live
    from test_secure_engagement_live_contract import opened, prepared
    from recon_cockpit.secure_agent import configurable_contract
    selected = opened()
    for slot, step in [('http_identify', 1), ('http_headers', 2)]:
        actual = prepared(slot, opened_value=selected)
        expected = configurable_contract.action(selected['scope'], step)
        assert actual['action'] == expected
        assert live.validate_prepared(actual) == actual


def test_exact_case_inventory_and_parent_mapping():
    cases = GATES['cases']
    assert len(cases) == len({r['id'] for r in cases}) == len({r['nodeid'] for r in cases}) == 288
    nodes = {r['nodeid'] for r in cases}
    files = sorted({node.split('::')[0] for node in nodes})
    result = subprocess.run([sys.executable, '-m', 'pytest', '-o', 'addopts=', '--collect-only', '-q', *files],
                            cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    collected = {line.strip() for line in result.stdout.splitlines() if line.startswith('tests/') and '::' in line}
    assert nodes <= collected
    new = {node for node in collected if node.split('::')[0] in GATES['change_allowlist']['confirmed_new_tests_and_helpers']}
    assert new == {r['nodeid'] for r in cases if r['group'] != 'accepted_integration_regression'}
    mappings = GATES['parent_mapping']
    assert len(mappings) == 26 and sum(r['physical_gate_required'] for r in mappings) == 18
    for parent in mappings:
        for case_id in parent['case_ids']:
            child = next(r for r in cases if r['id'] == case_id)
            assert parent['parent_id'] in child['parent_cases']
    for child in cases:
        for parent_id in child['parent_cases']:
            parent = next(r for r in mappings if r['parent_id'] == parent_id)
            assert child['id'] in parent['case_ids']


def test_inspection_and_runtime_imports_preserve_role_separation():
    from recon_cockpit.secure_agent import engagement_live_runtime as runtime
    assert runtime.SPEC['source_partitions'] == GATES['runtime_contract']['source_partitions']
    for leaf in ('headers_extra', 'nmap_extra', 'parser_extra', 'endpoint_extra'):
        names = set(runtime.SPEC['source_partitions']['common'] + runtime.SPEC['source_partitions'][leaf])
        assert not names & {'engagement_dispatch_store', 'engagement_live_broker_worker',
                            'engagement_live_approval_worker', 'engagement_live_audit'}
    # Inspectors may launch only the fixed parser. Imports of authority owners
    # cannot be hidden in helper functions or conditional import blocks.
    for name in ('recon_cockpit/secure_agent/engagement_live_evidence.py', 'scripts/engagement_live_inspect.py'):
        tree = ast.parse((ROOT/name).read_text())
        modules = {node.module.rsplit('.',1)[-1] for node in ast.walk(tree)
                   if isinstance(node, ast.ImportFrom) and node.module}
        assert not modules & {'engagement_dispatch_store', 'engagement_live_session',
            'engagement_live_broker', 'engagement_live_client', 'engagement_live_endpoint',
            'engagement_live_approval', 'engagement_live_launcher', 'sqlite3'}
