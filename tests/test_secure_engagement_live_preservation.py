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
_MAIN_SYNC_SHA256 = '8ae8deee970684b96b3b2c2d9fa1441487c2da7bfb197726fec15bd14019e9dd'
_PROJECTION_DISPATCH_GUARD_AMENDMENT = (
    (16673, '265e8c185b11acfb2f6c75290701401c06b20c39282a02680ca73a8b15bbf095',
     '81612e9c52237f502febbebb8fcc3cafbac4707d'),
    (16673, 'ad5b06a62af8bbf66b2fc2504c557ba6c7e9222669dd1eb08466fc2125331aaf',
     '46f2e2b2acf41d915484463669a6ce838baec323'),
    ((32, 33,
      '    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == '
      '"a67f03f78bca6932bd8474f105c9e0075bcf20547cfcdb011e2d67e7c8ea78f7"\n'),),
)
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
_WORKFLOW_TIMEOUT_AMENDMENT = {
    'path': '.github/workflows/portable-tests.yml',
    'mode': '100644',
    'before': {'bytes': 2622,
               'sha256': 'f2a8cfff12d6dd21cb924a8089c9eb2a6bf1e48301110f742ce607205e82da5c',
               'git_blob': '50ad738f05284932109ca1a705e34bc59dc631e5'},
    'after': {'bytes': 2615,
              'sha256': '369225163acdb8dedec09ba27211a9ff03821ddd8004fc5943b24fe208b0bf9f',
              'git_blob': 'dea6644de01f99d6c7fd9e1fcb16af822074ab6c'},
    'replacements': [{
        'before_text': '    # The expanded portable suite can exceed fifteen minutes on slower runners.\n'
                       '    # Keep time for setup and the completeness guard; native limits are separate.\n'
                       '    timeout-minutes: 20\n',
        'after_text': '    # The expanded portable suite can exceed one hour on slower runners.\n'
                      '    # Keep time for setup and the completeness guard; native limits are separate.\n'
                      '    timeout-minutes: 75\n',
    }],
}
_DISPATCH_TIMEOUT_AMENDMENT = {
    'path': 'tests/test_secure_engagement_dispatch_preservation.py',
    'mode': '100644',
    'before': {'bytes': 16557,
               'sha256': '9e14da57d239000188f14cbf0809e71d513d6d5a3068ed4998636f714726b7cc',
               'git_blob': '4635309c47e2975f923498bf73c9ee1a29ed7c13'},
    'after': {'bytes': 16673,
              'sha256': '265e8c185b11acfb2f6c75290701401c06b20c39282a02680ca73a8b15bbf095',
              'git_blob': '81612e9c52237f502febbebb8fcc3cafbac4707d'},
    'replacements': [
        {'before_text': '    refreshed = {\n',
         'after_text': '    refreshed = {\n'
                       '        ".github/workflows/portable-tests.yml": '
                       '"369225163acdb8dedec09ba27211a9ff03821ddd8004fc5943b24fe208b0bf9f",\n'},
        {'before_text': '    assert len(fixed) == 1079\n',
         'after_text': '    assert len(fixed) == 1078\n'},
        {'before_text': '        "README.md": '
                       '"67f8ecabfab120d4dbe94fe0859f43d21947daf2eee2ee97cf1ba5e30d42b6a1",\n',
         'after_text': '        "README.md": '
                       '"742b5d497c9337244766da9c8354d98262f55d15fdccf182b976e5394e60c6dc",\n'},
    ],
}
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
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == "188e99eb9e60ef4ba8412ea7429156ff32a2dadf857e4fbf142073d66e845cea"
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
            if row['path'] == _WORKFLOW_TIMEOUT_AMENDMENT['path']:
                change = _WORKFLOW_TIMEOUT_AMENDMENT
                assert change['before']['sha256'] == row['sha256']
                assert change['before']['git_blob'] == row['git_blob']
                raw = _restore_fixture_change(raw, row['mode'], change)
            if row['path'] == dispatch_change['path']:
                raw = restore(raw, _PROJECTION_DISPATCH_GUARD_AMENDMENT)
            if row['path'] == _DISPATCH_TIMEOUT_AMENDMENT['path']:
                raw = _restore_fixture_change(raw, row['mode'], _DISPATCH_TIMEOUT_AMENDMENT)
            if row["path"] in desktop_restorations:
                recipe = desktop_restorations[row["path"]]
                raw = restore(raw, recipe)
                staged = subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", row["path"]], cwd=ROOT)
                staged_blob = (_PROJECTION_DISPATCH_GUARD_AMENDMENT[1][2]
                               if row['path'] == dispatch_change['path'] else recipe[1][2])
                assert staged == f"100644 {staged_blob} 0\t{row['path']}\0".encode()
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
        'docs/stage4-synthetic-custody-gates.json': '855b54b25267a2933dc5096215e2a165574a33e46858ffba4d9364954a5621c0',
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
        'recon_cockpit_synthetic/guard.py': '7561a514dc44a91f88b179efefdb3acfc27f17475079111f138d98f25550e20a',
        'recon_cockpit_synthetic/__init__.py': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        'recon_cockpit_synthetic/contract.py': 'bafa09249e47e0183d6c8f10285a8096afc6c0fc13dfe8acf87469e5998edfc7',
        'recon_cockpit_synthetic/codec.py': 'aa7f1026b2b4de8acb6595da57725bc0b3a1ba7130a9ccd5889195c603e55910',
        'tests/test_secure_synthetic_custody_contract.py': '33c4fd9d93304b919d1c80c13fc4a287719c8c61eee1b3906e6a64c9f6819a75',
    }
    s43_codec_imports = {
        'recon_cockpit_synthetic/guard.py': {
            'recon_cockpit_synthetic.codec', 'recon_cockpit_synthetic.contract',
        },
        'recon_cockpit_synthetic/__init__.py': set(),
        'recon_cockpit_synthetic/contract.py': set(),
        'recon_cockpit_synthetic/codec.py': {'datetime', 'hashlib', 'json', 're', 'recon_cockpit_synthetic.contract'},
        'tests/test_secure_synthetic_custody_contract.py': {
            'hashlib', 'json', 'sys', 'pytest', 'recon_cockpit_synthetic.codec',
            'recon_cockpit_synthetic.http', 'recon_cockpit_synthetic.inspect',
            'test_secure_synthetic_public_copy_inspect',
            'test_secure_synthetic_custody_authority',
            'recon_cockpit_synthetic.fixture', 'test_secure_synthetic_custody_runtime',
            'test_secure_synthetic_custody_source', 'test_secure_synthetic_fixture',
            'base64', 'recon_cockpit_synthetic.guard',
        },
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
    # The additional import is confined to one offline contract test file.
    a07_scope = gates['source_scope']['later_a07_portable_response_contract']
    assert a07_scope['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert a07_scope['new_paths'] == []
    assert a07_scope['implementation_authorized_for_this_slice_only'] is True
    assert a07_scope['native_execution_and_acceptance_unchanged'] is True
    a07_inputs = {
        'tests/test_secure_synthetic_custody_contract.py': '4283deae8bd83fd3804f96e53114cf7b130eebd26364e1f29cd9568d4f959c72',
        'docs/stage4-synthetic-custody-gates.json': '97abfda7dd148c283d37721cc41b4c5ad0839bc3dbd04d5c6b967ad0d0c9abb7',
        'tests/test_secure_engagement_live_preservation.py': '6211d48a496e1eb1607b947111a8a2a7771b5862b6013c04eb0d24bb7b4dfa77',
    }
    assert a07_scope['modified_paths'] == list(a07_inputs)
    assert a07_scope['previous_sha256'] == a07_inputs
    a07, = (case for case in gates['cases'] if case['parent_id'] == 'S4-A07')
    mapping = gates['implementation_plan']['test_mapping']['S4-A07']
    assert a07_scope['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_a07'
    assert a07_scope['portable_node'] == a07['planned_portable_node'] == mapping['portable_node']
    assert a07['physical_required'] is True and a07['execution_authorized'] is False
    assert a07['semantic_status'] == a07['original_obligation']['status'] == 'pending'
    native = a07['planned_native_nodes']
    assert len(native) == len({item['variant_id'] for item in native}) == 12
    assert [item['node_id'] for item in native] == mapping['native_nodes']
    assert all(item['outcome_status'] == 'unexecuted' for item in native)
    assert gates['execution_lock'] is None and gates['new_execution_authorized'] is False
    assert gates['native_execution_ready'] is gates['S4_3_acceptance'] is gates['stage4_acceptance'] is False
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
    integrity_scope = gates['source_scope']['later_offline_recovery_and_lookup_integrity']
    assert integrity_scope['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert integrity_scope['modified_paths'] == [
        'recon_cockpit_synthetic/authority.py',
        'recon_cockpit_synthetic/inspect.py',
        'tests/test_secure_synthetic_custody_authority.py',
        'tests/test_secure_synthetic_public_copy_inspect.py',
        'docs/stage4-synthetic-custody-gates.json',
        'tests/test_secure_engagement_live_preservation.py',
    ]
    assert integrity_scope['new_paths'] == []
    assert integrity_scope['implementation_authorized_for_this_slice_only'] is True
    assert integrity_scope['native_execution_and_acceptance_unchanged'] is True
    assert integrity_scope['previous_sha256'] == {
        'recon_cockpit_synthetic/authority.py': '3b13580ef594af0c75b94e1b5b95d20d4ff5bacf2fcf4acb7245764dd6cf3498',
        'recon_cockpit_synthetic/inspect.py': 'f3901817604ffda59a0148e1a807a83fa7ad66fc95f4de2b327f746018c6029f',
        'tests/test_secure_synthetic_custody_authority.py': '61ae30194884fe5406f0f239142502e187a3e0baf5a3a70bb658ac8ad0dc5730',
        'tests/test_secure_synthetic_public_copy_inspect.py': '515a17894bc0f34bda5242c7486daf346df0625456a9767f13266b221c3cc1af',
        'docs/stage4-synthetic-custody-gates.json': '96307238c9aac040005aefa40e39db091e8cf9ad39453586504aeb8621a95f3e',
        'tests/test_secure_engagement_live_preservation.py': '8a4b2c8e93be8f3e0ee255ad9a5dc89f678845cec8b1695f32b6eb5793729ebc',
    }
    s43_authority_files = {
        'recon_cockpit_synthetic/authority.py': 'e0ceb60f6039e0ff562e7712e4c825d3c4495a00454b2482902bba5bbccdccdc',
        'tests/test_secure_synthetic_custody_authority.py': '1861730cb4c38518b3509f7bc6ba90d611609c18af565b268480a18894a3c848',
    }
    s43_authority_imports = {
        'recon_cockpit_synthetic/authority.py': {
            'fcntl', 'hashlib', 'json', 'os', 'recon_cockpit_synthetic', 'sqlite3', 'stat', 'uuid',
        },
        'tests/test_secure_synthetic_custody_authority.py': {
            'hashlib', 'json', 'os', 'pathlib', 'pytest', 'recon_cockpit_synthetic',
            'shutil', 'sqlite3', 'stat', 'subprocess', 'sys', 'threading', 'uuid',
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
        'tests/test_secure_synthetic_custody_source.py': '069c5cdd63cfb35d289611afec9556b43080e68e30d14a5cb8a4df3d6f25253c',
    }
    labels = gates['source_scope']['later_k07_public_test_labels']
    assert labels['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert labels['implementation_authorized_for_this_slice_only'] is True
    assert labels['native_execution_and_acceptance_unchanged'] is True
    assert labels['new_paths'] == []
    label_inputs = {
        'tests/test_secure_synthetic_custody_source.py': '69bb4f7ab80c3e0fb39b2eab3d276ad4ff41affd7b2d1ac61c423208de549127',
        'docs/stage4-synthetic-custody-gates.json': 'a242ea6d9296b0721c7b0d818003a43e2c72ca783bf996f5102eae7f9645bd6b',
        'tests/test_secure_engagement_live_preservation.py': '5f43f5e587744d3572f10f5acda1c39c69788a9aa1489a4a37e0f53669c5aa2d',
    }
    assert labels['modified_paths'] == list(label_inputs)
    assert labels['previous_sha256'] == label_inputs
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
        'recon_cockpit_synthetic/evidence.py': '53cce47f7ed3c8cbe639d073c34b36aba3035d0e5508ee251a2ddd571aff99e5',
        'recon_cockpit_synthetic/inspect.py': 'ca6c06dc2d32fb9cfe3747dccddac78e25a83b3062d53b11446d39dd6a918e75',
        'tests/test_secure_synthetic_custody_archive.py': '4ae39eaf152dcdefdfaacd0d2b21788a077415fb5f73af72af954987f52653e7',
    }
    s43_archive_imports = {
        'recon_cockpit_synthetic/evidence.py': {
            'dataclasses', 'hashlib', 'os', 're', 'recon_cockpit_synthetic.codec',
            'recon_cockpit_synthetic.contract', 'stat',
        },
        'recon_cockpit_synthetic/inspect.py': {
            'dataclasses', 'hashlib', 'os', 'recon_cockpit_synthetic.codec',
            'recon_cockpit_synthetic.contract', 'recon_cockpit_synthetic.evidence',
            'stat', 'sys', 'time',
        },
        'tests/test_secure_synthetic_custody_archive.py': {
            'base64', 'hashlib', 'json', 'os', 'pytest', 'recon_cockpit_synthetic', 'sys',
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
        'tests/test_secure_synthetic_public_copy_inspect.py': 'df42d6f3d37eee2fd9b0001c50c60b79eaab23cfe585e5e10af2e87ebe03ba2b',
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
            'base64', 'hashlib', 'json', 'os', 'pytest', 'recon_cockpit_synthetic',
            'contextlib', 'runpy', 'select',
            'shutil', 'stat', 'subprocess', 'sys',
        }, name
    copy_bindings = gates['source_scope']['later_offline_copy_lease_bindings']
    assert copy_bindings['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert copy_bindings['implementation_authorized_for_this_slice_only'] is True
    assert copy_bindings['native_execution_and_acceptance_unchanged'] is True
    assert copy_bindings['new_paths'] == []
    binding_inputs = {
        'recon_cockpit_synthetic/inspect.py': '628b810c0481436f93808f28dfb349c980b4d40b7d90204d58d5be628cc0c767',
        'tests/test_secure_synthetic_public_copy_inspect.py': '5540f13c8a5435b7582cfa502d873796e4df0469ff3761daa36559f0255b81c1',
        'docs/stage4-synthetic-custody-gates.json': 'f214af694d0fa85241e78acde02e90ba5d12ba7060a1cbd36a08d85c2dad0c01',
        'tests/test_secure_engagement_live_preservation.py': '7907329a66828b919297ba73c9756e59094ac9e7492deeaafaf7b1ce762e24cd',
    }
    assert copy_bindings['modified_paths'] == list(binding_inputs)
    assert copy_bindings['previous_sha256'] == binding_inputs
    cold_length = gates['source_scope']['later_offline_cold_store_length']
    assert cold_length['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert cold_length['implementation_authorized_for_this_slice_only'] is True
    assert cold_length['native_execution_and_acceptance_unchanged'] is True
    assert cold_length['new_paths'] == []
    cold_inputs = {
        'recon_cockpit_synthetic/authority.py': '07f5ae0bfe35f21255f373217c7131e4725356a64af88306e7937f079c508299',
        'tests/test_secure_synthetic_custody_authority.py': '2ec1144a4630ebdfb58ae811df9dcd172c064dcae56e1b9d12e5614cebb3e9b6',
        'docs/stage4-synthetic-custody-gates.json': '858b2a2ee276cacb796292046fd591bc53cfa7dc94b7a314ff68982497c528a3',
        'tests/test_secure_engagement_live_preservation.py': 'cbaf8952b12f262ed5bc591544cea5026606f0af77e56397b87371694acf4f5d',
    }
    assert cold_length['modified_paths'] == list(cold_inputs)
    assert cold_length['previous_sha256'] == cold_inputs
    hot_journal = gates['source_scope']['later_offline_hot_journal_refusal']
    assert hot_journal['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert hot_journal['implementation_authorized_for_this_slice_only'] is True
    assert hot_journal['native_execution_and_acceptance_unchanged'] is True
    assert hot_journal['new_paths'] == []
    journal_inputs = {
        'tests/test_secure_synthetic_custody_authority.py': '2b9fc71e3eaf14efc99d8f8ce40c276fbdeeec88b249d9177819c37ef64df2ba',
        'docs/stage4-synthetic-custody-gates.json': '4b0dc2cbdb4eecb47151aeaa793ba467df4efa69aed2ccea4114d5df22ac5864',
        'tests/test_secure_engagement_live_preservation.py': '29730814184c8ed4e412193bacb5285570df08b1c60f17e9e5e38f827ec6b99a',
    }
    assert hot_journal['modified_paths'] == list(journal_inputs)
    assert hot_journal['previous_sha256'] == journal_inputs
    active_history = gates['source_scope']['later_offline_active_lease_history']
    assert active_history['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert active_history['implementation_authorized_for_this_slice_only'] is True
    assert active_history['native_execution_and_acceptance_unchanged'] is True
    assert active_history['new_paths'] == []
    history_inputs = {
        'recon_cockpit_synthetic/authority.py': 'ba2185d1010ac395c4d3ab6deb2819adba8330dd8f3f5e864392c0cdfa77f07e',
        'tests/test_secure_synthetic_custody_authority.py': '6cb63905eb12cf331a92c4a2c5f01eaef2b4046d2ae4bc10e5d6911280312fa4',
        'docs/stage4-synthetic-custody-gates.json': 'b9b16bbf6783218e7fabc0caf0551ce4a393c21948aed4f52a12ed6be3b1de63',
        'tests/test_secure_engagement_live_preservation.py': '8151de72b9c2779389aa64cd12537148f81d56a64742f92bde8e966a42f6a2f0',
    }
    assert active_history['modified_paths'] == list(history_inputs)
    assert active_history['previous_sha256'] == history_inputs
    private_guard = gates['source_scope']['later_offline_private_result_guard']
    assert private_guard['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert private_guard['implementation_authorized_for_this_slice_only'] is True
    assert private_guard['native_execution_and_acceptance_unchanged'] is True
    assert private_guard['new_paths'] == ['recon_cockpit_synthetic/guard.py']
    guard_inputs = {
        'tests/test_secure_synthetic_custody_contract.py': '6b38cdb9f03d00cfc901ba6600f7b4c5084347dc5bc14246381979f112d18660',
        'docs/stage4-synthetic-custody-gates.json': '287a787b62a99bfc0894d6e8f3b412c804996515a5ec85da62641504ab48e9b1',
        'tests/test_secure_engagement_live_preservation.py': '021263ca5826cfefb77f849af115f829a387efcc25c4be2b2647f2548422a6b0',
    }
    assert private_guard['modified_paths'] == list(guard_inputs)
    assert private_guard['previous_sha256'] == guard_inputs
    guard_parents = ('S4-A01', 'S4-A02', 'S4-A03', 'S4-A04', 'S4-A05', 'S4-K05')
    assert set(private_guard['portable_nodes']) == set(guard_parents)
    for parent in guard_parents:
        case, = (row for row in gates['cases'] if row['parent_id'] == parent)
        mapping = gates['implementation_plan']['test_mapping'][parent]
        node = 'tests/test_secure_synthetic_custody_contract.py::test_s43_' + parent[3:].lower()
        assert private_guard['portable_nodes'][parent] == case['planned_portable_node'] == node
        assert mapping['portable_node'] == node
        assert case['physical_required'] is True and case['execution_authorized'] is False
        assert case['semantic_status'] == case['original_obligation']['status'] == 'pending'
        assert case['original_obligation']['gate_ids'] == ['S4-G2', 'S4-G3']
        assert [r['node_id'] for r in case['planned_native_nodes']] == mapping['native_nodes']
        assert all(r['outcome_status'] == 'unexecuted' for r in case['planned_native_nodes'])
    denial = gates['source_scope']['later_k07_offline_source_denial']
    assert denial['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert denial['implementation_authorized_for_this_slice_only'] is True
    assert denial['native_execution_and_acceptance_unchanged'] is True
    assert denial['new_paths'] == []
    denial_inputs = {
        'recon_cockpit_synthetic/codec.py': 'b5ad1fac427712972eb964fac55da83857449309f7f7bea75e8a408b2348effe',
        'tests/test_secure_synthetic_custody_contract.py': 'ba0b8502d03078a5ad29c08f6bf761a9ac0908f4d79df472a31ec64b4f12fbe0',
        'tests/test_secure_synthetic_custody_source.py': 'cdf5336862ec9667fe1d60127efc578cd9ae9956eb05b08cef1816e82e6335c4',
        'docs/stage4-synthetic-custody-gates.json': '745668c36288157bbacb29b16ff74ccee6c4eb4d161d36190c2f5b34b821881c',
        'tests/test_secure_engagement_live_preservation.py': '8c9c5d3e3a3112bd044c2fbe7add36b8a292c261286fc1fce3bff8887a75080a',
    }
    assert denial['modified_paths'] == list(denial_inputs)
    assert denial['previous_sha256'] == denial_inputs
    k07, = (case for case in gates['cases'] if case['parent_id'] == 'S4-K07')
    k07_mapping = gates['implementation_plan']['test_mapping']['S4-K07']
    assert denial['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_k07'
    assert denial['portable_node'] == k07['planned_portable_node'] == k07_mapping['portable_node']
    assert k07['physical_required'] is True and k07['execution_authorized'] is False
    assert k07['semantic_status'] == k07['original_obligation']['status'] == 'pending'
    assert k07['original_obligation']['gate_ids'] == ['S4-G2', 'S4-G3']
    required = k07['planned_native_nodes']
    assert [row['variant_id'] for row in required] == [
        'unlisted_value', 'arbitrary_path', 'environment_name', 'legacy_case_path', 'mode_switch',
    ]
    assert [row['node_id'] for row in required] == k07_mapping['native_nodes']
    assert all(row['outcome_status'] == 'unexecuted' for row in required)
    archive_close = gates['source_scope']['later_k07_archive_close_integrity']
    assert archive_close['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert archive_close['implementation_authorized_for_this_slice_only'] is True
    assert archive_close['native_execution_and_acceptance_unchanged'] is True
    assert archive_close['new_paths'] == []
    archive_close_inputs = {
        'recon_cockpit_synthetic/evidence.py': 'e8a4d7365c057d3090157f54a3335cf531ee11676966f99d009a76317dc2708f',
        'recon_cockpit_synthetic/driver.py': '351c4555bae008a1be695c71b1d252b258600c234d0f2bbee8fb271a4137e357',
        'tests/test_secure_synthetic_custody_archive.py': '6e6bfee589be28d41eecac212cf36a14a57fa65ad418c37cbad2eaae0030c5d2',
        'tests/test_secure_synthetic_custody_runtime.py': '9306462fc39ca9134135e7c2e3de3083d2614bde5ecf8971de9797c47fb06389',
        'docs/stage4-synthetic-custody-gates.json': '8c62d2f51b1ff961c94e0f51df0473e51f3200f73602903f5505288287fde08c',
        'tests/test_secure_engagement_live_preservation.py': '6d3723ba6cce5063dc72f613f8016ed1c2fbe303430bede5e56d7ef3eb99d502',
    }
    assert archive_close['modified_paths'] == list(archive_close_inputs)
    assert archive_close['previous_sha256'] == archive_close_inputs
    contention = gates['source_scope']['later_offline_final_allowance_contention']
    assert contention['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert contention['implementation_authorized_for_this_slice_only'] is True
    assert contention['native_execution_and_acceptance_unchanged'] is True
    assert contention['new_paths'] == []
    contention_inputs = {
        'tests/test_secure_synthetic_custody_authority.py': '5ffbee2dcd3b299dc446064acb8e4ef2f3436181bd3f4e6bddf90bb677db9f94',
        'tests/test_secure_synthetic_custody_contract.py': 'e349f839bd1fc61adc01be4b02e06d04be8591f4bcd557b9e6f94ea6a29b0878',
        'docs/stage4-synthetic-custody-gates.json': '4ace01424c8e3d242457450b3a3d6fde1b3af23874103c4214421caa61362ebc',
        'tests/test_secure_engagement_live_preservation.py': 'fc431aea573a146054a15c35fbcf6f65458ef85b363ecec9cf317c02387564b3',
    }
    assert contention['modified_paths'] == list(contention_inputs)
    assert contention['previous_sha256'] == contention_inputs
    auth01, = (case for case in gates['affected_authority_cases'] if case['id'] == 'S43-AUTH01')
    continuity = gates['auth01_owner_continuity_contract']
    assert contention['portable_node'] == (
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[distinct_actions_final_allowance]')
    assert contention['portable_node'] == auth01['planned_portable_node'] == continuity['portable_node']
    assert contention['portable_node'] == gates['implementation_plan']['test_mapping']['S43-AUTH01']['portable_node']
    assert auth01['semantic_status'] == 'pending' and auth01['physical_required'] is True
    assert auth01['execution_authorized'] is False and auth01['canonical_obligation'] is False
    assert continuity['implementation_authorized'] is False and continuity['execution_authorized'] is False
    assert continuity['acceptance'] is False
    profile = gates['source_scope']['later_offline_operation_profile_digest']
    assert profile['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert profile['implementation_authorized_for_this_slice_only'] is True
    assert profile['native_execution_and_acceptance_unchanged'] is True
    assert profile['new_paths'] == []
    profile_inputs = {
        'tests/test_secure_synthetic_custody_contract.py': '40aa9cf214e2564af6ec1d0a080610e5bfc76beea69863c8df9c2f2c37b64123',
        'docs/stage4-synthetic-custody-gates.json': '9fc72db1a845e6a090b280b712a23733d74b6f84080f97dac8a4f87405e8e1b4',
        'tests/test_secure_engagement_live_preservation.py': '838088563ef1037ee43919165f08d9ab51f86dfeb27c4c4b61b06c5fe2aa1073',
    }
    assert profile['modified_paths'] == list(profile_inputs)
    assert profile['previous_sha256'] == profile_inputs
    a06, = (case for case in gates['cases'] if case['parent_id'] == 'S4-A06')
    assert a06['semantic_status'] == 'pending' and a06['execution_authorized'] is False
    assert a06['planned_portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_a06'
    management_revision = gates['source_scope']['later_offline_management_revision']
    assert management_revision['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert management_revision['implementation_authorized_for_this_slice_only'] is True
    assert management_revision['native_execution_and_acceptance_unchanged'] is True
    assert management_revision['new_paths'] == []
    assert management_revision['portable_node'] == (
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[concurrent_generation_writers]')
    management_inputs = {
        'recon_cockpit_synthetic/authority.py': '08bd815831f855ea7bf06d53f81854588e3dffb51329886cde5e5c5698954c53',
        'tests/test_secure_synthetic_custody_authority.py': 'a20890effb9b2ef8419288af62747a7a134d25fee26d325944f077d51d9738d5',
        'tests/test_secure_synthetic_custody_contract.py': '974882af3c5a3fcb2bf5b6d49a5d4ded056fea0256e3f6aa9892c921eba0c1e9',
        'docs/stage4-synthetic-custody-gates.json': 'd8bb9ba78b3a569766b2eb7e07b827d317bb5c4983c2c8525600110f66a0e6b3',
        'tests/test_secure_engagement_live_preservation.py': '8948480d2da298f25af9480f1ca6ca1c9ab183baaa1c3c34d498c16f83f28de7',
    }
    assert management_revision['modified_paths'] == list(management_inputs)
    assert management_revision['previous_sha256'] == management_inputs
    cleanup_links = gates['source_scope']['later_offline_cleanup_evidence_links']
    assert cleanup_links['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert cleanup_links['implementation_authorized_for_this_slice_only'] is True
    assert cleanup_links['native_execution_and_acceptance_unchanged'] is True
    assert cleanup_links['new_paths'] == []
    cleanup_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'fd9ed17d27f2a2a8676dda35f7816b3816db699b43e64829833e0cf32e604645',
        'tests/test_secure_synthetic_public_copy_inspect.py': '8813c54ed867b013eb219ca2216e7694719918309061d8ed60676476046707df',
        'docs/stage4-synthetic-custody-gates.json': 'e4ef6a0bb20b5ecd684e2f368461f90c970bb4d5488641c143906880b822306d',
        'tests/test_secure_engagement_live_preservation.py': 'fed19fda600cbbf345aed2c1275b62a1a351e775ea3a56babb4b800560dd7ad9',
    }
    assert cleanup_links['modified_paths'] == list(cleanup_inputs)
    assert cleanup_links['previous_sha256'] == cleanup_inputs
    worker_links = gates['source_scope']['later_offline_worker_evidence_links']
    assert worker_links['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert worker_links['implementation_authorized_for_this_slice_only'] is True
    assert worker_links['native_execution_and_acceptance_unchanged'] is True
    assert worker_links['new_paths'] == []
    worker_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'de2f9431a956577c71348fdd8a647ebe41e6a6f52b3623a5b36926b174fc5dba',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'ad7ed3dcb31c4d7c179154baf05422f96c17c946126726fc70bb214f9ababc59',
        'docs/stage4-synthetic-custody-gates.json': '49ae3bd5aeac13c2e65bc1d42e2f97d1711150201398c74748c884799cac124e',
        'tests/test_secure_engagement_live_preservation.py': 'e3d81371f71602ae1ce918b9f1935038c21955e1e7e9a56dd9d7fad92f738811',
    }
    assert worker_links['modified_paths'] == list(worker_inputs)
    assert worker_links['previous_sha256'] == worker_inputs
    result_links = gates['source_scope']['later_offline_guard_evidence_links']
    assert result_links['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert result_links['implementation_authorized_for_this_slice_only'] is True
    assert result_links['native_execution_and_acceptance_unchanged'] is True
    assert result_links['new_paths'] == []
    result_inputs = {
        'recon_cockpit_synthetic/inspect.py': '491d9b0b7a32405f1b5276dd8c46d9d2005ea7cb3b4c358e7defb292c1cbf9fd',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'f6992c9bc6463bb75408a80414469b2703f3e4a7fb4d4f634b3e5041d070dfd8',
        'docs/stage4-synthetic-custody-gates.json': 'e1c97e779a03f452f102f1f445b06afe696fec88466c08f83295ce22e2d45912',
        'tests/test_secure_engagement_live_preservation.py': 'ccd58334d3ce86a8a8518b504334200e0dc068970ee4ece1a34f32b699148f4d',
    }
    assert result_links['modified_paths'] == list(result_inputs)
    assert result_links['previous_sha256'] == result_inputs
    review_links = gates['source_scope']['later_offline_review_evidence_links']
    assert review_links['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert review_links['implementation_authorized_for_this_slice_only'] is True
    assert review_links['native_execution_and_acceptance_unchanged'] is True
    assert review_links['new_paths'] == []
    review_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'da2173bd80267b53910a57bca0acd28da7259242806fcf0f950d78f8488102c0',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'cc2fa8c75946aee0bd9197c37b5a30690d99c9ceb51c5563420e5aff19e2d8e8',
        'docs/stage4-synthetic-custody-gates.json': 'b4ee4d98a97f9e773d119f59c04df67b545c75230d92f2bc5b0703f175461eee',
        'tests/test_secure_engagement_live_preservation.py': '7577e8c7eb4b1ec90a0461e730c39b1a1a3c76c0feb0122c35c3fff6fe33c729',
    }
    assert review_links['modified_paths'] == list(review_inputs)
    assert review_links['previous_sha256'] == review_inputs
    crosslinks = gates['source_scope']['later_v03_offline_copy_matrix']
    assert crosslinks['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert crosslinks['implementation_authorized_for_this_slice_only'] is True
    assert crosslinks['native_execution_and_acceptance_unchanged'] is True
    assert crosslinks['new_paths'] == []
    crosslink_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'fee31eaa0d9eb374ace3096540b115c4d1df5083340d20dece347e721278e9ce',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'f1d6ef6c76657ea8f87bdc9ca8697dd476dfbb92944479394a9417bac18cc044',
        'tests/test_secure_synthetic_custody_contract.py': '95aa79ef163cd77a081c444147dba12ed5bf4364139d4739b3a8a0e54baec221',
        'docs/stage4-synthetic-custody-gates.json': 'f0b1dd5087a5da6ca4b0caa0e5d403fa962c7c5f2f40c2e77b32ce8b2627f43b',
        'tests/test_secure_engagement_live_preservation.py': '9693e9c7f798e4b5472b66dfb33181cd272d01d70241d9cb7665a2cf04ffa402',
    }
    assert crosslinks['modified_paths'] == list(crosslink_inputs)
    assert crosslinks['previous_sha256'] == crosslink_inputs
    v03, = (case for case in gates['cases'] if case['parent_id'] == 'S4-V03')
    assert crosslinks['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_v03'
    assert crosslinks['portable_node'] == v03['planned_portable_node']
    assert crosslinks['portable_node'] == gates['implementation_plan']['test_mapping']['S4-V03']['portable_node']
    assert v03['planned_native_nodes'] == [] and v03['execution_authorized'] is False
    assert v03['semantic_status'] == v03['original_obligation']['status'] == 'pending'
    assert v03['original_obligation']['gate_ids'] == ['S4-G2', 'S4-G4']
    assert gates['replay_mutations']['S4-V03'] == [
        'engagement', 'revision', 'action', 'lease', 'result', 'generation',
        'reservation', 'completion_order', 'release_order', 'runtime_identity',
        'owner_identity', 'duplicate_operation',
    ]
    matrix = gates['source_scope']['later_v04_offline_copy_matrix']
    assert matrix['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert matrix['implementation_authorized_for_this_slice_only'] is True
    assert matrix['native_execution_and_acceptance_unchanged'] is True
    assert matrix['new_paths'] == []
    matrix_inputs = {
        'tests/test_secure_synthetic_custody_contract.py': 'f861f28051e6a417e66065ee667776d6d2f502e089297dac2547068a7289178e',
        'tests/test_secure_synthetic_public_copy_inspect.py': '2cba55dc7dc2f82ff0f5e1bdf5b5fcfe655d400a2fadb0da5d601235fcf0b35f',
        'docs/stage4-synthetic-custody-gates.json': 'c3828490b927b6a9a3cba5147a0c6cb8c32b7f43b3f6f2ffdd88cfb117d42de8',
        'tests/test_secure_engagement_live_preservation.py': '6e54849577233fa8f83e206a984ca42aff1e44f7bbcf6a9179d5f6d2aa6f2a0a',
    }
    assert matrix['modified_paths'] == list(matrix_inputs)
    assert matrix['previous_sha256'] == matrix_inputs
    v04, = (case for case in gates['cases'] if case['parent_id'] == 'S4-V04')
    assert matrix['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_v04'
    assert matrix['portable_node'] == v04['planned_portable_node']
    assert matrix['portable_node'] == gates['implementation_plan']['test_mapping']['S4-V04']['portable_node']
    assert v04['planned_native_nodes'] == [] and v04['execution_authorized'] is False
    assert v04['semantic_status'] == v04['original_obligation']['status'] == 'pending'
    assert v04['original_obligation']['gate_ids'] == ['S4-G2', 'S4-G4']
    assert gates['replay_mutations']['S4-V04'] == [
        'symlink_root', 'symlink_member', 'oversized_member', 'member_replaced',
        'member_changes_during_read', 'unknown_secret_field', 'secret_error_string',
        'unexpected_member', 'missing_member',
    ]
    cleanup = gates['source_scope']['later_offline_copy_probe_cleanup']
    assert cleanup['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert cleanup['implementation_authorized_for_this_slice_only'] is True
    assert cleanup['native_execution_and_acceptance_unchanged'] is True
    assert cleanup['new_paths'] == []
    cleanup_inputs = {
        'recon_cockpit_synthetic/inspect.py': '209db8b0bfec17169a6b192a7842c5d461998cfaa2f5874485d860d41d10ea7c',
        'tests/test_secure_synthetic_public_copy_inspect.py': '83ad8524bd5e5eada8a4ad5421a82411e0e654b4823bd909bfd36a27421c987e',
        'docs/stage4-synthetic-custody-gates.json': 'b51a287877f600a848bb0d4ad82601bbaf841b8e4d231f5e305c2bd84f438134',
        'tests/test_secure_engagement_live_preservation.py': 'f9d9362f4a726fe8a2f029d4092d3aae6daeb0bd90a6143018a1bff7c17a4b3b',
    }
    assert cleanup['modified_paths'] == list(cleanup_inputs)
    assert cleanup['previous_sha256'] == cleanup_inputs
    pairs = gates['source_scope']['later_v02_reader_inventory_claims']
    assert pairs['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert pairs['implementation_authorized_for_this_slice_only'] is True
    assert pairs['native_execution_and_acceptance_unchanged'] is True
    assert pairs['new_paths'] == []
    pair_inputs = {
        'recon_cockpit_synthetic/inspect.py': '370566872ea9425d729cadbf53a47a5c31104da758ce43f10ceb2a4eed5285bc',
        'tests/test_secure_synthetic_custody_contract.py': 'efed1d0ac47bc88e63a9cbaf028b2c835d660d231a3de043f4e0f35f3e8a27aa',
        'docs/stage4-synthetic-custody-gates.json': '4c6b38be2cf4886ec84d3a777135defa464a2eb1b4a60971234189caf7a90729',
        'tests/test_secure_engagement_live_preservation.py': '1d376046bc554e65c5bb33d3065b9148caffe6273c4313a14e373b06f36b68eb',
    }
    assert pairs['modified_paths'] == list(pair_inputs)
    assert pairs['previous_sha256'] == pair_inputs
    v02, = (case for case in gates['cases'] if case['parent_id'] == 'S4-V02')
    assert pairs['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_v02'
    assert pairs['portable_node'] == v02['planned_portable_node']
    assert pairs['portable_node'] == gates['implementation_plan']['test_mapping']['S4-V02']['portable_node']
    assert v02['planned_native_nodes'] == [] and v02['execution_authorized'] is False
    assert v02['semantic_status'] == v02['original_obligation']['status'] == 'pending'
    assert v02['original_obligation']['gate_ids'] == ['S4-G2', 'S4-G4']
    aggregate = gates['source_scope']['later_v02_profile_consistency']
    assert aggregate['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert aggregate['implementation_authorized_for_this_slice_only'] is True
    assert aggregate['native_execution_and_acceptance_unchanged'] is True
    assert aggregate['new_paths'] == []
    aggregate_inputs = {
        'recon_cockpit_synthetic/inspect.py': '4161b9a57a177c1b82d2f4f0b300197d981962b03f5535b57bb3c86e6be75564',
        'tests/test_secure_synthetic_custody_contract.py': '4179dd2277405faca7f588aa7d3ddffe5775b68a0c134f4024cd64dca8609fe0',
        'docs/stage4-synthetic-custody-gates.json': '35807fdfe222a4416777221e1c1c83bee68590df0b11f4558aaab5108070aab1',
        'tests/test_secure_engagement_live_preservation.py': 'a55f3d80ba34bf298be0d1a6da31b7b6d11adba04f087c2bcd1e25ec7d8c0876',
    }
    assert aggregate['modified_paths'] == list(aggregate_inputs)
    assert aggregate['previous_sha256'] == aggregate_inputs
    copy_limits = gates['source_scope']['later_offline_copy_profile_limits']
    assert copy_limits['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert copy_limits['implementation_authorized_for_this_slice_only'] is True
    assert copy_limits['native_execution_and_acceptance_unchanged'] is True
    assert copy_limits['new_paths'] == []
    copy_limit_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'f9f5977cc5098aadee24b5f7bafe9f44ee2b52eaf44f98da263669945a7f6212',
        'tests/test_secure_synthetic_public_copy_inspect.py': '26eb3cbf92feac4f0020d5e2b7c6cf65ae51c19bd210f6c9b838e73f2deb648d',
        'docs/stage4-synthetic-custody-gates.json': '772b333a72f3c7bf0827167242faf63a902c54f144ab38bcd9be3c11f418f61b',
        'tests/test_secure_engagement_live_preservation.py': '7888b078cc827fd81b69fb365a7dfb9d24bbc5379c1ed58961d970b4f8086043',
    }
    assert copy_limits['modified_paths'] == list(copy_limit_inputs)
    assert copy_limits['previous_sha256'] == copy_limit_inputs
    grammar_bounds = gates['source_scope']['later_offline_copy_grammar_bounds']
    assert grammar_bounds['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert grammar_bounds['implementation_authorized_for_this_slice_only'] is True
    assert grammar_bounds['native_execution_and_acceptance_unchanged'] is True
    assert grammar_bounds['new_paths'] == []
    grammar_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'bd2653dcd496307b701335c9265ce15190d42368bc5138fc117c43271aa97c7c',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'c65bb31b9b7748811cca996c1fe60af86ba1194b7bf8d6eacb0359edc9f108f9',
        'docs/stage4-synthetic-custody-gates.json': '27c7d56042a94c7ea9dc6abf6ba20476c0d31afd75cb2dc90d8c1741f27052fd',
        'tests/test_secure_engagement_live_preservation.py': 'cc51d3abb14fb07f0938d46e15767a16c82b19ae2eecce6c1379e510e1a7c31c',
    }
    assert grammar_bounds['modified_paths'] == list(grammar_inputs)
    assert grammar_bounds['previous_sha256'] == grammar_inputs
    terminal = gates['source_scope']['later_offline_terminal_and_lookup_links']
    assert terminal['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert terminal['implementation_authorized_for_this_slice_only'] is True
    assert terminal['native_execution_and_acceptance_unchanged'] is True
    assert terminal['new_paths'] == []
    terminal_inputs = {
        'recon_cockpit_synthetic/authority.py': '1abdf8ff1a70d854f79d4aa53e4f3d2388bd600b98dfadaf58c21440c1bacb88',
        'recon_cockpit_synthetic/inspect.py': 'd02a3b8608504a38e6d8238bac19e0c2278511bbe400ee5c9f027a0e38fb582f',
        'tests/test_secure_synthetic_custody_authority.py': '32a555fd8b550fad6998c77373bf7fe202d9a9a002839dfb8234d1fb50e5ebe3',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'faf7f847ffe081432c3f9dbc7648dc1c97fe09b2cb1603966b386f1626258988',
        'docs/stage4-synthetic-custody-gates.json': '97d096838e22829a3c93ab5a6c2c7636f26110cbc2ac2b3e061d7a86a5632b5b',
        'tests/test_secure_engagement_live_preservation.py': 'e6f6aa431e2f08908b15f9f4e8547547027b0687b15fbc9fc499715634d8d518',
    }
    assert terminal['modified_paths'] == list(terminal_inputs)
    assert terminal['previous_sha256'] == terminal_inputs
    screen = gates['source_scope']['later_public_copy_sentinel_screen']
    assert screen['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert screen['implementation_authorized_for_this_slice_only'] is True
    assert screen['native_execution_and_acceptance_unchanged'] is True
    assert screen['new_paths'] == []
    screen_inputs = {
        'recon_cockpit_synthetic/inspect.py': '099256d8e684c97968d9455130de57d6723e0c51738929cecc1ff7a415e38f0f',
        'tests/test_secure_synthetic_public_copy_inspect.py': '70eaee66a07b4a9753633e06db0ac08c5227eaaf8e8adc0d1cf6fe6bc8fa826a',
        'docs/stage4-synthetic-custody-gates.json': '26cb36dd9f4eaf595ac68d6891f4a5cee8b78dcb92c6777d85eaa561c00f2135',
        'tests/test_secure_engagement_live_preservation.py': '8e6d76062efad288c7cc89a390d4889dc24661bd98bf99371cd9a95b9edcd42d',
    }
    assert screen['modified_paths'] == list(screen_inputs)
    assert screen['previous_sha256'] == screen_inputs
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
        'recon_cockpit_synthetic/linux.py': '45c6af8857494dac12fea7f57b015cdc0c9386396a6bd69fff23d891659170d8',
        'recon_cockpit_synthetic/driver.py': 'f043d399c686604e1d53a1755593c5e74733fec6187d5964eaac80d1020eb1a0',
        'recon_cockpit_synthetic/broker.py': '3df2759529d8b10d2dfb396fe0dd828617fdcd64acb5077c5985a9e451ffe365',
        'tests/test_secure_synthetic_custody_runtime.py': 'a4341f7f8839514c1cd32684313e8a1d5c8d1d8417c4b4d992643151bc836ecc',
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
            'hashlib', 'inspect', 'os', 'pytest', 'recon_cockpit_synthetic', 'runpy', 'socket', 'struct',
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
    binding_sizes = gates['source_scope']['later_offline_v02_binding_sizes']
    assert binding_sizes['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert binding_sizes['implementation_authorized_for_this_slice_only'] is True
    assert binding_sizes['native_execution_and_acceptance_unchanged'] is True
    assert binding_sizes['new_paths'] == []
    assert binding_sizes['portable_nodes'] == []
    binding_size_inputs = {
        'recon_cockpit_synthetic/inspect.py': '0c66c1b94208998999c04585662a4ad0a00f48956e88f663e511a372093ae5f6',
        'tests/test_secure_synthetic_custody_contract.py': '4c7604d9f763c9acfc79e5842aa62bfa3d26d593f2ea76a0f7bfdd304a2a92eb',
        'docs/stage4-synthetic-custody-gates.json': 'baee109d5a434a9c2d2fb72ef2ded3c55ce9dbcab53d3ceceedf3afb911ee17a',
        'tests/test_secure_engagement_live_preservation.py': 'e04ea7da83f8962d7eeac237eb0bfc34b4990b68b42366fa9d576bd6badb8942',
    }
    assert binding_sizes['modified_paths'] == list(binding_size_inputs)
    assert binding_sizes['previous_sha256'] == binding_size_inputs
    archive_stability = gates['source_scope']['later_offline_k07_archive_stability']
    assert archive_stability['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert archive_stability['implementation_authorized_for_this_slice_only'] is True
    assert archive_stability['native_execution_and_acceptance_unchanged'] is True
    assert archive_stability['new_paths'] == []
    assert archive_stability['portable_nodes'] == []
    stability_inputs = {
        'recon_cockpit_synthetic/evidence.py': '8e5818d4687ee4c80aec00cdd3509a591342f6c6d9163365ee7cb6ca82c1bbe2',
        'recon_cockpit_synthetic/inspect.py': '27547e320d585a90bca6c2afb5651ec188548f2622cf462802dec69d496ebf0a',
        'tests/test_secure_synthetic_custody_archive.py': '12e50e9507c0162b6c59480176e4c4ca38384b64e81b03fbdcfd80a7ed87cf9c',
        'docs/stage4-synthetic-custody-gates.json': '17b2799e4f219c71dd275d0d9f9ab6259371c4d8a7fad23d75e6299693ab059a',
        'tests/test_secure_engagement_live_preservation.py': 'b7041f5ec65242ba20c216a432f156c3ba5a5311b0acad199da6d406b367c439',
    }
    assert archive_stability['modified_paths'] == list(stability_inputs)
    assert archive_stability['previous_sha256'] == stability_inputs
    member_claims = gates['source_scope']['later_offline_v02_member_claims']
    assert member_claims['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert member_claims['implementation_authorized_for_this_slice_only'] is True
    assert member_claims['native_execution_and_acceptance_unchanged'] is True
    assert member_claims['new_paths'] == []
    assert member_claims['portable_nodes'] == []
    member_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'dfb1dc0c26a637e8368fb610446cb57f37b5b3511336560b3d0a804b2adbc90e',
        'tests/test_secure_synthetic_custody_contract.py': 'd6ff10cdac62365d23a1f5954b6398d46e58bc18d970fbf07fcbfb3e930f8230',
        'docs/stage4-synthetic-custody-gates.json': '4a52d2ee57137e287c9380c5549d3e4c592ce95d619a8caf513dafbbec3bba53',
        'tests/test_secure_engagement_live_preservation.py': '72fca28eded715445838c96c37225109b7541d3a071131d1a098839c4603a95b',
    }
    assert member_claims['modified_paths'] == list(member_inputs)
    assert member_claims['previous_sha256'] == member_inputs
    bindings = gates['source_scope']['later_offline_k02_binding']
    assert bindings['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert bindings['implementation_authorized_for_this_slice_only'] is True
    assert bindings['native_execution_and_acceptance_unchanged'] is True
    assert bindings['new_paths'] == []
    assert bindings['portable_nodes'] == []
    binding_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'e63fb6fcdf274528177c200432d882473a7a067d49b1c40b3b382270faca7e03',
        'tests/test_secure_synthetic_public_copy_inspect.py': '5b22c7e13b0c86b6f143ea071bb10bc3b6e0a7cd516866a69b69c3fd4bc7e856',
        'docs/stage4-synthetic-custody-gates.json': '7720f8d1f1ac59f888dae8cf8877eb2ad05d1978b0e6707cc2f71d21b031765d',
        'tests/test_secure_engagement_live_preservation.py': '155381e77cd5ec9871d4fec510961c5766b28537ab2e647a0f70810545d71475',
    }
    assert bindings['modified_paths'] == list(binding_inputs)
    assert bindings['previous_sha256'] == binding_inputs
    portability = gates['source_scope']['later_offline_p02_portability']
    assert portability['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert portability['implementation_authorized_for_this_slice_only'] is True
    assert portability['native_execution_and_acceptance_unchanged'] is True
    assert portability['new_paths'] == []
    assert portability['portable_nodes'] == []
    portability_inputs = {
        'tests/test_secure_synthetic_custody_runtime.py': '2bdbcbb638164f01cedbd60d5890528f4719d535439d02e80f030400967dc205',
        'docs/stage4-synthetic-custody-gates.json': '266f31a011209e646cd58424de74dfd93924ccd397da73a0086aeaef197ebd03',
        'tests/test_secure_engagement_live_preservation.py': '36d7253d78997340c29930debc538715fbc9a705773f3792c26e87bc5ad7a07a',
    }
    assert portability['modified_paths'] == list(portability_inputs)
    assert portability['previous_sha256'] == portability_inputs
    policy_history = gates['source_scope']['later_offline_k03_history']
    assert policy_history['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert policy_history['implementation_authorized_for_this_slice_only'] is True
    assert policy_history['native_execution_and_acceptance_unchanged'] is True
    assert policy_history['new_paths'] == []
    assert policy_history['portable_nodes'] == []
    history_inputs = {
        'recon_cockpit_synthetic/inspect.py': '7fb647d2741edad877a075a7580d83f7b11589ff91e08ab25f6daf1e97875978',
        'tests/test_secure_synthetic_public_copy_inspect.py': '55695e77fbe117da33295df37202c3b312296d0729f8878c57b5cc376ffdb5c8',
        'docs/stage4-synthetic-custody-gates.json': '88e3db525f0dcf64aaf38f67eb5b5793d24aaa67fc3ce44389f9dc590d96e253',
        'tests/test_secure_engagement_live_preservation.py': '20d0ba33386418d404ebfeaa6db32f6f8ba4507c30e02fc650995705fc8a7609',
    }
    assert policy_history['modified_paths'] == list(history_inputs)
    assert policy_history['previous_sha256'] == history_inputs
    public_trust = gates['source_scope']['later_offline_a06_public_trust']
    assert public_trust['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert public_trust['implementation_authorized_for_this_slice_only'] is True
    assert public_trust['native_execution_and_acceptance_unchanged'] is True
    assert public_trust['new_paths'] == []
    assert public_trust['portable_nodes'] == []
    trust_inputs = {
        'recon_cockpit_synthetic/inspect.py': '2f61ba1ef5982d93438f2f6527b9cfe831d76ca47981278274919d72ac7975a7',
        'tests/test_secure_synthetic_public_copy_inspect.py': '0bbf0bed3fd976f13920954d275accb506cc8a71a825720238a3c77f75aeeb03',
        'docs/stage4-synthetic-custody-gates.json': '1ce1082fa35f7189e8fc56b03722fc2a9b58ce42c887ed58911ba16b328a7e84',
        'tests/test_secure_engagement_live_preservation.py': '07b5fa9f6fb4983fb901b1ac1593034fa706bc2ff230a6ca97041ab80fc7f3ec',
    }
    assert public_trust['modified_paths'] == list(trust_inputs)
    assert public_trust['previous_sha256'] == trust_inputs
    stops = gates['source_scope']['later_offline_a08_stops']
    assert stops['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert stops['implementation_authorized_for_this_slice_only'] is True
    assert stops['native_execution_and_acceptance_unchanged'] is True
    assert stops['new_paths'] == []
    assert stops['portable_nodes'] == []
    stops_inputs = {
        'recon_cockpit_synthetic/inspect.py': '8cbef6290acef2200905813203e1ab4a989da5d4fbd8b5ae4c4501b84d06fa62',
        'tests/test_secure_synthetic_public_copy_inspect.py': '468c00da0c05e8387942cc9c729fcb8de2ac1f193c2318e084ff9e56560daeac',
        'docs/stage4-synthetic-custody-gates.json': 'fcc986ba0357f1466f344436a2c42c56f8a253f5eb5963e98ac991c28ccb5a9a',
        'tests/test_secure_engagement_live_preservation.py': '834e0cb1f79ca7d488824962fb3c1a497e58e0d440d6aa31c0169d6333ca5d9e',
    }
    assert stops['modified_paths'] == list(stops_inputs)
    assert stops['previous_sha256'] == stops_inputs
    review_policy = gates['source_scope']['later_offline_k01_policy_review']
    assert review_policy['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert review_policy['implementation_authorized_for_this_slice_only'] is True
    assert review_policy['native_execution_and_acceptance_unchanged'] is True
    assert review_policy['new_paths'] == []
    assert review_policy['portable_nodes'] == [
        'tests/test_secure_synthetic_custody_contract.py::test_s43_k01',
    ]
    review_policy_inputs = {
        'recon_cockpit_synthetic/inspect.py': '8214444dda963040003756fdf43be7ee58b58de0f77749016363da4296b7c6ad',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'b56b66d9c00b7aab113490af6278643429d7c2b20803e1caf766fb36a6d299d9',
        'tests/test_secure_synthetic_custody_contract.py': 'f8ab713be693e45b0556248b244ec8f68d56eddb8b9059ded484f4b06d64ad0e',
        'docs/stage4-synthetic-custody-gates.json': 'b869e06cb73774c03b1518d24ccf5c1a3c4461a4c4eadbeaa3d6a85f4417de5e',
        'tests/test_secure_engagement_live_preservation.py': 'e29feb68b7fe994fd720ede3b670f519fd58beb130fd2050474a5b678e5b2367',
    }
    assert review_policy['modified_paths'] == list(review_policy_inputs)
    assert review_policy['previous_sha256'] == review_policy_inputs
    original_lookup = gates['source_scope']['later_offline_original_lookup']
    assert original_lookup['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert original_lookup['implementation_authorized_for_this_slice_only'] is True
    assert original_lookup['native_execution_and_acceptance_unchanged'] is True
    assert original_lookup['new_paths'] == []
    assert original_lookup['portable_nodes'] == []
    original_lookup_inputs = {
        'recon_cockpit_synthetic/inspect.py': '4d6b36ed2215ca3d1165b93e432da705ebe52921315e76e3f79e281026586fe0',
        'tests/test_secure_synthetic_public_copy_inspect.py': '4dd784dfe4563a0bbab289c4188509807c41e25be7b5b5023ce1108771cdc0b1',
        'tests/test_secure_synthetic_custody_authority.py': '513267bad90e9e546b38722ea06ffdfc4bc966f6333e19f5f6d3e64c7933b7d8',
        'docs/stage4-synthetic-custody-gates.json': '28f9a9a9a02c1510501478da42bce3f42fac56b8e20b776422cf14dd81ed6f24',
        'tests/test_secure_engagement_live_preservation.py': 'c9c1d14fe3d48fa4a90b800963a55aa15f158c560a42dbdb97d7c0444d68915b',
    }
    assert original_lookup['modified_paths'] == list(original_lookup_inputs)
    assert original_lookup['previous_sha256'] == original_lookup_inputs
    screen = gates['source_scope']['later_offline_k04_retained_screen']
    assert screen['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert screen['implementation_authorized_for_this_slice_only'] is True
    assert screen['native_execution_and_acceptance_unchanged'] is True
    assert screen['new_paths'] == []
    assert screen['portable_nodes'] == [
        'tests/test_secure_synthetic_custody_contract.py::test_s43_k04',
    ]
    screen_inputs = {
        'recon_cockpit_synthetic/evidence.py': 'b2446fdc866e305b84774ecc9de216480306a50fd48896b0f629cd50a73e7c8f',
        'tests/test_secure_synthetic_custody_contract.py': '86c3ddd9145599c851438709df0ce457cb9a2cf1564ede6bdbecc598cf856157',
        'tests/test_secure_synthetic_custody_archive.py': '361c181f308a9c83cf3d6de366545969c6375e31db6361e1cec52432297867d3',
        'tests/test_secure_synthetic_public_copy_inspect.py': '13faa34ae02e3d2fa5a0585da23f36fd1b23d0ac2ba2d773d884f52932a68cfd',
        'docs/stage4-synthetic-custody-gates.json': '5bf8ffea703759111724aba24382ceeb4e502032fd064ff4f7329729a7f265dc',
        'tests/test_secure_engagement_live_preservation.py': '9c6399711211f2499e0af4bc026949cbfc6fd6729d8fba3ef7bc6012d53b854d',
    }
    assert screen['modified_paths'] == list(screen_inputs)
    assert screen['previous_sha256'] == screen_inputs
    faults = gates['source_scope']['later_offline_fault_witness']
    assert faults['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert faults['implementation_authorized_for_this_slice_only'] is True
    assert faults['native_execution_and_acceptance_unchanged'] is True
    assert faults['new_paths'] == []
    assert faults['portable_nodes'] == [
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[reservation_commit_failure]',
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[release_commit_failure]',
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[completion_commit_failure]',
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[audit_failure_before_release]',
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[audit_failure_after_release]',
    ]
    faults_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'b0b43255b859e84278c41329f72c45cf0787b908d103c98001e883e37d0e33a2',
        'tests/test_secure_synthetic_custody_contract.py': '7655b5e8e8c462cc52614c01ecd03edcc958aaef8cf6c361aaca85b47be23960',
        'tests/test_secure_synthetic_custody_authority.py': '2f4cb058033fad04db51c2bf384373d7222b0583f1fe8c0abd7b8bd65e1e3c24',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'd0dbff7f93734e557709bac4b19f55b3f6bfd4fc69bf5b3ba517db04801e19c3',
        'docs/stage4-synthetic-custody-gates.json': '57e16acb6e86051e9795b7e685df73e3684622f5b5c05b2ef3352f7db49d7b84',
        'tests/test_secure_engagement_live_preservation.py': '3ea7a32cfb44cec063b6545c42803ea37712de85a9c98d9e372d017bc98be373',
    }
    assert faults['modified_paths'] == list(faults_inputs)
    assert faults['previous_sha256'] == faults_inputs
    interrupted = gates['source_scope']['later_offline_interrupted_owner']
    assert interrupted['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert interrupted['implementation_authorized_for_this_slice_only'] is True
    assert interrupted['native_execution_and_acceptance_unchanged'] is True
    assert interrupted['new_paths'] == []
    assert interrupted['portable_nodes'] == [
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[broker_restart_after_reservation]',
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[broker_restart_after_release]',
    ]
    interrupted_inputs = {
        'recon_cockpit_synthetic/inspect.py': '52f6d5078f336e729a5e4d9ecef176b53ef2eec04185a2bf2d420875d5344b53',
        'tests/test_secure_synthetic_custody_contract.py': '016b22edd1616451beb55616dd1d2aaf1695f3b2acb5d206129698e7b87417f1',
        'tests/test_secure_synthetic_custody_authority.py': 'aeb139f288dd235c7b3b609b3a915e531fd9eb175007a9391422fa87c4ec2993',
        'tests/test_secure_synthetic_public_copy_inspect.py': '025694ca048b57efd6a7ec566545ae899a2b00a8de2916fa966d217051b7769b',
        'docs/stage4-synthetic-custody-gates.json': 'df10e4008f2fbacc81c7b4f4b5a0686884f32e27acb43136cf99ca728690a928',
        'tests/test_secure_engagement_live_preservation.py': '2b9601567cfc765ed5b80f67790b7df239e24d9bdfe8ebf3f59cf7b5c179aa2d',
    }
    assert interrupted['modified_paths'] == list(interrupted_inputs)
    assert interrupted['previous_sha256'] == interrupted_inputs
    persisted_lookup = gates['source_scope']['later_offline_auth04_persisted_lookup']
    assert persisted_lookup['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert persisted_lookup['implementation_authorized_for_this_slice_only'] is True
    assert persisted_lookup['native_execution_and_acceptance_unchanged'] is True
    assert persisted_lookup['new_paths'] == []
    assert persisted_lookup['portable_node'] == (
        'tests/test_secure_synthetic_custody_contract.py::test_s43_authority[broker_restart_after_completion_before_ack]')
    persisted_lookup_inputs = {
        'recon_cockpit_synthetic/inspect.py': '1ed68d18f3d8d70b8cb6685e31eca781e25ddefd12d5a0203ae02d7543bf959d',
        'tests/test_secure_synthetic_custody_contract.py': '132691dc919bd1590f090dee2e9007e0f6ae77a5c369215fe5c93caf867f5641',
        'tests/test_secure_synthetic_custody_authority.py': 'a7526be63cee914faadf9aa02e2eb04efec81943396d287baf7dcd3227a49ea4',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'db7e3e696a64d536f508dee80e2a90a576e5f3a20243bb11e0ef61ff14441bbb',
        'docs/stage4-synthetic-custody-gates.json': '40b84327a677e961892006bf15d86e5c54b609c69f5e4c6bde2b7833473089e8',
        'tests/test_secure_engagement_live_preservation.py': '7406efe51f8ace381ca335b5f46d8ea34de8b2a8799dc5ddf56e042d1cf6f8cb',
    }
    assert persisted_lookup['modified_paths'] == list(persisted_lookup_inputs)
    assert persisted_lookup['previous_sha256'] == persisted_lookup_inputs
    reconciliation = gates['source_scope']['later_offline_reconciliation_integrity']
    assert reconciliation['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert reconciliation['implementation_authorized_for_this_slice_only'] is True
    assert reconciliation['native_execution_and_acceptance_unchanged'] is True
    assert reconciliation['new_paths'] == []
    reconciliation_inputs = {
        'recon_cockpit_synthetic/authority.py': '97eb065286ac77d4f41e7d14337dd80aff0229f2330c87bb83f59cd599cc3397',
        'tests/test_secure_synthetic_custody_authority.py': 'fd967ae551b36dca8ac444493dabee94fcdd7828f12cae819b8a353c39f5f0ac',
        'docs/stage4-synthetic-custody-gates.json': '428823a64524cec75c64c13180d75c0dccb2115d31d5142a15fe025e053fed02',
        'tests/test_secure_engagement_live_preservation.py': 'a84a07f81dc93b085faccc55a55d1422f49f729d4127c7680b9964088236241b',
    }
    assert reconciliation['modified_paths'] == list(reconciliation_inputs)
    assert reconciliation['previous_sha256'] == reconciliation_inputs
    allowance = gates['source_scope']['later_offline_allowance_integrity']
    assert allowance['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert allowance['implementation_authorized_for_this_slice_only'] is True
    assert allowance['native_execution_and_acceptance_unchanged'] is True
    assert allowance['new_paths'] == []
    allowance_inputs = {
        'recon_cockpit_synthetic/codec.py': 'f48de88cd5ab4607fb4d7c669d3bc78b93e59a25165172c2d18393f0b097bf25',
        'recon_cockpit_synthetic/inspect.py': '8d00da13f1e9f3f208f107f3f61a15926e6c8ba8d397a092c81c54db66d4d19c',
        'tests/test_secure_synthetic_custody_authority.py': '21b2a3674a742f8ccd2f61a2cd9199a0192b5ae98bbddf77b6187a477e2c1fa2',
        'tests/test_secure_synthetic_public_copy_inspect.py': '3ce3a29a1d986318226950c7e1d935b90174e43df88bbf38e573b31e3c1097ba',
        'docs/stage4-synthetic-custody-gates.json': '5fcfaf87b38d0e21deaaa98dd27529bba185334facbcde7074c93c1984bfb6fa',
        'tests/test_secure_engagement_live_preservation.py': 'fc6ddfd70ba10345ac4492c9e8b9aad81139458f12111da7dbccf46f8b5ce283',
    }
    assert allowance['modified_paths'] == list(allowance_inputs)
    assert allowance['previous_sha256'] == allowance_inputs
    failures = gates['source_scope']['later_offline_sqlite_failure_boundaries']
    assert failures['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert failures['implementation_authorized_for_this_slice_only'] is True
    assert failures['native_execution_and_acceptance_unchanged'] is True
    assert failures['new_paths'] == []
    failure_inputs = {
        'recon_cockpit_synthetic/authority.py': '29e978caba8db645664c1ba8326f4369b7b22663e3beaec17ecc3491e6887a01',
        'tests/test_secure_synthetic_custody_authority.py': '251e6b14558ba9a55ca3018d2cc7ef10e8bbbab607bfc298f2107fcf51ccd30f',
        'docs/stage4-synthetic-custody-gates.json': '05c0115ee239bec5d3a9a3e3a405b49f76d5809cd13a566b58ffa6d8da486a87',
        'tests/test_secure_engagement_live_preservation.py': '0f1b458a9695679952aa4b7d45936550248d1547036447c93f2b1d5df1ecf265',
    }
    assert failures['modified_paths'] == list(failure_inputs)
    assert failures['previous_sha256'] == failure_inputs
    lookup_result = gates['source_scope']['later_offline_lookup_result_comparison']
    assert lookup_result['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert lookup_result['implementation_authorized_for_this_slice_only'] is True
    assert lookup_result['native_execution_and_acceptance_unchanged'] is True
    assert lookup_result['new_paths'] == []
    lookup_inputs = {
        'recon_cockpit_synthetic/authority.py': '800476349e1f6f5e49179081f639016f4aaeab40bd8e4dfb80550f91111a5b26',
        'tests/test_secure_synthetic_custody_authority.py': 'c19c13cc9cd0cb48b9af61b1fe8f9266b1e2c01fde399ff430592f1c2ce03cd3',
        'docs/stage4-synthetic-custody-gates.json': 'bc2bc90fd92d7e4d9f05f2f491faa010974968ba406b89782d2bd53b09ca25a6',
        'tests/test_secure_engagement_live_preservation.py': 'e09639ffb37a0e78911fe90cdbcb0c444d2dda8315b2918e3018c90adf59395e',
    }
    assert lookup_result['modified_paths'] == list(lookup_inputs)
    assert lookup_result['previous_sha256'] == lookup_inputs
    transfers = gates['source_scope']['later_offline_transfer_custody_links']
    assert transfers['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert transfers['implementation_authorized_for_this_slice_only'] is True
    assert transfers['native_execution_and_acceptance_unchanged'] is True
    assert transfers['new_paths'] == []
    transfer_inputs = {
        'recon_cockpit_synthetic/inspect.py': '5861307dc1e8fef7043ab678728cee9c3471c51371273a974b083d5c96e72ed5',
        'tests/test_secure_synthetic_public_copy_inspect.py': 'd823246b726a316cec4e808957f6ec04689df5e50a2368761717d8404b2bf9c0',
        'docs/stage4-synthetic-custody-gates.json': '6e0f09a79bfe92e56c5015d87b029c545723eea2e2d5eb2795914408fad1fad5',
        'tests/test_secure_engagement_live_preservation.py': 'de4387f1caf28a254c917caf8760970550508774519157e68d0366038be54f32',
    }
    assert transfers['modified_paths'] == list(transfer_inputs)
    assert transfers['previous_sha256'] == transfer_inputs
    upstream = gates['source_scope']['later_offline_upstream_binding_comparison']
    assert upstream['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert upstream['implementation_authorized_for_this_slice_only'] is True
    assert upstream['native_execution_and_acceptance_unchanged'] is True
    assert upstream['new_paths'] == []
    upstream_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'e2fc3851ceb9957a8d2d779e0d2fda07b1416da8a2a0c31ae8ffdb82a9c95ab8',
        'tests/test_secure_synthetic_public_copy_inspect.py': '4af83d2d3d0e0d7d860eb05fa4eb76ff85368a6bb5989b9724b4886e5fc88feb',
        'docs/stage4-synthetic-custody-gates.json': '49d0b36739efa7c52bf22d07aeeafc2d0d111193a4dcb273ff94df0da11db1a2',
        'tests/test_secure_engagement_live_preservation.py': '022faf92b1732393fadcbd74164efa2a28eda968e1ce9b93bc5028a33414dc8a',
    }
    assert upstream['modified_paths'] == list(upstream_inputs)
    assert upstream['previous_sha256'] == upstream_inputs
    visible_claims = gates['source_scope']['later_offline_visible_review_and_witness_claims']
    assert visible_claims['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert visible_claims['implementation_authorized_for_this_slice_only'] is True
    assert visible_claims['native_execution_and_acceptance_unchanged'] is True
    assert visible_claims['new_paths'] == []
    visible_inputs = {
        'recon_cockpit_synthetic/inspect.py': '8647855246f50d64168fa8176fb49bd40cdede796435846394bf479e5a7e0b3a',
        'tests/test_secure_synthetic_public_copy_inspect.py': '3cc3e4eb62b304a7ec825dbd3a065d047b7c2f66e6800f9dbdcbe80fa167064a',
        'docs/stage4-synthetic-custody-gates.json': '2acf805ef44741ac39a8a8a787b4ac895b0e19d6f8d0a4e251b52bb2e68e6d7f',
        'tests/test_secure_engagement_live_preservation.py': '49f4a387debea068dc6d290d67d867cb9035acb57c8f0bfecf556e6e4d3306e2',
    }
    assert visible_claims['modified_paths'] == list(visible_inputs)
    assert visible_claims['previous_sha256'] == visible_inputs
    copy_deadline = gates['source_scope']['later_offline_copy_close_deadline']
    assert copy_deadline['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert copy_deadline['implementation_authorized_for_this_slice_only'] is True
    assert copy_deadline['native_execution_and_acceptance_unchanged'] is True
    assert copy_deadline['new_paths'] == []
    deadline_inputs = {
        'recon_cockpit_synthetic/inspect.py': 'e8929f6fe39134f40da42e7d45b7935e73117b212d1d699adb761cf21fdf54a4',
        'tests/test_secure_synthetic_public_copy_inspect.py': '16f7397d72a422a87079a9e9dda04c153c195f3bafa93b27e13219d6a94e8a9e',
        'docs/stage4-synthetic-custody-gates.json': '639ec0be828c083fe79203d8e966230f22f84ee18d27d985b5275617bd6f057e',
        'tests/test_secure_engagement_live_preservation.py': '1b3f214ee9d923c993d0cfe14c27376349ad571adaa3efce8ca57b8aeb32e716',
    }
    assert copy_deadline['modified_paths'] == list(deadline_inputs)
    assert copy_deadline['previous_sha256'] == deadline_inputs
    archive_markers = gates['source_scope']['later_offline_archive_markers']
    assert archive_markers['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert archive_markers['implementation_authorized_for_this_slice_only'] is True
    assert archive_markers['native_execution_and_acceptance_unchanged'] is True
    assert archive_markers['new_paths'] == []
    archive_marker_inputs = {
        'recon_cockpit_synthetic/evidence.py': '248e276de59303591bf270534d91a8b320f8832a6eb533ed4af02ffda7a728b3',
        'recon_cockpit_synthetic/inspect.py': '63ec16010cee28385ff84d18b270a2cd2f7699a8f364001845a34f60e5bc68b0',
        'recon_cockpit_synthetic/driver.py': '6d19bf3bfd4ae80e5e041adc0b1752c20e7b021111424185f8be8e72a141cc75',
        'tests/test_secure_synthetic_custody_archive.py': 'f59d13f1197b2856a755ecbeceaca1098e1b99f9649dc5f0eadda4941756d796',
        'docs/stage4-synthetic-custody-gates.json': '51e95b881fc553dd349529c684f9af616175076d62591ede5fa520a5c16a79c8',
        'tests/test_secure_engagement_live_preservation.py': '8c5fa9656ef3cf3dcd7d76ab7525a57df9c0c741ac5b5b2c22b16d99193f0813',
    }
    assert archive_markers['modified_paths'] == list(archive_marker_inputs)
    assert archive_markers['previous_sha256'] == archive_marker_inputs
    separation = gates['source_scope']['later_offline_legacy_separation']
    assert separation['status'] == 'independent_narrow_scope_review_passed_offline_only'
    assert separation['implementation_authorized_for_this_slice_only'] is True
    assert separation['native_execution_and_acceptance_unchanged'] is True
    assert separation['new_paths'] == []
    assert separation['portable_node'] == 'tests/test_secure_synthetic_custody_contract.py::test_s43_p02'
    separation_inputs = {
        'recon_cockpit_synthetic/driver.py': '06c129f218ae9140b451069c8b199e55da7c96c1894fbdbf80ab499c6a502c34',
        'recon_cockpit_synthetic/linux.py': 'fc8ccc57ab3baf1451ba85aedc1e43d63a3e3855319f2a333007b3078d97e84a',
        'tests/test_secure_synthetic_custody_runtime.py': 'a2324262bfcc851918871bf87be801993d00488a3c161712170887669907ff2a',
        'tests/test_secure_synthetic_custody_contract.py': 'f7a8d5a3995c825e904a2cd1ea7e5ece3afc48d6f8ae033fd15268b27a8af7cf',
        'docs/stage4-synthetic-custody-gates.json': 'c0e8f76affc8b5150cb216e1a454cdc1bcead45474e81211b5853dca776e24c0',
        'tests/test_secure_engagement_live_preservation.py': '2539c57e9b376ee4f1b66ee464404aad7cb77fbdda31fd90702d593f66868b2a',
    }
    assert separation['modified_paths'] == list(separation_inputs)
    assert separation['previous_sha256'] == separation_inputs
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
        "tests/desktop_engagement_preservation.py": "188e99eb9e60ef4ba8412ea7429156ff32a2dadf857e4fbf142073d66e845cea",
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
        "recon_cockpit/finding_report.py": "ed8a682857240e01ec9f319c5299664bfe927b2f80e889cc87c3d07d016306e9",
        "tests/test_finding_report.py": "b77a6c622f1f29de02be9958164d4d8c6b36984f7f5b916e29b6d3910db5668d",
        "recon_cockpit/finding_archive.py": "ab9a2557f38a3c0583b1693843bbbaa59b837d37f3a3d50cda290f0206eab1fe",
        "tests/test_finding_archive.py": "eb30077da7e772e617fb4e942a40bfc7dbe278d26bae706c903d40bde1f01f88",
        "docs/finding-report.md": "9609e1cc432bd152eab5dd554b49866ab8e27b91b05961c882ab4b1c7a59eff2",
    }
    portal_files = {
        "MANIFEST.in": "16431fb9346f6d71a80408ca3929feb1b91e206c82b550514054596fa0090adc",
        "deploy/online-portal/nginx.conf": "d38b1131f57fce9e84285bdabf4e22912cdf4661a18136d800a7566f4c64c4f9",
        "deploy/online-portal/recon-online-portal.service": "fe45df6b80c6f5e7aa03281107d8dd7c51e239dcf572b2b8da12267df5c874c2",
        "docs/portal.md": "9851aee9363d53cbf7ac426030fe880ea1fd6ba5f2b601908d77dfea5cf66e01",
        "recon_cockpit/portal/__init__.py": "440e2a19a7eb5532046de63bcce4f4cfb14cd630a0cc751c98fb4dfbac5f1a24",
        "recon_cockpit/portal/__main__.py": "b306847f286a48905fb1a559c5e81b1efe61f23947e2f4c5879a7f09311c436c",
        "recon_cockpit/portal/auth.py": "2e01b6143fd5482cbdd837ca7e0a8e160daa635f4a4eea4f875fe44c01637b16",
        "recon_cockpit/portal/fixtures/demo.json": "e5b026946d596274ef95544d6040c3eb4f808136e173e6973caab2c692cfa881",
        "recon_cockpit/portal/models.py": "dcb44174a6c04ae1f35df1151bcf4eb4f3a2c7bd43eadf3e16e5a27b88b14fcc",
        "recon_cockpit/portal/online.py": "0c38c23b6a2da2f5679efdd2b47d4ffa8f498edcd4afd490eea777f1bd9c00fe",
        "recon_cockpit/portal/online_actions.py": "5e233988531b1527019febb72902cf4bf6bb98f53808d70f9c2e227cf72f7811",
        "recon_cockpit/portal/online_action_audit.py": "7e85e16694def1fd29335045b928694efb4e067a21272cdd5cc581e7633c53ec",
        "recon_cockpit/portal/online_action_approval.py": "29983574545b579eb16f77ad28b5746094f5db83649072b3814fc7af5eb79006",
        "recon_cockpit/portal/online_action_dispatch.py": "94389cd488cc203661b5237a6c5e70db66adacc103a15a22ed563282cc371c41",
        "recon_cockpit/portal/online_action_isolation.py": "effd2e2638d6f7e3e9aff67d113db3b8a448c7650e57469acc95e2e18ddded21",
        "recon_cockpit/portal/online_action_runtime.py": "665ad14b77a18681b815e17cafab250a99bcdf9fd20bacef8dba61db1ad8457a",
        "recon_cockpit/portal/online_action_scope.py": "056f28b944467b420dab56b4ecc2b3408110a7e242560ffcf4dcd0d98ddce3c4",
        "recon_cockpit/portal/online_server.py": "696bd9197db23ee18b64b813f90f45e1a3bdbfffd55d6bf3c642e7d0362965b8",
        "recon_cockpit/portal/online_store.py": "5d54a2071e3682a31a46218aa758ec7b34d5758e87f266f42f48cec7d3b3eef8",
        "recon_cockpit/portal/online_sync.py": "1c8e478b51f70527f04857e668cd524bc7b88247e332fbc1164816914a0ef5c3",
        "recon_cockpit/portal/online_sync_client.py": "dca3f40ca720460b6d6d6cb9d6a050396fe9f2db251d56f84932941c4171b6b6",
        "recon_cockpit/portal/online_views.py": "bfd917e082d7e852d292089d2484e839c9f4bd09b3e893d938b37588c20208e2",
        "recon_cockpit/portal/online_worker.py": "df8b5bad7b7805695c7cb30adab346f967c96d138acff06439d8325d8f7eeca2",
        "recon_cockpit/portal/online_worker_channel.py": "cb7b6e978a952ab2132894f29ed8b69f6caf849989fb2403452dcbdb4dec7735",
        "recon_cockpit/portal/portal.css": "edd1873f46084a4dae8fd97c109c4efc735d223228a730bdceed82f233f3ce7e",
        "recon_cockpit/portal/server.py": "9d5b4811c20d497cac8278259e5481f8eaf397fe171e5f4fe8141a5f388ea8b7",
        "recon_cockpit/portal/service.py": "f612df2321ca79c8bb334da4ed56d0f6c654c01bd66f508c0470273a3537eea8",
        "recon_cockpit/portal/store.py": "e02e625799262792ed560f9d7b8665ee76c3ca8a27aabcc4c65ca138e82c6ac1",
        "recon_cockpit/portal/views.py": "c40a011565d3c27b01de4d5b12ea609abddee1821740b6c6602ac3ed56cd766f",
        "tests/test_online_actions.py": "3e513b9194ef476bcefee8e5d10de70343c3570101ad07fb8dfa4c217aa171f5",
        "tests/test_online_action_audit.py": "239651c6a2b023fedd188566f990937c1f9a205eac86c8b285e2bd0b2bcaf47f",
        "tests/test_online_action_dispatch.py": "ae864ee5df01d5bccd29f793c78caf4ef56ca5ce6623ef0b04203f764c5a83b6",
        "tests/test_online_action_isolation.py": "097bbce4a040907e9f0ced5432d683c27c7f4cb7207f66058652eae4288fc586",
        "tests/test_online_action_runtime.py": "f37e735f6eb8720b73c4ec907df18c09596ad3ca6d4fd3b210d7e2da99a33f21",
        "tests/test_online_action_scope.py": "cb4cc57f191e13fd62c217bc9684e3a08ef6b8cc91ed7049c50a53cefb919741",
        "tests/test_online_api.py": "f926d6c1118729cf382ef574f101e3223446244a565a2d7cabcadc5669135b25",
        "tests/test_online_auth.py": "3fdbee4d3b96a01e31a4bbb6bc3d61d219fb3e431a1dc23f1d240ebd078e3cdf",
        "tests/test_online_cli.py": "29ff9a31044ed7028024f73842b87a15ce0ccc5b0d97f14d959ddc7881c09711",
        "tests/test_online_deployment.py": "26eb828fc65da4c1a7f7cfe5a9827b72a44fef395102b06723af6f72dba5c29e",
        "tests/test_online_jobs.py": "f884b7f261e015b8cff4c213bd779b8c508a58318a218d91ccfebf3f518e9468",
        "tests/test_online_migrations.py": "c13f446230b0ceebf64733dd98dd2979a5393d4693bca67d78e21853f68f12e3",
        "tests/test_online_native_actions.py": "22d675f06883c58a04aeeb6afe048ee04c92ac7aa7971216630ab51fadf4eb68",
        "tests/test_online_native_completion.py": "6b5f3a992e4587a78b1aed4ac181ebd483169b92bde6aa5270ac7044496b1154",
        "tests/test_online_staging.py": "0d6603699d9ae3231d7dcd1a831f75855bee7de0374159c9c31a609d4c7e2660",
        "tests/test_online_sync.py": "399be01893f042e7f5a11e4661c8248bf6fd73b1b2676b72621d5ddd3869de6d",
        "tests/test_online_sync_client.py": "6361acf9f8a49090f193cc98b5f1ca0ba04277ba4261bf05d47d1710fe58f694",
        "tests/test_portal_api.py": "724ec054bcb720c70d5869f1bfe157ed4ed2be749460a2c09a8189eb333fb043",
        "tests/test_portal_service.py": "f65823d458f2a5d99fe8a89c7b1c603e931e3762c6389c1015bbb219f44cdfaa",
        "tests/test_portal_views.py": "1676d40cfe885d0fd415355d60e18eb9ce17549b36c920f17a9d15ea20d928a0",
    }
    case_projection_files = {
        "docs/desktop-gui.md": "03cac012aa0ba5fc3ad8c5eb5a30f6d18016c1b88c216898d573f63bdec5f743",
        "recon_cockpit/saved_case_projection.py": "a6883b01509b481b59c1a97cd80af377bff5586b3b431e06a9479267a747e6f9",
        "tests/test_saved_case_projection.py": "19184227be272ec26455d762399d2b7e98c591c3549b4123cc565d37641bcf52",
    }
    for name, digest in (*desktop_files.items(), *disposition_files.items(), *finding_report_files.items(),
                         *portal_files.items(), *case_projection_files.items()):
        path = ROOT / name
        assert stat.S_ISREG(path.lstat().st_mode) and not path.stat().st_mode & 0o111
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest, name
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        assert subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", name], cwd=ROOT) == (
            f"100644 {blob} 0\t{name}\0".encode())
    assert tracked <= {row['path'] for row in baseline} | _new_paths() | sync_additions | reviewed_documents.keys() | s43_codec_files.keys() | s43_authority_files.keys() | s43_k07_files.keys() | s43_archive_files.keys() | public_copy_files.keys() | integrated_files.keys() | monitor_files.keys() | bootstrap_files.keys() | response_files.keys() | fixture_files.keys() | desktop_files.keys() | disposition_files.keys() | finding_report_files.keys() | portal_files.keys() | case_projection_files.keys()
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
