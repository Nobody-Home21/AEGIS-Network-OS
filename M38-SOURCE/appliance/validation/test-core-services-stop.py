#!/usr/bin/env python3
"""Exercise the actual diagnostic process-stop guard without networking or a VM.

Only disposable child processes created by this test may receive a signal.
Set AEGIS_STOP_TEST_BUSYBOX to test its shell/applets; a matching scoped loader
and library directory can be supplied for a source-image BusyBox binary.
"""
import os
from pathlib import Path
import select
import shlex
import shutil
import subprocess
import tempfile
import threading
import unittest


SOURCE = Path(__file__).with_name('core-m05-services-selftest.sh')
text = SOURCE.read_text()
body = text.partition('owned_process_identity() {')[2].partition('\ncleanup() {')[0]
if not body or 'stop_owned() {' not in body:
    raise RuntimeError('Actual process identity and stop functions not found')
FUNCTIONS = 'owned_process_identity() {' + body + '\n'
cleanup = text.partition('cleanup() {')[2].partition('\ntrap cleanup EXIT')[0]
if not cleanup:
    raise RuntimeError('Actual cleanup function not found')
CLEANUP = 'cleanup() {' + cleanup + '\n'

HELPER = r'''
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++)
        if (strcmp(argv[i], "--ignore-term") == 0) signal(SIGTERM, SIG_IGN);
    prctl(PR_SET_NAME, "owned ) process", 0, 0, 0);
    puts("READY"); fflush(stdout);
    for (;;) pause();
}
'''

SAFETY = r'''
set -eu
kill() {
    printf '%s\n' "$*" >>"$STOP_SIGNAL_LOG"
    [ "$#" -eq 2 ] && [ "$1" = -TERM ] && [ "$2" = "$STOP_ALLOWED_PID" ] || return 99
    command kill "$@"
}
'''


class OwnedProcessStop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tools = tempfile.TemporaryDirectory(prefix='aegis-stop-test-tools-')
        directory = Path(cls.tools.name)
        cls.executable = directory / 'owned-process-probe'
        source = directory / 'probe.c'
        source.write_text(HELPER)
        compiler = shutil.which(os.environ.get('CC', 'cc'))
        if compiler is None:
            cls.tools.cleanup()
            raise RuntimeError('A C compiler is required for the disposable process fixture')
        subprocess.run([compiler, '-O2', str(source), '-o', str(cls.executable)],
                       check=True, capture_output=True, timeout=30)
        cls.other_executable = directory / 'different-process-probe'
        shutil.copyfile(cls.executable, cls.other_executable)
        cls.other_executable.chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        cls.tools.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='aegis-stop-test-')
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        self.pidfile = self.work / 'router.pid'
        self.config = self.work / 'dns-advanced.conf'
        self.signal_log = self.work / 'signals'
        self.process = None
        self.addCleanup(self.reap)

    def reap(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=3)
            self.process.stdout.close()

    def start(self, arguments=None, executable=None):
        if arguments is None:
            arguments = [f'--conf-file={self.config}', f'--pid-file={self.pidfile}']
        self.process = subprocess.Popen(
            ['dnsmasq', *arguments], executable=str(executable or self.executable),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        ready, _, _ = select.select([self.process.stdout], [], [], 3)
        self.assertTrue(ready, 'disposable child did not become ready')
        self.assertEqual(self.process.stdout.readline(), b'READY\n')
        self.pidfile.write_text(str(self.process.pid) + '\n')

    def execute(self, action='stop_owned "$pidfile" "$config"'):
        env = dict(os.environ, dnsmasq_exe=str(self.executable),
                   work=str(self.work), router_config=str(self.config),
                   pidfile=str(self.pidfile), config=str(self.config),
                   STOP_SIGNAL_LOG=str(self.signal_log),
                   STOP_ALLOWED_PID=str(self.process.pid if self.process else 0))
        binary = os.environ.get('AEGIS_STOP_TEST_BUSYBOX')
        wrappers = ''
        if binary:
            command = [binary]
            loader = os.environ.get('AEGIS_STOP_TEST_LOADER')
            if loader:
                command = [loader, '--library-path', os.environ['AEGIS_STOP_TEST_LIBDIR'], binary]
            wrappers = 'applet() { ' + shlex.join(command) + ' "$@"; }\n'
            for name in ['awk', 'readlink', 'cat', 'wc', 'tr', 'sleep']:
                wrappers += name + '() { applet ' + name + ' "$@"; }\n'
            shell = command + ['sh']
        else:
            shell = ['/bin/sh']
        completed = subprocess.run(
            shell, input=SAFETY + wrappers + FUNCTIONS + '\n' + action + '\n',
            env=env, text=True, capture_output=True, timeout=8,
        )
        signals = self.signal_log.read_text().splitlines() if self.signal_log.exists() else []
        allowed = f'-TERM {self.process.pid}' if self.process else None
        self.assertTrue(all(value == allowed for value in signals), signals)
        return completed, signals

    def assert_refused(self):
        completed, signals = self.execute()
        self.assertNotEqual(completed.returncode, 0, completed.stdout)
        self.assertEqual(signals, [])
        self.assertTrue(self.pidfile.exists())
        if self.process:
            self.assertIsNone(self.process.poll(), 'unknown process was signalled')

    def test_exact_executable_and_nul_delimited_arguments_stop_owned_child(self):
        self.start()
        completed, signals = self.execute()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(signals, [f'-TERM {self.process.pid}'])
        self.assertFalse(self.pidfile.exists())
        self.assertEqual(self.process.wait(timeout=3), -15)

    def test_owned_child_can_be_reaped_during_the_stop_wait(self):
        self.start()
        reaper = threading.Thread(target=self.process.wait, kwargs={'timeout': 5})
        reaper.start()
        try:
            completed, signals = self.execute()
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(signals, [f'-TERM {self.process.pid}'])
            self.assertFalse(self.pidfile.exists())
        finally:
            reaper.join(timeout=6)
        self.assertFalse(reaper.is_alive())
        self.assertEqual(self.process.returncode, -15)

    def test_work_substring_and_prefix_config_or_pidfile_are_not_ownership(self):
        for config, pidfile in [(str(self.config) + '.other', str(self.pidfile)),
                                (str(self.config), str(self.pidfile) + '.other'),
                                ('/unrelated/config', str(self.pidfile))]:
            with self.subTest(config=config, pidfile=pidfile):
                self.start([f'--conf-file={config}', f'--pid-file={pidfile}',
                            f'--log-facility={self.work}/same-work-substring'])
                self.assert_refused()
                self.reap()
                self.process = None

    def test_exact_arguments_do_not_authorize_another_executable(self):
        self.start(executable=self.other_executable)
        self.assert_refused()

    def test_duplicate_alternate_or_newline_forged_arguments_are_rejected(self):
        for extra in [[f'--conf-file={self.config}'], ['--conf-file=/unrelated'],
                      ['-C/unrelated'], [f'--pid-file={self.pidfile}'], ['-x/unrelated']]:
            with self.subTest(extra=extra):
                self.start([f'--conf-file={self.config}', f'--pid-file={self.pidfile}', *extra])
                self.assert_refused()
                self.reap()
                self.process = None
        self.start([f'--log-facility=irrelevant\n--conf-file={self.config}',
                    f'--pid-file={self.pidfile}'])
        self.assert_refused()

    def test_malformed_zero_init_and_multiline_pid_files_fail_closed(self):
        for content in ['', '0\n', '1\n', '0123\n', '-2\n', '1 2\n', '123\n456\n']:
            with self.subTest(content=content):
                self.pidfile.write_text(content)
                self.assert_refused()

    def test_pidfile_symlink_is_not_followed_or_removed(self):
        target = self.work / 'unknown.pid'
        target.write_text('1\n')
        self.pidfile.symlink_to(target)
        self.assert_refused()
        self.assertTrue(self.pidfile.is_symlink())
        self.assertEqual(target.read_text(), '1\n')

    def test_absent_and_gone_processes_are_idempotent_without_signals(self):
        completed, signals = self.execute()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(signals, [])
        self.assertFalse(Path('/proc/1073741824').exists())
        self.pidfile.write_text('1073741824\n')
        completed, signals = self.execute()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(signals, [])
        self.assertFalse(self.pidfile.exists())

    def test_timeout_preserves_pidfile_and_reports_failure(self):
        self.start([f'--conf-file={self.config}', f'--pid-file={self.pidfile}', '--ignore-term'])
        completed, signals = self.execute()
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(signals, [f'-TERM {self.process.pid}'])
        self.assertTrue(self.pidfile.exists())
        self.assertIsNone(self.process.poll())

    def test_changed_start_time_prevents_signalling_a_reused_identity(self):
        self.start()
        replacement = r'''
identity_count=0
owned_process_identity() {
    count_file="$work/identity-count"
    count=0; [ ! -f "$count_file" ] || count=$(cat "$count_file")
    count=$((count+1)); printf '%s\n' "$count" >"$count_file"
    printf '%s S\n' "$count"
}
stop_owned "$pidfile" "$config"
'''
        completed, signals = self.execute(replacement)
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(signals, [])
        self.assertTrue(self.pidfile.exists())
        self.assertIsNone(self.process.poll())

    def test_cleanup_failure_cannot_exit_successfully(self):
        self.start(executable=self.other_executable)
        action = CLEANUP + r'''
client=unused-nonnetwork-test
ip() { printf '%s\n' "$*" >>"$work/mock-network-cleanup"; }
rm() {
    [ "$*" = '-f /run/aegis-core-m05-services-probe-authorized' ] || return 91
}
true
cleanup
'''
        completed, signals = self.execute(action)
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn('refused or failed to stop a fixture process', completed.stderr)
        self.assertEqual(signals, [])
        self.assertTrue(self.pidfile.exists())
        self.assertIsNone(self.process.poll())


if __name__ == '__main__':
    unittest.main()
