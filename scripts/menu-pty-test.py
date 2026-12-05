#!/usr/bin/env python3
"""Drive the interactive menu through a real pseudo-terminal, like a person.

Catches terminal bugs unit tests cannot see (bash 5.3: typed input not echoed,
Ctrl-C ignored, menu frozen). Runs as root on a throwaway system or CI
container; every PGClockTB path is redirected to a temp dir.

  sudo python3 scripts/menu-pty-test.py [REPO_DIR]
"""
import os
import pty
import re
import select
import signal
import sys
import tempfile
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")
TMP = tempfile.mkdtemp(prefix="pgctb-pty.")
ENV = dict(os.environ)
ENV.update({
    "TERM": "xterm-256color",
    "PGCTB_INSTALL_DIR": f"{TMP}/opt/pgclocktb",
    "PGCTB_BIN_LINK": f"{TMP}/bin/pgclock",
    "PGCTB_LEGACY_BIN_LINK": f"{TMP}/bin/mrclock",
    "PGCTB_LEGACY_INSTALL_DIR": f"{TMP}/opt/legacy",
    "PGCTB_LOG_DIR": f"{TMP}/log",
    "PGCTB_STATE_DIR": f"{TMP}/state",
    "PGCTB_BACKUP_ROOT": f"{TMP}/bak",
    "PGCTB_LOCK_FILE": f"{TMP}/lock",
    "PGCTB_LEGACY_STATE_DIR": f"{TMP}/legacy-state",
    "PGCTB_LEGACY_LOG_DIR": f"{TMP}/legacy-log",
    "PGCTB_LEGACY_BACKUP_ROOT": f"{TMP}/legacy-bak",
})
failures = []
sessions = []


class Session:
    def __init__(self, cmd):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            ENV["PGCTB_LOCK_FILE"] = f"{TMP}/lock.{os.getpid()}"
            os.chdir(REPO)
            os.execvpe("bash", ["bash", "-c", cmd], ENV)
        self.buf = b""
        sessions.append(self)

    def kill(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass

    def _read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return False
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            return None
        if not data:
            return None
        self.buf += data
        return True

    def text(self):
        return ANSI.sub(b"", self.buf).decode("utf-8", "replace")

    def expect(self, pattern, timeout=30):
        end = time.time() + timeout
        rx = re.compile(pattern)
        while time.time() < end:
            m = rx.search(self.text())
            if m:
                self.last = m.group(0)
                # consume up to the match so the next expect looks at new output
                self.buf = self.text()[m.end():].encode()
                return True
            if self._read(0.2) is None:
                break
        tail = self.text()[-600:]
        raise AssertionError(f"timeout waiting for {pattern!r}; last output:\n{tail}")

    def send(self, s):
        time.sleep(0.3)
        os.write(self.fd, s.encode())

    def wait(self, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                return os.waitstatus_to_exitcode(status)
            self._read(0.2)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)
        raise AssertionError("process did not exit (menu frozen?)")


def case(name, fn):
    try:
        fn()
        print(f"PASS: {name}", flush=True)
    except AssertionError as e:
        print(f"FAIL: {name}\n{e}", flush=True)
        failures.append(name)
    finally:
        while sessions:
            sessions.pop().kill()


MAIN = r"Select \[0-7\]: "


def navigate(cmd):
    s = Session(cmd)
    s.expect(MAIN, 90)          # first run also installs to the temp /opt
    s.send("1\r")
    s.expect(r"^1\s*$|1\n", 10)  # the typed digit is echoed back
    s.expect(r"Status & Doctor", 15)
    s.expect(r"Select \[0-6\]: ", 15)
    s.send("0\r")
    s.expect(MAIN, 15)
    s.send("0\r")
    s.expect(r"Goodbye", 15)
    code = s.wait()
    assert code == 0, f"exit code {code}"


def ctrl_c():
    s = Session("bash install.sh")
    s.expect(MAIN, 60)
    s.send("\x03")
    code = s.wait(10)
    assert code != 0, "Ctrl-C did not stop the menu"


def ctrl_d():
    s = Session("bash install.sh")
    s.expect(MAIN, 60)
    s.send("\x04")
    s.expect(r"Goodbye", 10)
    assert s.wait(10) == 0


def confirm_prompt():
    # Optimization → Safe level → plan → answer "n": the Y/n prompt must react
    s = Session("bash install.sh")
    s.expect(MAIN, 60)
    s.send("4\r")
    s.expect(r"Select \[0-11\]: ", 15)
    s.send("1\r")
    s.expect(r"\[y/N\]: |\[Y/n\]: ", 30)
    if "y/N" in s.last:            # optional "Upgrade Docker too?" (docker present)
        s.send("n\r")
        s.expect(r"\[Y/n\]: ", 30)
    s.send("n\r")
    s.expect(r"Cancelled", 15)
    s.expect(r"Press Enter", 15)
    s.send("\r")
    s.expect(r"Select \[0-11\]: ", 15)
    s.send("0\r")
    s.expect(MAIN, 15)
    s.send("0\r")
    s.expect(r"Goodbye", 15)
    assert s.wait() == 0


def backspace():
    # "9<BS>1" must arrive as "1" (terminal line editing works)
    s = Session("bash install.sh")
    s.expect(MAIN, 60)
    s.send("9\x7f1\r")
    s.expect(r"Status & Doctor", 15)
    s.send("0\r")
    s.expect(MAIN, 15)
    s.send("0\r")
    assert s.wait() == 0


if os.geteuid() != 0:
    sys.exit("run as root (the tool requires it); all paths go to a temp dir")
print(os.popen("bash --version | head -n1").read().strip(), flush=True)
case("menu: typed digit echoed, submenu opens, Back and Exit work", lambda: navigate("bash install.sh"))
case("menu with stdin as a pipe (curl | sudo bash style)", lambda: navigate("true | bash install.sh"))
case("Ctrl-C stops the menu", ctrl_c)
case("Ctrl-D exits cleanly", ctrl_d)
case("Y/n confirm prompt reacts", confirm_prompt)
case("Backspace edits the input", backspace)
print(f"RESULT: {6 - len(failures)} passed, {len(failures)} failed", flush=True)
sys.exit(1 if failures else 0)
