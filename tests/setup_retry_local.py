#!/usr/bin/env python3
"""Typing mistakes during setup, driven through a real terminal (pty).

Wrong Matrix ID, wrong password, a malformed / mistyped / wrong recovery key
must each just ask again; Enter and Ctrl-C at the recovery prompt must skip
it and keep the sign-in; Ctrl-C at the password prompt must cancel cleanly.
Same throwaway local Synapse as e2e_local.py.

  python3 tests/setup_retry_local.py
"""

import asyncio
import json
import os
import pty
import select
import sys
import tempfile
import time

import aiohttp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import e2e_local as T  # noqa: E402

passed, failed = [], []


def check(name, ok, detail=""):
    (passed if ok else failed).append(name)
    print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else "  -> " + str(detail)[-600:]))


class Term:
    """A tiny expect: run a command on a pty, wait for text, type lines."""

    def __init__(self, args, env):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execve(args[0], args, env)
        self.out = ""
        self.pos = 0

    def _read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return False
        try:
            data = os.read(self.fd, 4096)
        except OSError:
            return None
        if not data:
            return None
        self.out += data.decode(errors="replace")
        return True

    def expect(self, text, timeout=60):
        end = time.time() + timeout
        while True:
            i = self.out.find(text, self.pos)
            if i >= 0:
                self.pos = i + len(text)
                return True
            if time.time() > end or self._read(0.5) is None:
                return False

    def line(self, s):
        os.write(self.fd, (s + "\r").encode())

    def ctrl_c(self):
        os.write(self.fd, b"\x03")

    def finish(self, timeout=90):
        end = time.time() + timeout
        while time.time() < end:
            if self._read(0.5) is None:
                break
        _, status = os.waitpid(self.pid, 0)
        return os.waitstatus_to_exitcode(status)


async def main():
    tmp = tempfile.mkdtemp(prefix="mcb-retry-")
    async with aiohttp.ClientSession() as http:
        await T.register(http, T.ALICE)
        phone = await T.nio_client(T.ALICE, tmp, "alice-phone")
        recovery, bpub, version, ssk_pub = await T.setup_element_like_security(http, phone)
        alice = phone.user_id
        await phone.close()

    def home(name):
        h = os.path.join(tmp, name)
        os.makedirs(h)
        for f in ("bridge.py", "e2ee.py", "setup_bridge.py"):
            os.symlink(os.path.join(os.path.dirname(HERE), f), os.path.join(h, f))
        return h

    def run(h, *extra):
        env = dict(os.environ, MCB_HOME=h, MCB_CLI="1")
        return Term([sys.executable, os.path.join(h, "setup_bridge.py"),
                     "--public-url", "https://bridge.example", "--port", "18799"] + list(extra), env)

    wrong_key = T.make_recovery_key(os.urandom(32))
    # Change one character: the check digit must catch it.
    i = len(recovery) // 2
    while recovery[i] == " ":
        i += 1
    typo = recovery[:i] + ("a" if recovery[i] != "a" else "b") + recovery[i + 1:]

    # ---- 1. every kind of mistake, then the right answers ------------------
    h1 = home("h1")
    t = run(h1)
    ok = t.expect("Your Matrix ID")
    t.line("@nobody:localhost")
    ok &= t.expect("Homeserver address")
    t.line(T.HS)
    ok &= t.expect("Matrix password for @nobody:localhost")
    t.line("whatever")
    check("unknown Matrix ID: says so", ok and t.expect("wrong Matrix ID or password"), t.out)
    check("...and asks again, offering the old answer",
          t.expect("Your Matrix ID") and t.expect("[@nobody:localhost]"), t.out)
    t.line(alice)
    check("same server: homeserver answer is kept as the default",
          t.expect("Homeserver address") and t.expect("[%s]" % T.HS), t.out)
    t.line("")
    t.expect("Matrix password for " + alice)
    t.line("wrong-password")
    check("wrong password: says so and asks again",
          t.expect("wrong Matrix ID or password") and t.expect("[%s]" % alice), t.out)
    t.line("")
    t.expect("Homeserver address")
    t.line("")
    t.expect("Matrix password for " + alice)
    t.line(T.PW)
    check("right password: signs in", t.expect("Signed in as " + alice), t.out)

    t.expect("Recovery key or security passphrase")
    t.line("hello there")
    check("not a recovery key: explains and asks again",
          t.expect("does not look like a recovery key") and t.expect("Recovery key or security"), t.out)
    t.line(typo)
    check("one character wrong: explains and asks again",
          t.expect("typo") and t.expect("Recovery key or security"), t.out)
    t.line(wrong_key)
    check("another account's key: explains and asks again",
          t.expect("not the right one") and t.expect("Recovery key or security"), t.out)
    t.line(recovery)
    check("right key: device verified", t.expect("now verified"), t.out)
    check("right key: backup unlocked", t.expect("Key backup unlocked"), t.out)
    rc = t.finish()
    check("setup exits 0", rc == 0, (rc, t.out))
    check("CLI message, not 'python3 bridge.py'", "python3 bridge.py" not in t.out, t.out)
    creds1 = json.load(open(os.path.join(h1, "state", "credentials.json")))
    check("credentials saved for the right account", creds1["user_id"] == alice, creds1)

    # ---- 2. recovery later: Enter skips, nothing breaks -------------------
    t = run(h1, "--recovery-only")
    t.expect("Recovery key or security")
    t.line("")
    ok = t.expect("Skipped")
    rc = t.finish()
    check("recovery: Enter skips and exits 0", ok and rc == 0, (rc, t.out))

    # ---- 3. recovery later: wrong key, then right key ---------------------
    t = run(h1, "--recovery-only")
    t.expect("Recovery key or security")
    t.line(wrong_key)
    t.expect("not the right one")
    t.expect("Recovery key or security")
    t.line(recovery)
    ok = t.expect("now verified")
    rc = t.finish()
    check("recovery: wrong then right key works", ok and rc == 0, (rc, t.out))

    # ---- 4. Ctrl-C at the recovery prompt keeps the sign-in ---------------
    h4 = home("h4")
    t = run(h4, "--user", alice, "--homeserver", T.HS)
    t.expect("Matrix password")
    t.line(T.PW)
    t.expect("Recovery key or security")
    time.sleep(0.3)
    t.ctrl_c()
    ok = t.expect("Skipped")
    rc = t.finish()
    check("Ctrl-C at recovery key: skipped, sign-in kept, exit 0",
          ok and rc == 0 and os.path.exists(os.path.join(h4, "state", "credentials.json")), (rc, t.out))

    # ---- 5. Ctrl-C at the password prompt cancels at once -----------------
    h5 = home("h5")
    t = run(h5, "--user", alice, "--homeserver", T.HS)
    t.expect("Matrix password")
    time.sleep(0.3)
    t.ctrl_c()
    ok = t.expect("Cancelled.", timeout=10)
    rc = t.finish(timeout=10)
    check("Ctrl-C at password: cancels on the first press, exit != 0",
          ok and rc != 0 and not os.path.exists(os.path.join(h5, "state", "credentials.json")), (rc, t.out))

    print("\n%d passed, %d failed" % (len(passed), len(failed)))
    return not failed


if __name__ == "__main__":
    sys.exit(0 if asyncio.run(main()) else 1)
