#!/usr/bin/env python3
"""One-time setup for the Messenger Chat bridge.

  python3 setup_bridge.py                    # asks everything it needs
  python3 setup_bridge.py --import-old DIR   # reuse an old bridge's device and
                                             # keys (no password needed)

What it does:
  1. Signs in as a new device of your Matrix account ("Messenger Chat
     bridge"), or takes over the device of an older bridge.
  2. Asks for your RECOVERY KEY (the one Element gave you, "EsT... ...")
     or your security passphrase, and uses it to
       - verify this device with your own cross-signing key, so Element shows
         it as yours and trusted (not red) and keeps sending it room keys,
       - unlock your key backup, so messages from before the bridge existed
         can be read too.
     The recovery key itself is never stored. Only the key-backup key is kept,
     in state/secrets.json, readable by this user only.
"""

import argparse
import asyncio
import getpass
import json
import os
import shutil
import signal
import sys
from urllib.parse import quote

import aiohttp
from nio import KeysUploadResponse

import bridge as B
import e2ee

DEVICE_NAME = "Messenger Chat bridge"


def ask(prompt, default=None):
    s = input("%s%s: " % (prompt, " [%s]" % default if default else "")).strip()
    return s or default


def read_secret(path, prompt):
    if path:
        with open(path) as f:
            return f.read().strip()
    return getpass.getpass(prompt + ": ").strip()


async def http_json(http, method, url, token=None, body=None, params=None):
    h = {"Authorization": "Bearer " + token} if token else {}
    async with http.request(method, url, json=body, params=params, headers=h) as r:
        try:
            d = await r.json(content_type=None)
        except Exception:
            d = None
        return r.status, d


async def login(http, hs, user, password):
    """Returns (credentials, None) or (None, why it failed)."""
    body = {"type": "m.login.password", "identifier": {"type": "m.id.user", "user": user},
            "password": password, "initial_device_display_name": DEVICE_NAME}
    try:
        st, d = await http_json(http, "POST", hs + "/_matrix/client/v3/login", body=body)
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
        return None, "could not reach %s (%s)" % (hs, e.__class__.__name__)
    if st == 200 and d and d.get("access_token"):
        return {"user_id": d["user_id"], "device_id": d["device_id"],
                "access_token": d["access_token"]}, None
    d = d if isinstance(d, dict) else {}
    if d.get("errcode") == "M_LIMIT_EXCEEDED":
        wait = -(-int(d.get("retry_after_ms") or 30000) // 1000)
        return None, "too many tries, the server asks to wait %d seconds first" % wait
    if st in (401, 403):
        return None, "wrong Matrix ID or password"
    if not d:
        return None, "no Matrix server answered at %s (HTTP %s)" % (hs, st)
    return None, "%s (HTTP %s)" % (d.get("error") or d.get("errcode"), st)


def sign_in(a, interactive):
    """Asks for Matrix ID, homeserver and password until the sign-in works.
    A wrong entry just asks again (Enter keeps the earlier answer)."""
    user, hs, hs_domain, first = a.user, a.homeserver, None, True
    while True:
        if not (first and a.user):
            user = ask("Your Matrix ID (e.g. @you:example.org, or just a matrix.org username)", user)
        if not user:
            if not interactive:
                sys.exit("A Matrix ID is needed.")
            print("A Matrix ID is needed.")
            first = False
            continue
        user = normalize_user(user)
        domain = user.split(":", 1)[1]
        if not (first and a.homeserver):
            default = hs if hs and hs_domain == domain else discover_homeserver(user)
            hs = ask("Homeserver address for the bridge (if it runs on this machine: "
                     "http://localhost:8008)", default)
        hs_domain = domain
        pw = read_secret(a.password_file, "Matrix password for " + user +
                         " (nothing shows while you type)")

        async def _go():
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as http:
                return await login(http, hs.rstrip("/"), user, pw)
        creds, err = asyncio.run(_go())
        if creds:
            return creds, hs
        if not interactive:
            sys.exit("Sign-in failed: %s." % err)
        print("\nSign-in failed: %s.\nTry again. Enter keeps the answer in [brackets]; "
              "Ctrl-C cancels.\n" % err)
        first = False


def normalize_user(user):
    """Like the watch app: a bare username means matrix.org."""
    user = user.strip()
    if not user.startswith("@"):
        user = "@" + user
    if ":" not in user:
        user += ":matrix.org"
    return user


def discover_homeserver(user):
    """The client API address for this Matrix ID, from its .well-known."""
    import urllib.request
    domain = user.split(":", 1)[1]
    try:
        with urllib.request.urlopen("https://%s/.well-known/matrix/client" % domain, timeout=10) as r:
            base = json.load(r)["m.homeserver"]["base_url"]
            return base.rstrip("/")
    except Exception:
        return "https://" + domain


def import_old(old_dir):
    """Take over an older bridge's device: its login and its key store."""
    with open(os.path.join(old_dir, "credentials.json")) as f:
        old = json.load(f)
    creds = {k: old[k] for k in ("user_id", "device_id", "access_token")}
    src = os.path.join(old_dir, "nio_store")
    dst = os.path.join(B.STATE, "nio_store")
    os.makedirs(dst, exist_ok=True)
    for name in os.listdir(src):
        if os.path.isfile(os.path.join(src, name)):
            shutil.copy2(os.path.join(src, name), os.path.join(dst, name))
            os.chmod(os.path.join(dst, name), 0o600)
    return creds, old.get("homeserver")


async def verify_and_backup(cfg, creds, recovery_file, skip_recovery):
    hs = cfg["homeserver"].rstrip("/")
    tok = creds["access_token"]
    uid = creds["user_id"]
    dev = creds["device_id"]
    async with aiohttp.ClientSession() as http:
        # Our device keys must be on the server before anyone can sign them.
        crypto = B.Crypto(cfg, creds, {})
        crypto.http = http
        c = crypto.client
        if c.should_upload_keys:
            r = await c.keys_upload()
            if not isinstance(r, KeysUploadResponse):
                sys.exit("Could not upload this device's keys: %s" % r)
        await http_json(http, "PUT", hs + "/_matrix/client/v3/devices/" + quote(dev, safe=""),
                        tok, {"display_name": DEVICE_NAME})

        if skip_recovery:
            print("Skipped the recovery key: this device stays UNVERIFIED and cannot read "
                  "messages from before today.")
            await c.close()
            return

        ad = hs + "/_matrix/client/v3/user/%s/account_data/" % quote(uid, safe="")
        st, d = await http_json(http, "GET", ad + "m.secret_storage.default_key", tok)
        if st != 200:
            print("\nThis account has no recovery key set up yet, so the bridge cannot verify\n"
                  "itself or read older messages. It still works for new messages, but newer\n"
                  "apps may refuse to send keys to an unverified device. Best: in Element,\n"
                  "Settings > Encryption > set up Recovery, then run:  messenger-chat-bridge recovery")
            await c.close()
            return
        key_id = d["key"]
        st, info = await http_json(http, "GET", ad + "m.secret_storage.key." + key_id, tok)
        if st != 200:
            sys.exit("Secret storage key description missing on the server.")

        while True:
            try:
                secret = read_secret(recovery_file, "Recovery key or security passphrase "
                                     "(nothing shows while you type or paste; Enter to skip)")
            except (KeyboardInterrupt, EOFError):
                print()
                secret = ""
            if not secret:
                print("Skipped: this device stays unverified until you run  "
                      "messenger-chat-bridge recovery")
                await c.close()
                return
            key, err = None, None
            try:
                key = e2ee.decode_recovery_key(secret)
            except e2ee.E2EEError as e:
                if (info.get("passphrase") or {}).get("algorithm") == "m.pbkdf2":
                    key = e2ee.key_from_passphrase(secret, info)
                else:
                    err = str(e)
            if key is not None and e2ee.ssss_check_key(key, info):
                break
            err = err or "That recovery key / passphrase is not the right one for this account."
            if recovery_file:
                sys.exit(err)
            print(err + "\nTry again (paste the whole key), or press Enter to skip.")
        print("Recovery key accepted.")

        def get_secret(name):
            return http_json(http, "GET", ad + name, tok)

        # ---- cross-sign this device -----------------------------------------
        st, ssk_ad = await get_secret("m.cross_signing.self_signing")
        if st != 200 or key_id not in (ssk_ad.get("encrypted") or {}):
            sys.exit("Your self-signing key is not in secret storage, so this device cannot "
                     "verify itself. Verify it from Element instead (Settings > Sessions).")
        ssk_seed = e2ee.b64d(e2ee.ssss_decrypt(key, "m.cross_signing.self_signing",
                                               ssk_ad["encrypted"][key_id]))
        st, q = await http_json(http, "POST", hs + "/_matrix/client/v3/keys/query", tok,
                                {"device_keys": {uid: [dev]}})
        server_ssk = list(((q.get("self_signing_keys") or {}).get(uid) or {}).get("keys", {}).values())
        if e2ee.seed_public_key(ssk_seed) not in server_ssk:
            sys.exit("The self-signing key in secret storage does not match the one on the server.")
        dkeys = ((q.get("device_keys") or {}).get(uid) or {}).get(dev)
        if not dkeys:
            sys.exit("The server does not have this device's keys yet.")
        pub, sig = e2ee.sign_object(ssk_seed, dkeys)
        signed = {k: v for k, v in dkeys.items() if k != "unsigned"}
        signed.setdefault("signatures", {}).setdefault(uid, {})["ed25519:" + pub] = sig
        st, r = await http_json(http, "POST", hs + "/_matrix/client/v3/keys/signatures/upload", tok,
                                {uid: {dev: signed}})
        if st != 200 or (r or {}).get("failures"):
            sys.exit("The server refused the signature: %s %s" % (st, r))
        del ssk_seed
        print("This device is now verified by your account (it will not show red).")

        # ---- key backup -------------------------------------------------------
        st, ver = await http_json(http, "GET", hs + "/_matrix/client/v3/room_keys/version", tok)
        st2, bk_ad = await get_secret("m.megolm_backup.v1")
        if st != 200 or st2 != 200 or key_id not in (bk_ad.get("encrypted") or {}):
            print("No key backup on this account: only messages from now on can be read.")
            await c.close()
            return
        if ver.get("algorithm") != e2ee.BACKUP_ALGO:
            sys.exit("Unsupported key backup type %r." % ver.get("algorithm"))
        priv = e2ee.b64d(e2ee.ssss_decrypt(key, "m.megolm_backup.v1", bk_ad["encrypted"][key_id]))
        pk = e2ee.pk_decryption_from_private(priv)
        if pk.public_key != ver["auth_data"]["public_key"]:
            sys.exit("The backup key in secret storage does not match the current key backup.")
        secrets = {"backup_key": e2ee.b64e(priv), "backup_version": ver["version"]}
        B.save_json("secrets.json", secrets)
        crypto.secrets = secrets
        crypto.backup_pk = pk
        n = await crypto.restore_backup()
        print("Key backup unlocked: %d room keys restored, so older messages can be read." % n)
        await c.close()


def _on_ctrl_c(signum, frame):
    raise KeyboardInterrupt


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--homeserver", help="URL the bridge uses to reach your homeserver "
                   "(on the same machine: http://localhost:8008)")
    p.add_argument("--user", help="your Matrix ID, e.g. @you:example.org")
    p.add_argument("--public-url", help="https address the watch uses to reach this bridge")
    p.add_argument("--port", type=int, help="local port (default 8765)")
    p.add_argument("--suggest-public-url", help=argparse.SUPPRESS)
    p.add_argument("--import-old", metavar="DIR", help="take over an older bridge's device")
    p.add_argument("--password-file", help=argparse.SUPPRESS)
    p.add_argument("--recovery-file", help=argparse.SUPPRESS)
    p.add_argument("--no-recovery", action="store_true", help="skip verification and key backup")
    p.add_argument("--recovery-only", action="store_true",
                   help="keep the current login, just (re)do verification and key backup")
    a = p.parse_args()
    # Plain Ctrl-C everywhere (asyncio would otherwise swallow the first one
    # while a password prompt is waiting).
    signal.signal(signal.SIGINT, _on_ctrl_c)
    interactive = not a.password_file and sys.stdin.isatty()

    os.makedirs(B.STATE, mode=0o700, exist_ok=True)
    os.chmod(B.STATE, 0o700)
    cfg = B.load_json("config.json", {})
    creds = B.load_json("credentials.json")

    if a.recovery_only:
        if not cfg or not creds:
            sys.exit("Not set up yet - run without --recovery-only.")
    else:
        if a.import_old:
            creds, old_hs = import_old(a.import_old)
            cfg["homeserver"] = a.homeserver or old_hs or cfg.get("homeserver")
            print("Took over device %s of %s from %s" % (creds["device_id"], creds["user_id"], a.import_old))
        else:
            creds, cfg["homeserver"] = sign_in(a, interactive)
            print("Signed in as %s, new device %s" % (creds["user_id"], creds["device_id"]))
        B.save_json("credentials.json", creds)
        cfg["public_url"] = a.public_url if a.public_url is not None else (
            cfg.get("public_url") or ask("Public https address of this bridge (optional, for the watch)",
                                     a.suggest_public_url or "") or "")
        cfg["port"] = a.port or cfg.get("port") or 8765
        cfg.setdefault("bind", "127.0.0.1")
        B.save_json("config.json", cfg)

    try:
        asyncio.run(verify_and_backup(cfg, creds, a.recovery_file, a.no_recovery))
    except SystemExit as e:
        if a.recovery_only or e.code in (None, 0):
            raise
        # The sign-in worked and is kept; only verification / backup is missing.
        print("\n%s\nThe sign-in itself worked and is kept. Try the recovery key again "
              "any time with:  messenger-chat-bridge recovery" % e.code)
    if os.environ.get("MCB_CLI"):
        print("\nSetup done.")
    else:
        print("\nSetup done. Start the bridge with:  python3 bridge.py")
    if cfg.get("public_url"):
        print("On the watch (Garmin Connect app > Messenger Chat > Settings), set "
              "Bridge address to:  %s" % cfg["public_url"])


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")
