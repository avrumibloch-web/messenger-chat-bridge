#!/usr/bin/env python3
"""End-to-end test of the bridge against a throwaway local Synapse.

Needs a Synapse on HS (default http://localhost:18008) with
registration_shared_secret = SECRET. Creates users, an encrypted chat, a
recovery key + cross-signing + key backup for "alice" the way Element does,
then drives the bridge exactly like the watch app does.

  python3 tests/e2e_local.py
"""

import asyncio
import hashlib
import hmac
import json
import os
import secrets as rnd
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

import aiohttp
from nio import AsyncClient, AsyncClientConfig, MegolmEvent, RoomMessageText
from olm.pk import PkEncryption

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import e2ee  # noqa: E402

HS = os.environ.get("HS", "http://localhost:18008")
SECRET = os.environ.get("SECRET", "test-secret-local-only")
PORT = 18765
BR = "http://localhost:%d" % PORT
RUN = rnd.token_hex(3)
ALICE, BOB, EVE = "alice" + RUN, "bob" + RUN, "eve" + RUN
PW = "test-pw-" + RUN
MEGOLM = "m.megolm.v1.aes-sha2"
# The exact filters the watch app sends (MatrixClient.mc).
WATCH_SYNC_FILTER = ('{"presence":{"types":[]},"account_data":{"types":[]},"room":{"include_leave":true,'
                     '"ephemeral":{"types":["m.receipt"]},"account_data":{"types":[]},"state":{"lazy_load_members":true,'
                     '"types":["m.room.create","m.room.name","m.room.member","m.room.encryption"]},"timeline":{"limit":10,'
                     '"lazy_load_members":true,"types":["m.room.message","m.room.reaction","m.reaction","m.room.redaction",'
                     '"m.room.name","m.room.member","m.room.encryption"]}}}')
WATCH_MSG_FILTER = '{"types":["m.room.message"],"lazy_load_members":true}'

passed, failed = [], []


def check(name, ok, detail=""):
    (passed if ok else failed).append(name)
    print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else "  -> " + str(detail)[:300]))


def b58encode(b):
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = e2ee.B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def make_recovery_key(key):
    raw = bytes([0x8B, 0x01]) + key
    par = 0
    for x in raw:
        par ^= x
    s = b58encode(raw + bytes([par]))
    return " ".join(s[i:i + 4] for i in range(0, len(s), 4))


async def req(http, method, url, token=None, body=None, params=None):
    h = {"Authorization": "Bearer " + token} if token else {}
    async with http.request(method, url, json=body, params=params, headers=h) as r:
        try:
            return r.status, await r.json(content_type=None)
        except Exception:
            return r.status, None


async def register(http, user):
    st, d = await req(http, "GET", HS + "/_synapse/admin/v1/register")
    nonce = d["nonce"]
    mac = hmac.new(SECRET.encode(), b"\0".join([nonce.encode(), user.encode(), PW.encode(), b"notadmin"]),
                   hashlib.sha1).hexdigest()
    st, d = await req(http, "POST", HS + "/_synapse/admin/v1/register",
                      body={"nonce": nonce, "username": user, "password": PW, "admin": False, "mac": mac})
    assert st == 200, d
    return d["user_id"]


async def nio_client(user, tmp, name):
    store = os.path.join(tmp, name)
    os.makedirs(store, exist_ok=True)
    c = AsyncClient(HS, "@%s:localhost" % user, store_path=store,
                    config=AsyncClientConfig(store_sync_tokens=True, encryption_enabled=True))
    r = await c.login(PW, device_name=name)
    assert hasattr(r, "access_token"), r
    await c.sync(timeout=0)
    if c.should_upload_keys:
        await c.keys_upload()
    return c


async def settle(*clients, rounds=2):
    for _ in range(rounds):
        for c in clients:
            await c.sync(timeout=300)
            if c.should_upload_keys:
                await c.keys_upload()
            if c.should_query_keys:
                await c.keys_query()
            if c.should_claim_keys:
                await c.keys_claim(c.get_users_for_key_claiming())
            await c.send_to_device_messages()


async def setup_element_like_security(http, alice_phone):
    """What Element's "Set up Secure Backup" does: cross-signing keys, a
    recovery key protecting them in secret storage, and a key backup."""
    uid, tok = alice_phone.user_id, alice_phone.access_token
    seeds = {n: os.urandom(32) for n in ("master", "self_signing", "user_signing")}
    pubs = {n: e2ee.seed_public_key(s) for n, s in seeds.items()}
    mk = {"user_id": uid, "usage": ["master"], "keys": {"ed25519:" + pubs["master"]: pubs["master"]}}

    def sub(n):
        k = {"user_id": uid, "usage": [n], "keys": {"ed25519:" + pubs[n]: pubs[n]}}
        _, sig = e2ee.sign_object(seeds["master"], k)
        k["signatures"] = {uid: {"ed25519:" + pubs["master"]: sig}}
        return k
    body = {"master_key": mk, "self_signing_key": sub("self_signing"), "user_signing_key": sub("user_signing"),
            "auth": {"type": "m.login.password", "identifier": {"type": "m.id.user", "user": uid}, "password": PW}}
    st, d = await req(http, "POST", HS + "/_matrix/client/v3/keys/device_signing/upload", tok, body)
    assert st == 200, (st, d)
    # sign the phone's own device, like Element does for itself
    st, q = await req(http, "POST", HS + "/_matrix/client/v3/keys/query", tok, {"device_keys": {uid: []}})
    dk = q["device_keys"][uid][alice_phone.device_id]
    pub, sig = e2ee.sign_object(seeds["self_signing"], dk)
    dk = {k: v for k, v in dk.items() if k != "unsigned"}
    dk["signatures"][uid]["ed25519:" + pub] = sig
    st, d = await req(http, "POST", HS + "/_matrix/client/v3/keys/signatures/upload", tok, {uid: {dk["device_id"]: dk}})
    assert st == 200 and not d.get("failures"), d

    ssss_key = os.urandom(32)
    key_id = rnd.token_urlsafe(24)
    check_blob = e2ee.ssss_encrypt(ssss_key, "", "\0" * 32)
    ad = HS + "/_matrix/client/v3/user/%s/account_data/" % quote(uid, safe="")
    await req(http, "PUT", ad + "m.secret_storage.key." + key_id, tok,
              {"algorithm": e2ee.SSSS_ALGO, "iv": check_blob["iv"], "mac": check_blob["mac"]})
    await req(http, "PUT", ad + "m.secret_storage.default_key", tok, {"key": key_id})
    for n in seeds:
        name = "m.cross_signing." + n
        await req(http, "PUT", ad + name, tok, {"encrypted": {key_id: e2ee.ssss_encrypt(ssss_key, name, e2ee.b64e(seeds[n]))}})
    bpriv = os.urandom(32)
    bpub = e2ee.pk_decryption_from_private(bpriv).public_key
    st, d = await req(http, "POST", HS + "/_matrix/client/v3/room_keys/version", tok,
                      {"algorithm": e2ee.BACKUP_ALGO, "auth_data": {"public_key": bpub}})
    version = d["version"]
    await req(http, "PUT", ad + "m.megolm_backup.v1", tok,
              {"encrypted": {key_id: e2ee.ssss_encrypt(ssss_key, "m.megolm_backup.v1", e2ee.b64e(bpriv))}})
    return make_recovery_key(ssss_key), bpub, version, pubs["self_signing"]


async def upload_backup(http, phone, bpub, version):
    """Element uploads every room key it receives to the backup."""
    enc = PkEncryption(bpub)
    n = 0
    for s in phone.olm.inbound_group_store:
        data = {"algorithm": MEGOLM, "sender_key": s.sender_key,
                "session_key": s.export_session(s.first_known_index),
                "sender_claimed_keys": {"ed25519": s.ed25519}, "forwarding_curve25519_key_chain": []}
        m = enc.encrypt(json.dumps(data))
        body = {"first_message_index": s.first_known_index, "forwarded_count": 0, "is_verified": False,
                "session_data": {"ephemeral": m.ephemeral_key, "mac": m.mac, "ciphertext": m.ciphertext}}
        st, d = await req(http, "PUT", HS + "/_matrix/client/v3/room_keys/keys/%s/%s" % (
            quote(s.room_id, safe=""), quote(s.id, safe="")), phone.access_token, body, {"version": version})
        assert st == 200, d
        n += 1
    return n


async def watch_sync(http, tok, since=None):
    p = {"filter": WATCH_SYNC_FILTER, "timeout": "0", "set_presence": "offline"}
    if since:
        p["since"] = since
    return await req(http, "GET", BR + "/_matrix/client/v3/sync", tok, params=p)


def bodies(sync, room_id):
    evs = sync.get("rooms", {}).get("join", {}).get(room_id, {}).get("timeline", {}).get("events", [])
    return [(e["type"], e.get("content", {}).get("body"), e) for e in evs]


async def main():
    tmp = tempfile.mkdtemp(prefix="mcb-test-")
    home = os.path.join(tmp, "bridgehome")
    os.makedirs(home)
    for f in ("bridge.py", "e2ee.py", "setup_bridge.py"):
        os.symlink(os.path.join(os.path.dirname(HERE), f), os.path.join(home, f))
    async with aiohttp.ClientSession() as http:
        for u in (ALICE, BOB, EVE):
            await register(http, u)
        phone = await nio_client(ALICE, tmp, "alice-phone")
        bob = await nio_client(BOB, tmp, "bob-laptop")
        alice_id = phone.user_id

        r = await bob.room_create(invite=[alice_id], is_direct=True,
                                  initial_state=[{"type": "m.room.encryption", "state_key": "",
                                                  "content": {"algorithm": MEGOLM}}])
        room = r.room_id
        await settle(bob, phone)
        await phone.join(room)
        await settle(bob, phone)
        recovery, bpub, version, ssk_pub = await setup_element_like_security(http, phone)

        await bob.room_send(room, "m.room.message", {"msgtype": "m.text", "body": "before-bridge-1"},
                            ignore_unverified_devices=True)
        await settle(bob, phone)
        n = await upload_backup(http, phone, bpub, version)
        print("phone backed up %d keys" % n)

        # ---- bridge setup, exactly as a user would run it -------------------
        with open(os.path.join(tmp, "pw"), "w") as f:
            f.write(PW)
        with open(os.path.join(tmp, "rk"), "w") as f:
            f.write(recovery)
        env = dict(os.environ, MCB_HOME=home)
        py = sys.executable
        if os.environ.get("MODE") == "import":
            # An old Chat App bridge: a nio device with its own store and
            # credentials.json, which the new bridge takes over.
            olddir = os.path.join(tmp, "oldbridge")
            old = await nio_client(ALICE, olddir, "nio_store")
            await settle(old)
            with open(os.path.join(olddir, "credentials.json"), "w") as f:
                json.dump({"homeserver": HS, "user_id": old.user_id, "device_id": old.device_id,
                           "access_token": old.access_token}, f)
            await old.close()
            login_args = ["--import-old", olddir]
        else:
            login_args = ["--homeserver", HS, "--user", alice_id, "--password-file", os.path.join(tmp, "pw")]
        out = subprocess.run([py, os.path.join(home, "setup_bridge.py")] + login_args + [
                              "--public-url", BR, "--port", str(PORT),
                              "--recovery-file", os.path.join(tmp, "rk")], env=env, capture_output=True, text=True)
        print(out.stdout + out.stderr)
        check("setup finishes", out.returncode == 0, out.stderr)
        check("setup restored the backed-up key", "1 room keys restored" in out.stdout, out.stdout)
        st_mode = os.stat(os.path.join(home, "state", "secrets.json")).st_mode & 0o777
        check("secrets.json is private (600)", st_mode == 0o600, oct(st_mode))
        creds = json.load(open(os.path.join(home, "state", "credentials.json")))

        st, q = await req(http, "POST", HS + "/_matrix/client/v3/keys/query", bob.access_token,
                          {"device_keys": {alice_id: [creds["device_id"]]}})
        sigs = q["device_keys"][alice_id][creds["device_id"]]["signatures"][alice_id]
        check("bridge device is cross-signed (not red)", "ed25519:" + ssk_pub in sigs, sigs)

        async def start_bridge():
            p = subprocess.Popen([py, os.path.join(home, "bridge.py")], env=dict(env, MCB_LOG="INFO"),
                                 stdout=open(os.path.join(tmp, "bridge.log"), "a"), stderr=subprocess.STDOUT)
            st, d = None, None
            for _ in range(50):
                try:
                    st, d = await req(http, "GET", BR + "/health")
                    if st == 200:
                        break
                except aiohttp.ClientError:
                    pass
                await asyncio.sleep(0.2)
            return p, st, d

        proc, st, d = await start_bridge()
        try:
            check("bridge answers /health", st == 200, d)
            st, d = await req(http, "GET", BR + "/.well-known/matrix/client")
            check("well-known points the watch at the bridge", d == {"m.homeserver": {"base_url": BR}}, d)

            # ---- the watch signs in THROUGH the bridge ---------------------
            st, d = await req(http, "POST", BR + "/_matrix/client/v3/login",
                              body={"type": "m.login.password", "identifier": {"type": "m.id.user", "user": ALICE},
                                    "password": PW})
            check("watch can sign in through the bridge", st == 200, d)
            wtok = d["access_token"]
            st, d = await req(http, "POST", BR + "/_matrix/client/v3/login",
                              body={"type": "m.login.password", "identifier": {"type": "m.id.user", "user": BOB},
                                    "password": PW})
            check("someone else cannot sign in through it", st == 403, (st, d))
            st, d = await req(http, "GET", BR + "/_matrix/client/v3/sync", bob.access_token, params={"timeout": "0"})
            check("someone else's token is refused", st == 403, (st, d))
            st, d = await req(http, "GET", BR + "/_matrix/client/v3/sync", "garbage", params={"timeout": "0"})
            check("a bad token gets the homeserver's 401 (watch re-signs in)", st == 401 and d.get("errcode") == "M_UNKNOWN_TOKEN", (st, d))

            # new message after the bridge exists: bob's app must learn about
            # the new device (Element does this on its own; nio needs a nudge)
            await settle(bob)
            bob.olm.outbound_group_sessions.pop(room, None)
            await bob.room_send(room, "m.room.message", {"msgtype": "m.text", "body": "after-bridge-1"},
                                ignore_unverified_devices=True)
            await asyncio.sleep(0.5)

            st, s1 = await watch_sync(http, wtok)
            got = bodies(s1, room)
            texts = [b for t, b, _ in got if t == "m.room.message"]
            check("watch sync shows the NEW encrypted message decrypted", "after-bridge-1" in texts, got)
            check("watch sync shows the OLD message (from the key backup)", "before-bridge-1" in texts, got)
            check("no m.room.encrypted leaks to the watch", all(t != "m.room.encrypted" for t, _, _ in got), got)

            st, d = await req(http, "GET", BR + "/_matrix/client/v3/rooms/%s/messages" % quote(room, safe=""), wtok,
                              params={"dir": "b", "limit": "20", "filter": WATCH_MSG_FILTER})
            mtexts = [e["content"].get("body") for e in d.get("chunk", [])]
            check("Load older (/messages) decrypts too", "before-bridge-1" in mtexts and "after-bridge-1" in mtexts, mtexts)

            # ---- the watch sends -------------------------------------------
            url = BR + "/_matrix/client/v3/rooms/%s/send/m.room.message/%s" % (quote(room, safe=""), "watchtxn1")
            st, d1 = await req(http, "PUT", url, wtok, {"msgtype": "m.text", "body": "from-watch-1"})
            check("watch send accepted", st == 200 and d1.get("event_id"), (st, d1))
            st, d2 = await req(http, "PUT", url, wtok, {"msgtype": "m.text", "body": "from-watch-1"})
            check("a retried send is the SAME event (no duplicate)", d1.get("event_id") == d2.get("event_id"), (d1, d2))
            reply_url = BR + "/_matrix/client/v3/rooms/%s/send/m.room.message/%s" % (quote(room, safe=""), "watchtxn2")
            st, d3 = await req(http, "PUT", reply_url, wtok, {"msgtype": "m.text", "body": "reply-from-watch",
                                                              "m.relates_to": {"m.in_reply_to": {"event_id": d1["event_id"]}}})
            target = [e for t, b, e in got if b == "after-bridge-1"][0]["event_id"]
            react_url = BR + "/_matrix/client/v3/rooms/%s/send/m.reaction/%s" % (quote(room, safe=""), "watchtxn3")
            st, d4 = await req(http, "PUT", react_url, wtok, {"m.relates_to": {"rel_type": "m.annotation", "event_id": target, "key": "\U0001F44D"}})
            check("watch reaction accepted", st == 200, (st, d4))

            st, raw = await req(http, "GET", HS + "/_matrix/client/v3/rooms/%s/event/%s" % (quote(room, safe=""), quote(d1["event_id"], safe="")), bob.access_token)
            check("what the watch sent is ENCRYPTED on the server", raw.get("type") == "m.room.encrypted", raw.get("type"))
            st, rraw = await req(http, "GET", HS + "/_matrix/client/v3/rooms/%s/event/%s" % (quote(room, safe=""), quote(d4["event_id"], safe="")), bob.access_token)
            check("reaction is encrypted, relation readable by the server",
                  rraw.get("type") == "m.room.encrypted" and rraw["content"].get("m.relates_to", {}).get("key") == "\U0001F44D", rraw)

            await settle(bob, rounds=3)
            st, d = await req(http, "GET", HS + "/_matrix/client/v3/rooms/%s/messages" % quote(room, safe=""),
                              bob.access_token, params={"dir": "b", "limit": "30"})
            seen = {}
            for ev in d["chunk"]:
                if ev["type"] == "m.room.encrypted":
                    me = MegolmEvent.from_dict(dict(ev, room_id=room))
                    dec = bob.decrypt_event(me)
                    seen[ev["event_id"]] = dec.source if hasattr(dec, "source") else None
            bob_texts = [s.get("content", {}).get("body") for s in seen.values() if s]
            check("the other person can read what the watch sent", "from-watch-1" in bob_texts, bob_texts)
            check("...exactly once", bob_texts.count("from-watch-1") == 1, bob_texts)
            rep = [s for s in seen.values() if s and s.get("content", {}).get("body") == "reply-from-watch"]
            check("reply keeps its quote link",
                  rep and rep[0]["content"].get("m.relates_to", {}).get("m.in_reply_to", {}).get("event_id") == d1["event_id"], rep)
            reac = seen.get(d4["event_id"])
            check("the other person can read the reaction", reac and reac.get("type") == "m.reaction", reac)

            # The other person signs in on a NEW device after the bridge already
            # shared its key for this chat. The next watch message must be
            # readable there too (matrix-nio on its own never re-shares).
            bob2 = await nio_client(BOB, tmp, "bob-phone2")
            await settle(bob2, bob)
            await asyncio.sleep(3)          # let the bridge's own sync see the new device
            url5 = BR + "/_matrix/client/v3/rooms/%s/send/m.room.message/%s" % (quote(room, safe=""), "watchtxn5")
            st, d5 = await req(http, "PUT", url5, wtok, {"msgtype": "m.text", "body": "after-new-device"})
            check("watch send after a new device appeared", st == 200, (st, d5))
            await settle(bob2, rounds=3)
            st, raw5 = await req(http, "GET", HS + "/_matrix/client/v3/rooms/%s/event/%s" % (
                quote(room, safe=""), quote(d5.get("event_id", "x"), safe="")), bob2.access_token)
            dec5 = bob2.decrypt_event(MegolmEvent.from_dict(dict(raw5, room_id=room))) if st == 200 else None
            check("the other person's NEW device can read it",
                  getattr(dec5, "source", {}).get("content", {}).get("body") == "after-new-device", dec5)
            await bob2.close()

            # watch's own message comes back in its next sync decrypted
            st, s2 = await watch_sync(http, wtok, s1["next_batch"])
            got2 = bodies(s2, room)
            check("watch sees its own sent message decrypted", "from-watch-1" in [b for _, b, _ in got2], got2)
            check("watch sees its reaction as m.reaction", any(t == "m.reaction" for t, _, _ in got2), got2)

            # an event nobody can decrypt -> a clear placeholder, not silence
            fake = {"algorithm": MEGOLM, "ciphertext": "AwgAEhAAAAAAAAAAAAAAAAAAAAAA", "session_id": "X" * 43,
                    "sender_key": "Y" * 43, "device_id": "NOPE"}
            st, d = await req(http, "PUT", HS + "/_matrix/client/v3/rooms/%s/send/m.room.encrypted/fake1" % quote(room, safe=""), bob.access_token, fake)
            t0 = time.time()
            st, s3 = await watch_sync(http, wtok, s2["next_batch"])
            got3 = bodies(s3, room)
            check("an undecryptable message shows a placeholder",
                  any(b and "decrypt" in b for _, b, _ in got3), got3)
            check("...and the wait for its key stays short (%.1fs)" % (time.time() - t0), time.time() - t0 < 4, "")

            st, d = await req(http, "GET", BR + "/_bridge/status", wtok)
            check("status says verified + backup", d.get("device_verified") is True and d.get("key_backup") is True, d)
            st, d = await req(http, "GET", BR + "/_matrix/client/v3/notifications", wtok, params={"limit": "10"})
            check("background /notifications works through the bridge", st == 200, (st, d))

            # The bridge restarts (an update, a reboot) while the chat is
            # quiet. The watch's next send must still go out at once, not
            # fail with 503 "has not seen this chat" and stay queued.
            proc.terminate()
            proc.wait()
            proc, st, d = await start_bridge()
            check("bridge comes back after a restart", st == 200, d)
            url6 = BR + "/_matrix/client/v3/rooms/%s/send/m.room.message/%s" % (quote(room, safe=""), "watchtxn6")
            t0 = time.time()
            st, d6 = await req(http, "PUT", url6, wtok, {"msgtype": "m.text", "body": "after-restart"})
            check("watch send right after a restart works (%.1fs)" % (time.time() - t0), st == 200, (st, d6))
            await settle(bob, rounds=3)
            st, raw6 = await req(http, "GET", HS + "/_matrix/client/v3/rooms/%s/event/%s" % (
                quote(room, safe=""), quote(d6.get("event_id", "x"), safe="")), bob.access_token)
            dec6 = bob.decrypt_event(MegolmEvent.from_dict(dict(raw6, room_id=room))) if st == 200 else None
            check("the other person can read it",
                  getattr(dec6, "source", {}).get("content", {}).get("body") == "after-restart", dec6)
        finally:
            proc.terminate()
            proc.wait()
            print("--- bridge log (tail) ---")
            print(open(os.path.join(tmp, "bridge.log")).read()[-1500:])
        for c in (phone, bob):
            await c.close()
    print("\n%d passed, %d failed" % (len(passed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    asyncio.run(main())
