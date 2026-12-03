#!/usr/bin/env python3
"""Messenger Chat bridge - lets the watch read and send end-to-end encrypted
Matrix chats.

The watch cannot do Matrix encryption itself (no Olm/Megolm on a watch), so
this runs next to your homeserver as one more device of YOUR account - like
an Element session that never closes. The watch talks to this bridge exactly
as it would talk to the homeserver (same Matrix client API, same login), and
the bridge:

  * passes every request through to your homeserver unchanged,
  * decrypts encrypted messages in the replies (/sync, /messages, ...) before
    they reach the watch,
  * encrypts what the watch sends into encrypted chats.

Only YOUR account can use it: every request's access token is checked with
the homeserver, and tokens of any other user are refused. Plain text exists
only here and on your watch, as it would on any of your own devices.

Run setup_bridge.py once first (it logs in, verifies this device with your
recovery key and restores your key backup). Then: python3 bridge.py
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import sqlite3
import sys
import time
import uuid
from urllib.parse import quote

import aiohttp
from aiohttp import web
from nio import AsyncClient, AsyncClientConfig, ForwardedRoomKeyEvent, RoomKeyEvent
from nio.crypto.sessions import InboundGroupSession

import e2ee

VERSION = "2.0.0"
HOME = os.environ.get("MCB_HOME") or os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HOME, "state")
log = logging.getLogger("bridge")

MEGOLM = "m.megolm.v1.aes-sha2"
UNDECRYPTABLE_BODY = "\U0001F512 Can't decrypt this message (no key for it yet)"
WHOAMI_TTL = 600           # seconds a checked token is trusted
KEY_WAIT = 1.5             # seconds to wait for a just-sent room key to arrive
BACKUP_MISS_TTL = 60       # don't re-ask the backup for a missing key for this long

RE_SYNC = re.compile(r"^/_matrix/client/(?:v3|r0)/sync$")
RE_MESSAGES = re.compile(r"^/_matrix/client/(?:v3|r0|v1)/rooms/([^/]+)/messages$")
RE_CONTEXT = re.compile(r"^/_matrix/client/(?:v3|r0)/rooms/([^/]+)/context/[^/]+$")
RE_EVENT = re.compile(r"^/_matrix/client/(?:v3|r0)/rooms/([^/]+)/event/[^/]+$")
RE_RELATIONS = re.compile(r"^/_matrix/client/(?:v1|v3|unstable)/rooms/([^/]+)/relations/.+$")
RE_NOTIFS = re.compile(r"^/_matrix/client/(?:v3|r0)/notifications$")
RE_SEND = re.compile(r"^/_matrix/client/(?:v3|r0)/rooms/([^/]+)/send/([^/]+)/([^/]+)$")
RE_LOGIN = re.compile(r"^/_matrix/client/(?:v3|r0)/login$")
OPEN_PATHS = re.compile(r"^/_matrix/client/(?:versions|(?:v3|r0)/login)$")
HOP_HEADERS = {"connection", "keep-alive", "transfer-encoding", "content-encoding",
               "content-length", "upgrade", "proxy-authenticate", "proxy-authorization", "te",
               "trailer", "server", "date"}


def load_json(name, default=None):
    path = os.path.join(STATE, name)
    if not os.path.exists(path):
        return default
    with open(path) as f:
        return json.load(f)


def save_json(name, data):
    os.makedirs(STATE, exist_ok=True)
    path = os.path.join(STATE, name)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


def types_match(t, allowed):
    for a in allowed:
        if a == t or (a.endswith("*") and t.startswith(a[:-1])):
            return True
    return False


class Crypto:
    """The bridge's own Matrix device: holds the keys, decrypts, encrypts."""

    def __init__(self, cfg, creds, secrets):
        self.keys_lock = asyncio.Lock()
        self.share_locks = {}
        self.hs = cfg["homeserver"].rstrip("/")
        self.user_id = creds["user_id"]
        self.device_id = creds["device_id"]
        self.token = creds["access_token"]
        self.secrets = secrets or {}
        os.makedirs(os.path.join(STATE, "nio_store"), exist_ok=True)
        conf = AsyncClientConfig(store_sync_tokens=True, encryption_enabled=True)
        self.client = AsyncClient(self.hs, self.user_id, device_id=self.device_id,
                                  store_path=os.path.join(STATE, "nio_store"), config=conf)
        self.client.restore_login(self.user_id, self.device_id, self.token)
        self.client.add_to_device_callback(self._on_key, (RoomKeyEvent, ForwardedRoomKeyEvent))
        self.key_arrived = asyncio.Event()
        self.synced_once = asyncio.Event()
        self.http = None
        self.backup_pk = None
        if self.secrets.get("backup_key"):
            self.backup_pk = e2ee.pk_decryption_from_private(e2ee.b64d(self.secrets["backup_key"]))
        self._backup_miss = {}
        self._requested = set()
        self._seen_index = {}
        self.last_sync = 0
        self.verified = None

    # ---- lifecycle ----------------------------------------------------------

    async def start(self):
        self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60))
        asyncio.create_task(self._sync_loop())
        asyncio.create_task(self._startup_checks())

    async def _sync_loop(self):
        flt = {"presence": {"types": []}, "account_data": {"types": []},
               "room": {"timeline": {"limit": 5}, "ephemeral": {"types": []},
                        "account_data": {"types": []}}}
        # nio keeps only the sync position on disk, not the chats themselves.
        # Resuming from that position after a restart would leave every quiet
        # chat unknown (the watch's sends to it then fail with 503 and stay
        # queued), so the first sync asks for every chat's full state again.
        full = True
        while True:
            try:
                resp = await self.client.sync(timeout=30000, sync_filter=flt,
                                              set_presence="offline", full_state=full or None)
                if hasattr(resp, "next_batch"):
                    self.last_sync = time.time()
                    if full:
                        log.info("loaded %d chat(s)", len(self.client.rooms))
                    full = False
                    self.synced_once.set()
                else:
                    log.warning("own sync failed: %s", getattr(resp, "message", resp))
                    await asyncio.sleep(5)
                    continue
                # What sync_forever does between rounds: keep our device keys,
                # other people's device lists and pending key shares current.
                if self.client.should_upload_keys:
                    await self.client.keys_upload()
                async with self.keys_lock:
                    if self.client.should_query_keys:
                        await self.client.keys_query()
                    if self.client.should_claim_keys:
                        await self.client.keys_claim(self.client.get_users_for_key_claiming())
                await self.client.send_to_device_messages()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # never let the key loop die
                log.warning("own sync error: %r", e)
                await asyncio.sleep(5)

    async def _startup_checks(self):
        await self.synced_once.wait()
        self.verified = await self.is_cross_signed()
        if not self.verified:
            log.warning("This bridge device is NOT verified - run  messenger-chat-bridge recovery  "
                        "(or setup_bridge.py --recovery-only) with your recovery key, or other people's apps may stop sending it keys.")
        if self.backup_pk:
            n = await self.restore_backup()
            log.info("key backup: %d new room keys imported", n)

    def _on_key(self, event):
        self.key_arrived.set()

    # ---- homeserver helpers -------------------------------------------------

    async def api(self, method, path, body=None, params=None):
        async with self.http.request(method, self.hs + path, json=body, params=params,
                                     headers={"Authorization": "Bearer " + self.token}) as r:
            try:
                data = await r.json(content_type=None)
            except Exception:
                data = None
            return r.status, data

    async def is_cross_signed(self):
        st, d = await self.api("POST", "/_matrix/client/v3/keys/query",
                               {"device_keys": {self.user_id: []}})
        if st != 200:
            return None
        ssk = ((d.get("self_signing_keys") or {}).get(self.user_id) or {}).get("keys") or {}
        dev = ((d.get("device_keys") or {}).get(self.user_id) or {}).get(self.device_id) or {}
        sigs = (dev.get("signatures") or {}).get(self.user_id) or {}
        return any(k in sigs for k in ssk)

    # ---- key backup ---------------------------------------------------------

    def _import(self, room_id, data):
        if data.get("algorithm") != MEGOLM:
            return False
        sess = InboundGroupSession.import_session(
            data["session_key"], data["sender_claimed_keys"]["ed25519"],
            data["sender_key"], room_id, data.get("forwarding_curve25519_key_chain", []))
        existing = self.find_session(room_id, sess.id, data["sender_key"])
        if existing is not None and existing.first_known_index <= sess.first_known_index:
            return False  # what we hold already reads at least as far back
        olm = self.client.olm
        if existing is not None:
            olm.inbound_group_store._entries[room_id][existing.sender_key].pop(sess.id, None)
        olm.inbound_group_store.add(sess)
        olm.store.save_inbound_group_session(sess)
        return True

    async def restore_backup(self):
        """Import every key in the backup we do not have yet."""
        ver = self.secrets.get("backup_version")
        st, d = await self.api("GET", "/_matrix/client/v3/room_keys/keys", params={"version": ver})
        if st != 200 or not isinstance(d, dict):
            log.warning("key backup download failed (%s)", st)
            return 0
        n = 0
        for room_id, room in (d.get("rooms") or {}).items():
            for sid, kd in (room.get("sessions") or {}).items():
                if self.find_session(room_id, sid, None):
                    continue
                try:
                    if self._import(room_id, e2ee.backup_decrypt(self.backup_pk, kd["session_data"])):
                        n += 1
                except Exception as e:
                    log.warning("backup key %s did not import: %r", sid[:8], e)
        return n

    async def from_backup(self, room_id, session_id):
        if not self.backup_pk:
            return False
        k = (room_id, session_id)
        if time.time() - self._backup_miss.get(k, 0) < BACKUP_MISS_TTL:
            return False
        st, d = await self.api(
            "GET", "/_matrix/client/v3/room_keys/keys/%s/%s" % (quote(room_id, safe=""), quote(session_id, safe="")),
            params={"version": self.secrets.get("backup_version")})
        if st == 200 and isinstance(d, dict) and "session_data" in d:
            try:
                return self._import(room_id, e2ee.backup_decrypt(self.backup_pk, d["session_data"]))
            except Exception as e:
                log.warning("backup key did not decrypt: %r", e)
        self._backup_miss[k] = time.time()
        return False

    async def request_key(self, room_id, content):
        """Ask your other verified devices (Element) for a key we lack."""
        sid = content.get("session_id")
        if not sid or sid in self._requested or not content.get("sender_key"):
            return
        self._requested.add(sid)
        body = {"action": "request", "requesting_device_id": self.device_id,
                "request_id": "mcb" + hashlib.sha256(sid.encode()).hexdigest()[:16],
                "body": {"algorithm": MEGOLM, "room_id": room_id, "sender_key": content["sender_key"],
                         "session_id": sid}}
        txn = "mcbkr" + str(int(time.time() * 1000))
        await self.api("PUT", "/_matrix/client/v3/sendToDevice/m.room_key_request/" + txn,
                       {"messages": {self.user_id: {"*": body}}})

    # ---- decryption ---------------------------------------------------------

    def find_session(self, room_id, session_id, sender_key):
        store = self.client.olm.inbound_group_store
        if room_id not in store._entries:
            return None
        if session_id is None:
            return None
        if sender_key:
            s = store.get(room_id, sender_key, session_id)
            if s:
                return s
        for sessions in store._entries[room_id].values():
            if session_id in sessions:
                return sessions[session_id]
        return None

    def try_decrypt(self, room_id, ev):
        """Decrypted copy of `ev`, None if we have no key, False if it is bad."""
        c = ev.get("content") or {}
        if c.get("algorithm") != MEGOLM or "ciphertext" not in c:
            return False
        sess = self.find_session(room_id, c.get("session_id"), c.get("sender_key"))
        if sess is None:
            return None
        try:
            plaintext, index = sess.decrypt(c["ciphertext"])
        except Exception as e:
            # The key we hold starts later than this message (forwarded key
            # with a higher first index): treat as missing, a better one may
            # come from the backup.
            log.info("decrypt failed for %s: %r", ev.get("event_id"), e)
            return None
        if len(self._seen_index) > 5000:
            self._seen_index.clear()
        seen = self._seen_index.setdefault(sess.id, {})
        prev = seen.get(index)
        if prev is not None and prev != ev.get("event_id"):
            log.warning("replayed message index in %s - not shown", ev.get("event_id"))
            return False
        seen[index] = ev.get("event_id")
        try:
            p = json.loads(plaintext)
        except ValueError:
            return False
        if p.get("room_id") not in (None, room_id) or not isinstance(p.get("content"), dict):
            return False
        content = p["content"]
        if "m.relates_to" not in content and "m.relates_to" in c:
            content["m.relates_to"] = c["m.relates_to"]
        out = dict(ev)
        out["type"] = p.get("type", "m.room.message")
        out["content"] = content
        return out

    async def decrypt_events(self, items):
        """items: list of (room_id, event dict). Returns a dict id(ev) -> new event.

        Missing keys are looked for, in order: the key backup, a key that is
        on its way to us right now, and your other devices."""
        result = {}
        missing = []
        for room_id, ev in items:
            if ev.get("type") != "m.room.encrypted" or not ev.get("content"):
                continue
            d = self.try_decrypt(room_id, ev)
            if d is None:
                missing.append((room_id, ev))
            elif d is not False:
                result[id(ev)] = d
        if missing:
            for room_id, ev in missing:
                await self.from_backup(room_id, ev["content"].get("session_id", ""))
            still = []
            for room_id, ev in missing:
                d = self.try_decrypt(room_id, ev)
                if d is None:
                    still.append((room_id, ev))
                elif d is not False:
                    result[id(ev)] = d
            # A key can only be "on its way" for a message sent moments ago;
            # waiting for old ones (a first sync full of history) is pointless.
            fresh = any(time.time() * 1000 - (ev.get("origin_server_ts") or 0) < 120000 for _, ev in still)
            if still and fresh:
                self.key_arrived.clear()
                try:
                    await asyncio.wait_for(self.key_arrived.wait(), KEY_WAIT)
                except asyncio.TimeoutError:
                    pass
            if still:
                for room_id, ev in still:
                    d = self.try_decrypt(room_id, ev)
                    if d is None:
                        log.info("no key for %s in %s", ev.get("event_id"), room_id)
                        await self.request_key(room_id, ev["content"])
                        result[id(ev)] = self._placeholder(ev)
                    elif d is not False:
                        result[id(ev)] = d
        return result

    @staticmethod
    def _placeholder(ev):
        out = dict(ev)
        out["type"] = "m.room.message"
        content = {"msgtype": "m.notice", "body": UNDECRYPTABLE_BODY}
        rel = (ev.get("content") or {}).get("m.relates_to")
        if rel and rel.get("rel_type") == "m.annotation":
            return None  # a reaction we cannot read: drop it, never show it as a message
        out["content"] = content
        return out

    # ---- encryption ---------------------------------------------------------

    async def room_is_encrypted(self, room_id):
        room = self.client.rooms.get(room_id)
        if room is not None:
            return room.encrypted
        st, d = await self.api("GET", "/_matrix/client/v3/rooms/%s/state/m.room.encryption"
                               % quote(room_id, safe=""))
        return st == 200

    async def share_room_key(self, room_id):
        """Send this chat's room key to every device in it, and CHECK that it
        arrived. matrix-nio's own share_group_session ignores a failed
        delivery and still marks the key as shared, so the other person can
        end up unable to read anything the watch sends ("Waiting for this
        message") until the key changes days later. Here a failed delivery is
        retried, and if it still fails the key is thrown away and the send
        fails - the watch keeps the message queued and tries again later."""
        c = self.client
        users = list(c.rooms[room_id].users)
        async with self.keys_lock:
            missing = c.olm.get_missing_sessions(users)
            if missing:
                await c.keys_claim(missing)
        sent = 0
        try:
            for sharing_with, to_device in c.olm.share_group_session_parallel(
                    room_id, users, ignore_unverified_devices=True):
                # Same transaction id on every retry: the server keeps one copy.
                path = "/_matrix/client/v3/sendToDevice/m.room.encrypted/mcbk" + uuid.uuid4().hex
                for attempt in range(3):
                    try:
                        st, d = await self.api("PUT", path, to_device)
                    except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                        st, d = None, repr(e)
                    if st == 200:
                        break
                    log.warning("room key delivery failed (%s %s), retrying", st, d)
                    await asyncio.sleep(1 + 2 * attempt)
                else:
                    raise RuntimeError("could not deliver the room key to %d device(s)" % len(sharing_with))
                c.olm.outbound_group_sessions[room_id].users_shared_with.update(sharing_with)
                sent += len(sharing_with)
        except Exception:
            # Nobody may be left holding a key they never got.
            c.olm.outbound_group_sessions.pop(room_id, None)
            raise
        c.olm.outbound_group_sessions[room_id].shared = True
        return sent

    async def send_encrypted(self, room_id, etype, content, txn):
        c = self.client
        room = c.rooms.get(room_id)
        if room is None and not self.synced_once.is_set():
            # The bridge has just started and is still loading its chats.
            try:
                await asyncio.wait_for(self.synced_once.wait(), 40)
            except asyncio.TimeoutError:
                pass
            room = c.rooms.get(room_id)
        if room is None:
            # Joined a moment ago and our own sync has not caught up yet.
            for _ in range(20):
                await asyncio.sleep(0.5)
                room = c.rooms.get(room_id)
                if room is not None:
                    break
            if room is None:
                return 503, {"errcode": "M_UNKNOWN", "error": "The bridge has not seen this chat yet; try again."}
        if not room.members_synced:
            await c.joined_members(room_id)
        # Everyone's CURRENT devices: a device added since our last look
        # makes nio start a fresh room key, which is then shared below.
        async with self.keys_lock:
            if c.should_query_keys:
                await c.keys_query()
        lock = self.share_locks.setdefault(room_id, asyncio.Lock())
        async with lock:
            if c.olm.should_share_group_session(room_id):
                n = await self.share_room_key(room_id)
                log.info("new room key for %s shared with %d device(s)", room_id, n)
        content = dict(content)
        rel = content.pop("m.relates_to", None)
        _, enc = c.encrypt(room_id, etype, content)
        if rel is not None:
            enc["m.relates_to"] = rel
        log.info("sending encrypted %s to %s (session %s)", etype, room_id, enc.get("session_id", "")[:10])
        return await self.api("PUT", "/_matrix/client/v3/rooms/%s/send/m.room.encrypted/%s"
                              % (quote(room_id, safe=""), quote(txn, safe="")), enc)


class Bridge:
    def __init__(self, cfg, crypto):
        self.cfg = cfg
        self.crypto = crypto
        self.hs = cfg["homeserver"].rstrip("/")
        self.public_url = (cfg.get("public_url") or "").rstrip("/")
        self.owner = crypto.user_id
        self.owner_server = self.owner.split(":", 1)[1]
        self.tokens = {}
        self.http = None
        self.db = sqlite3.connect(os.path.join(STATE, "txns.db"))
        self.db.execute("CREATE TABLE IF NOT EXISTS txns (k TEXT PRIMARY KEY, event_id TEXT, ts REAL)")
        self.db.execute("DELETE FROM txns WHERE ts < ?", (time.time() - 7 * 86400,))
        self.db.commit()
        self.txn_locks = {}

    async def start(self):
        self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=90), auto_decompress=True)

    # ---- auth ---------------------------------------------------------------

    @staticmethod
    def token_of(request):
        h = request.headers.get("Authorization", "")
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        return request.query.get("access_token")

    @staticmethod
    def mx_error(status, errcode, msg):
        return web.json_response({"errcode": errcode, "error": msg}, status=status)

    async def check_owner(self, request):
        """None if this request is from the bridge's owner, else the reply to send."""
        tok = self.token_of(request)
        if not tok:
            return self.mx_error(401, "M_MISSING_TOKEN", "Missing access token")
        key = hashlib.sha256(tok.encode()).hexdigest()
        hit = self.tokens.get(key)
        if hit and hit[1] > time.time():
            user = hit[0]
        else:
            async with self.http.get(self.hs + "/_matrix/client/v3/account/whoami",
                                     headers={"Authorization": "Bearer " + tok}) as r:
                body = await r.read()
                if r.status != 200:
                    # Pass the homeserver's own answer back (401 M_UNKNOWN_TOKEN
                    # is what makes the watch sign in again).
                    return web.Response(body=body, status=r.status, content_type="application/json")
                user = json.loads(body).get("user_id")
            self.tokens[key] = (user, time.time() + WHOAMI_TTL)
        if user != self.owner:
            log.warning("refused a request from %s", user)
            return self.mx_error(403, "M_FORBIDDEN", "This bridge only serves " + self.owner)
        return None

    def login_allowed(self, body):
        try:
            d = json.loads(body or b"{}")
        except ValueError:
            return False
        if d.get("type") != "m.login.password":
            return False
        ident = d.get("identifier") or {}
        user = ident.get("user") if ident.get("type") == "m.id.user" else d.get("user")
        if not user:
            return False
        if not user.startswith("@"):
            user = "@" + user + ":" + self.owner_server
        return user.lower() == self.owner.lower()

    # ---- filters ------------------------------------------------------------

    @staticmethod
    def widen_filter(raw, room_level):
        """Let m.room.encrypted through a filter that lists types, and return
        (new filter text, the original type list or None)."""
        if not raw or not raw.lstrip().startswith("{"):
            return raw, None
        try:
            f = json.loads(raw)
        except ValueError:
            return raw, None
        tl = f.get("room", {}).get("timeline") if room_level else f
        if not isinstance(tl, dict) or not isinstance(tl.get("types"), list):
            return raw, None
        orig = list(tl["types"])
        if not types_match("m.room.encrypted", orig):
            tl["types"] = orig + ["m.room.encrypted"]
        return json.dumps(f, separators=(",", ":")), orig

    # ---- proxy --------------------------------------------------------------

    async def handle(self, request):
        path = request.rel_url.raw_path.split("?")[0]
        if request.method == "GET" and path == "/.well-known/matrix/client" and self.public_url:
            return web.json_response({"m.homeserver": {"base_url": self.public_url}},
                                     headers={"Access-Control-Allow-Origin": "*"})
        if path == "/health":
            return web.json_response({"ok": True, "version": VERSION})
        if not path.startswith("/_matrix/") and path != "/_bridge/status":
            return self.mx_error(404, "M_NOT_FOUND", "Not found")

        body = await request.read()
        if RE_LOGIN.match(path) and request.method == "POST":
            if not self.login_allowed(body):
                return self.mx_error(403, "M_FORBIDDEN", "This bridge only serves " + self.owner)
        elif not OPEN_PATHS.match(path):
            denied = await self.check_owner(request)
            if denied is not None:
                return denied

        if path == "/_bridge/status":
            return await self.status()

        m = RE_SEND.match(path)
        if m and request.method == "PUT":
            return await self.send(request, m, body)

        params = list(request.query.items())
        orig_types = None
        if RE_SYNC.match(path) or RE_MESSAGES.match(path):
            room_level = bool(RE_SYNC.match(path))
            for i, (k, v) in enumerate(params):
                if k == "filter":
                    nv, orig_types = self.widen_filter(v, room_level)
                    params[i] = (k, nv)
        try:
            status, data, raw, ctype = await self.forward(request, params, body)
        except aiohttp.ClientError as e:
            log.warning("homeserver unreachable: %r", e)
            return self.mx_error(502, "M_UNKNOWN", "The bridge cannot reach the homeserver")
        if status == 200 and isinstance(data, dict):
            changed = await self.transform(path, data, orig_types)
            if changed:
                return web.json_response(data, status=status)
        return web.Response(body=raw, status=status, headers={"Content-Type": ctype} if ctype else None)

    async def forward(self, request, params, body):
        headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in HOP_HEADERS and k.lower() != "host"}
        url = self.hs + request.rel_url.raw_path.split("?")[0]
        async with self.http.request(request.method, url, params=params, data=body or None,
                                     headers=headers, allow_redirects=False) as r:
            raw = await r.read()
            ctype = r.headers.get("Content-Type")
            data = None
            if ctype and "json" in ctype:
                try:
                    data = json.loads(raw)
                except ValueError:
                    pass
            return r.status, data, raw, ctype

    async def transform(self, path, data, orig_types):
        """Decrypt every encrypted event in a homeserver reply, in place."""
        lists = []   # (room_id, list of events)
        singles = []  # (room_id, container dict, key)
        if RE_SYNC.match(path):
            for section in ("join", "leave"):
                for rid, room in ((data.get("rooms") or {}).get(section) or {}).items():
                    evs = (room.get("timeline") or {}).get("events")
                    if isinstance(evs, list):
                        lists.append((rid, evs))
        elif RE_MESSAGES.match(path) or RE_RELATIONS.match(path):
            rid = _unq((RE_MESSAGES.match(path) or RE_RELATIONS.match(path)).group(1))
            if isinstance(data.get("chunk"), list):
                lists.append((rid, data["chunk"]))
        elif RE_CONTEXT.match(path):
            rid = _unq(RE_CONTEXT.match(path).group(1))
            for k in ("events_before", "events_after"):
                if isinstance(data.get(k), list):
                    lists.append((rid, data[k]))
            if isinstance(data.get("event"), dict):
                singles.append((rid, data, "event"))
        elif RE_EVENT.match(path):
            rid = _unq(RE_EVENT.match(path).group(1))
            if data.get("type") == "m.room.encrypted":
                d = await self.crypto.decrypt_events([(rid, data)])
                new = d.get(id(data))
                if new:
                    data.clear()
                    data.update(new)
                    return True
            return False
        elif RE_NOTIFS.match(path):
            for n in data.get("notifications") or []:
                if isinstance(n.get("event"), dict) and n.get("room_id"):
                    singles.append((n["room_id"], n, "event"))
        else:
            return False

        items = [(rid, ev) for rid, evs in lists for ev in evs if isinstance(ev, dict)]
        items += [(rid, c[k]) for rid, c, k in singles]
        if not any(ev.get("type") == "m.room.encrypted" for _, ev in items):
            return False
        done = await self.crypto.decrypt_events(items)
        for rid, evs in lists:
            out = []
            for ev in evs:
                new = done.get(id(ev), ev) if isinstance(ev, dict) else ev
                if new is None:
                    continue
                if orig_types is not None and isinstance(new, dict) and not types_match(new.get("type", ""), orig_types):
                    continue
                out.append(new)
            evs[:] = out
        for rid, c, k in singles:
            if id(c[k]) in done and done[id(c[k])] is not None:
                c[k] = done[id(c[k])]
        return True

    async def send(self, request, m, body):
        room_id, etype, txn = _unq(m.group(1)), _unq(m.group(2)), _unq(m.group(3))
        try:
            content = json.loads(body or b"{}")
        except ValueError:
            return self.mx_error(400, "M_NOT_JSON", "Content not JSON")
        if etype == "m.room.encrypted" or not await self.crypto.room_is_encrypted(room_id):
            status, data, raw, ctype = await self.forward(request, list(request.query.items()), body)
            return web.Response(body=raw, status=status, headers={"Content-Type": ctype} if ctype else None)
        # The watch retries a send with the SAME transaction id when it never
        # heard back. Same id -> same event, never a second copy in the chat.
        key = hashlib.sha256((room_id + "\0" + txn).encode()).hexdigest()
        lock = self.txn_locks.setdefault(key, asyncio.Lock())
        async with lock:
            row = self.db.execute("SELECT event_id FROM txns WHERE k=?", (key,)).fetchone()
            if row:
                return web.json_response({"event_id": row[0]})
            t0 = time.time()
            try:
                status, data = await self.crypto.send_encrypted(room_id, etype, content, "mcb" + key[:32])
            except Exception as e:
                log.warning("encrypted send failed after %.1fs: %r", time.time() - t0, e)
                return self.mx_error(500, "M_UNKNOWN", "The bridge could not encrypt this message")
            log.info("send from the watch: HTTP %s in %.1fs", status, time.time() - t0)
            if status == 200 and isinstance(data, dict) and data.get("event_id"):
                self.db.execute("INSERT OR REPLACE INTO txns VALUES (?,?,?)", (key, data["event_id"], time.time()))
                self.db.commit()
            self.txn_locks.pop(key, None)
            return web.json_response(data or {}, status=status)

    async def status(self):
        c = self.crypto
        n = sum(1 for _ in c.client.olm.inbound_group_store) if c.client.olm else 0
        return web.json_response({
            "version": VERSION, "user_id": c.user_id, "device_id": c.device_id,
            "device_verified": c.verified, "room_keys": n,
            "key_backup": bool(c.backup_pk), "last_own_sync": int(c.last_sync)})


def _unq(s):
    from urllib.parse import unquote
    return unquote(s)


async def amain():
    cfg = load_json("config.json")
    creds = load_json("credentials.json")
    if not cfg or not creds:
        sys.exit("Not set up yet: run  python3 setup_bridge.py  first.")
    crypto = Crypto(cfg, creds, load_json("secrets.json", {}))
    await crypto.start()
    bridge = Bridge(cfg, crypto)
    await bridge.start()
    app = web.Application(client_max_size=16 * 1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", bridge.handle)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    host = cfg.get("bind", "127.0.0.1")
    port = int(cfg.get("port", 8765))
    await web.TCPSite(runner, host, port).start()
    log.info("Messenger Chat bridge %s for %s on %s:%d -> %s", VERSION, crypto.user_id, host, port, cfg["homeserver"])
    await asyncio.Event().wait()


if __name__ == "__main__":
    logging.basicConfig(level=os.environ.get("MCB_LOG", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("nio").setLevel(logging.ERROR)
    logging.getLogger("aiohttp.access").setLevel(logging.ERROR)
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        pass
