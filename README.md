# Messenger Chat bridge

The companion server for **Messenger Chat**, a Matrix messenger for Garmin
watches (Connect IQ Store).

Messenger Chat can't read **end-to-end encrypted** Matrix chats by itself.
Garmin watches don't have the cryptography for it. This bridge fixes that.
It runs on a small always-on machine (a Raspberry Pi, or your homeserver's
own box) as **one more device of your own Matrix account**, much like an
Element session that never closes.

```
Watch ──https──▶ bridge ──▶ your homeserver
                  │
                  ├─ decrypts encrypted chats on their way to the watch
                  └─ encrypts what the watch sends into them
```

- **Nothing changes on the watch except one setting.** The bridge speaks the
  normal Matrix client API. The watch signs in through it exactly as it
  would with the homeserver.
- **Only your account can use it.** Every request's access token is checked
  with the homeserver, and anyone else's is refused. That includes signing in.
- **It shows as verified, not red.** Setup signs the bridge's device with
  your own cross-signing key, using your recovery key. Element and other
  apps then trust it and keep sending it room keys. Without this, newer
  Matrix apps stop sharing keys with unverified devices.
- **Old messages too.** With your recovery key it unlocks your key backup,
  so messages from before the bridge existed can be read. When a key is
  missing later, it checks the backup again and asks your other devices.
- **Plain text exists only on the bridge machine and your watch.** That's the
  same as on any of your own devices. The recovery key itself is never
  stored. Only the key-backup key is kept, in `state/secrets.json`, which
  only the service user can read.

## Quick start

You need a small computer that is always on, such as a Raspberry Pi, and
about 10 minutes.

1. **Install Tailscale on it** (free, <https://tailscale.com/download>). That
   gives the bridge a safe internet address your watch can reach.
2. **Copy this line into its terminal and press Enter:**

   ```bash
   curl -fsSL https://raw.githubusercontent.com/avrumibloch-web/messenger-chat-bridge/main/install.sh | bash
   ```

3. **Answer its questions.** Your Matrix username, your password and your
   recovery key, the `EsT… …` key Element gave you. Press Enter to accept
   anything shown in [brackets]. When it asks to turn on Tailscale Funnel, say yes.
   Made a typo? It just asks again.
4. **Copy the address it prints at the end** into the watch app: Garmin
   Connect app › Messenger Chat › Settings › Bridge address. Then sync the
   watch.

That's it. The sections below explain each step in more detail.

## Install (one line)

On the Pi or server, as your normal user (it uses `sudo` where it needs to):

```bash
curl -fsSL https://raw.githubusercontent.com/avrumibloch-web/messenger-chat-bridge/main/install.sh | bash
```

It asks for:

1. **Your Matrix ID.** A bare username means matrix.org, as in the app.
2. **Homeserver address for the bridge.** It's looked up from your Matrix
   ID; just press Enter. If Synapse runs on the same machine, you can type
   `http://localhost:8008` instead.
3. **Your password.** It creates the bridge's device, is used once and isn't
   stored.
4. **Your recovery key** (Element: "Recovery key", the `EsT… …` one), or
   your security passphrase.
5. **The public https address** the watch will use. With Tailscale this is
   suggested for you, for example `https://raspberrypi.tailXXXX.ts.net`.

Nothing shows on screen while you type or paste the password or the
recovery key. That's normal: just paste and press Enter.

**Typed something wrong?** You can always fix it:

- A wrong Matrix ID, homeserver or password just asks again. Press Enter to
  keep an answer that was right, or Ctrl-C to cancel.
- A wrong recovery key also asks again. Press Enter to skip it for now. The
  sign-in is kept either way, and you can enter the key later with
  `messenger-chat-bridge recovery`.
- Signed in to the wrong account? Run `messenger-chat-bridge new-account`
  and sign in to the right one.

It installs to `/opt/messenger-chat-bridge` and runs as the service
`messenger-chat-bridge`, listening on `127.0.0.1:8765`.

**To update,** run the same line again, or `messenger-chat-bridge update`.

### Make it reachable from the watch

Over wifi the watch is on the open internet, so the bridge needs an https
address. The easiest way is Tailscale Funnel:

```bash
sudo tailscale funnel --bg 8765
```

A reverse proxy such as Caddy or nginx with a real certificate works too.
Point it at `http://127.0.0.1:8765`. Garmin watches only talk to https
addresses with valid certificates.

### On the watch

Messenger Chat › Settings › **Bridge** › type the address, for example
`https://raspberrypi.tailXXXX.ts.net`. In the Connect IQ phone app it's
**Bridge address**. Then Sync. The first sync through the bridge loads the
encrypted chats' history again, and this time it's readable. Clear the
address to go back to connecting directly.

If your Matrix ID is on the same domain as the bridge's address, the watch
also finds the bridge by itself. The bridge answers
`/.well-known/matrix/client`.

## Day to day

```bash
messenger-chat-bridge status
```

This shows whether it's running, verified, how many keys it has, and the
key backup state.

| Command | What it does |
|---|---|
| `messenger-chat-bridge logs` | Shows the last log lines. |
| `messenger-chat-bridge recovery` | Enters your recovery key (again), for example if you skipped it, typed the wrong one, or reset your backup. Safe to run any time. |
| `messenger-chat-bridge new-account` | Signs the bridge in to a different Matrix account, for example after signing in to the wrong one, or if its sign-in stopped working. The old account's data is kept. |
| `messenger-chat-bridge update` | Fetches the newest version and restarts. |
| `messenger-chat-bridge rollback-old` | Switches back to the old Chat App bridge, if this replaced one. |
| `messenger-chat-bridge uninstall` | Removes the service. Your keys stay in `/opt/messenger-chat-bridge/state`. |

## Replacing the old Chat App bridge

If `/opt/matrix-watch-bridge` (the old `matrix-watch-bridge` service) is
there, the installer offers to replace it. It takes over the old device's
login and keys, so no password is needed. It stops and disables the old
service and leaves its files untouched. The new bridge uses the same port,
8765, so an existing Tailscale Funnel keeps working. The old **Chat App**
watch app stops working afterwards. Messenger Chat with the Bridge setting
replaces it.

## What it can't do

- It can't read a message whose key none of your devices ever received, and
  nobody else can either. Those show on the watch as "🔒 Can't decrypt this
  message (no key for it yet)".
- If a key arrives only after the watch already fetched the message, the
  watch keeps the placeholder. A message never gets fetched twice.
- Media isn't decrypted. The watch only shows text.

## Files

| File | Purpose |
|---|---|
| `bridge.py` | The service: the proxy plus decryption and encryption. |
| `e2ee.py` | Recovery key, secret storage, key backup and cross-signing. |
| `setup_bridge.py` | One-time setup. `--import-old DIR` takes over an old bridge, `--recovery-only` redoes only the recovery-key step. |
| `install.sh` | The installer and updater. |
| `messenger-chat-bridge` | The day-to-day command. |
| `tests/e2e_local.py` | End-to-end test against a throwaway local Synapse (34 checks). |
| `tests/setup_retry_local.py` | Setup typing mistakes through a real terminal: wrong ID, password, recovery key, Ctrl-C (17 checks). |
| `state/` (created on the machine) | `config.json`, `credentials.json`, `secrets.json`, `nio_store/` (the device's keys) and `txns.db` (send de-duplication). All private to the service user. |

## Running the tests

You need a throwaway Synapse on `http://localhost:18008` with
`registration_shared_secret: "test-secret-local-only"`. Then:

```bash
python3 tests/e2e_local.py
MODE=import python3 tests/e2e_local.py
python3 tests/setup_retry_local.py
```

The second line tests taking over an old bridge.
