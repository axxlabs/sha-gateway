# sha-gateway

The relay between sha apps and the sha computers they belong to (**sha, a self-hosted assistant**). Messages are
end-to-end encrypted between each device and its computer; the gateway only routes ciphertext, relays
encrypted push notifications, and keeps nothing: no database, no message logs, no identifiers in its logs. It
serves no web pages or scripts, so taking it over gives no way to change the app.

<p><img src="docs/encrypted.png" alt="The app, connected through the gateway to a computer: end-to-end encrypted" width="240"></p>

The computer side is [sha-local-llm](https://github.com/axxlabs/sha-local-llm); the app is
[sha-app](https://github.com/axxlabs/sha-app). Website: https://axxlabs.ai/sha/

## What it does

- `/v1/tunnel`: computers connect out to it; both sides prove their keys (the computer pins the gateway's key).
- `/v1/device`: apps connect with a binding certificate and a signature; or join a pairing with a rendezvous
  code (the pairing itself is end-to-end and needs a secret the gateway never sees).
- Tells a computer that asks the address its connection comes from, so its browser can refuse the household's own
  address on the internet. Nothing is kept of it.
- Signs binding certificates on a computer's request. They only route frames; they never make a computer
  trust a device.
- Relays Web Push payloads (already encrypted and authenticated by the computer) to the known push services,
  signed with its VAPID key.
- Passes on problem reports the person chose to send to a private issue tracker, and keeps nothing (below).
- `/.well-known/sha-gateway.json` (public keys, version, source) and `/healthz`.

## Run it locally (development)

```sh
uv sync
scripts/dev.sh        # 127.0.0.1:8700 and a Unix socket for a computer on this machine
```

The signing key and VAPID key are created on first start (mode 0600). Computers pin the signing key, so keep
it: a new key means pairing every device and re-running `sha init` on every computer.

## Self-host

See `deploy/compose.yaml` (gateway + Caddy for TLS). Serve the app (sha-app's `dist/`) from a static host of
your own, separate from the gateway, and list its origin in `SHA_GW_APP_ORIGINS`.

`deploy/hetzner/create.sh` sets up a server on Hetzner Cloud the way the hosted gateway runs: a cloud firewall
(SSH, 80, 443 only), an admin user with your SSH key, no root or password login, automatic security updates,
then the same compose file. Until your DNS name resolves, the gateway is also served as `<ip>.sslip.io`; take it out of `SHA_SITES` once it does (a name in someone else's DNS).
The server keeps itself current: `sha-gateway-update release` (a timer, every minute) tests and builds the
newest signed `release-N` tag and restarts the gateway only once that worked; `sha-gateway-update main <commit>` builds one
commit of `main` for a staging gateway (`SHA_STAGING_DOMAIN` in the `.env`), with keys and a network of its own
and no secrets, only when the developer asks, never on a timer. `sha-gateway-update stable` (its own timer) runs a second
gateway (`SHA_STABLE_DOMAIN`, keys and a network of its own) on the newest signed `stable-N` tag: release N, promoted every Friday at 04:00, London time, by `.github/workflows/promote-stable.yml`. Its key (`deploy/promotion-signers`) is accepted on `stable-N` tags only, and the server builds one only at the commit of a `release-N` signed by a release key. The script and the deploy files it uses are the operator's copies (`/usr/local/bin`,
`/opt/sha-gateway-live`), installed from this repo by hand: nothing a push changes runs outside a container.
A computer set to update by itself matches its gateway's release: the gateway tells each computer its version
when it connects, and just before a release restarts the gateway the script has the running one tell its
connected computers the number that is coming (`python -m sha_gateway.announce <number>`, inside the container).
The number only says which release: a computer fetches it from its own source and checks it with its own keys,
and never goes back to an older one. It never holds up the gateway's update. Until a computer is on the
gateway's release it serves nothing and its app says why (both releases, how the update stands); a computer or
gateway built without a release number is never held back. A computer updated by hand
past its gateway's release waits the same way, until the gateway catches up.

### Problem reports

Computers can pass on a problem report the person previewed and chose to send. The gateway opens it as an issue
(label `report`) in a private GitHub repository, keeps nothing itself, and once an hour deletes closed report
issues and open ones older than 90 days. Set `SHA_GW_REPORTS_REPO` and put a token in the file named by
`SHA_GW_GITHUB_TOKEN_FILE` (issues read/write on that repository; its account must be an admin of it to delete
issues). Without them, reports are off and the app says so.

## Environment

| Variable | Default | |
|---|---|---|
| `SHA_GW_SIGNING_KEY_FILE` | `/run/secrets/sha-gateway-key` | Ed25519 key, created if missing (mode 0600) |
| `SHA_GW_VAPID_KEY_FILE` | `/run/secrets/sha-gateway-vapid.pem` | P-256 key for Web Push (VAPID), created if missing |
| `SHA_GW_VAPID_SUBJECT` | `https://axxlabs.ai/sha/` | Contact URL sent to push services |
| `SHA_GW_PUBLIC_URL` | `http://127.0.0.1:8700` | Advertised in `/.well-known/sha-gateway.json` |
| `SHA_GW_APP_ORIGINS` | the official app and `localhost:5173` | Browser origins allowed to open `/v1/device` |
| `SHA_GW_HOST` / `SHA_GW_PORT` | `127.0.0.1` / `8700` | Listen address |
| `SHA_GW_UNIX_SOCKET` | unset | Also listen on this Unix socket (a computer on the same machine) |
| `SHA_GW_BILLING` | `off` | the only value for now: pricing for the hosted gateway isn't decided |
| `SHA_GW_REPORTS_REPO` | unset | `owner/repo` of the private repository problem reports go to |
| `SHA_GW_GITHUB_TOKEN_FILE` | unset | File holding the GitHub token for that repository |
| `SHA_GW_SOURCE_URL` | upstream repo | Where this gateway's source is, shown to its users. Point it at your own source if you run a modified gateway |
| `SHA_GW_MAX_CONNECTIONS` | `10000` | Open connections in total. When full, those with no pairing are closed first, then those whose pairing is newest |
| `SHA_GW_MAX_CONNECTIONS_PER_SOURCE` | `100` | Open connections from one source (an IPv4 address, or an IPv6 /64) |
| `SHA_GW_UNPAIRED_SECONDS` | `300` | Life of a tunnel with no pairing and no live code. One source holds at most 3 such tunnels, and a connection may send 64 KB messages until it has a pairing, 3 MB after |
| `SHA_GW_FORWARDED_ALLOW_IPS` | private networks | Proxies trusted to name the client's address in `X-Forwarded-For` |

Behind a reverse proxy that doesn't pass the client's address, every client is one source and shares one limit:
let the proxy send `X-Forwarded-For` (and list it in `SHA_GW_FORWARDED_ALLOW_IPS`), or raise the limit.

## Security

See `SECURITY.md` for how to report a vulnerability.

## Licence

Copyright (C) 2026 Axxlabs Limited. PolyForm Noncommercial License 1.0.0: see `LICENSE`. Free for personal use.
Commercial use needs a licence: hello@axxlabs.ai.
