# Photo Share

Private photo sharing in the browser. You choose who receives each photo, and nobody else, including
whoever runs the server, can view it. People only need a web browser; there is no app to install.

## How it works

- **Invitation only.** The administrator (the first account) creates one-time links, valid for 7 days.
- **Passkeys, with a password as backup.** Sign in with a fingerprint, face or device PIN. Everyone also has a
  password, for devices and browsers whose passkeys cannot unlock encrypted data.
- **Choose recipients per photo.** Tick people when adding photos, and change it later with *Sharing*.
  If you tick nobody, the photo is just for you.
- **Take it back.** Unticking someone, or deleting the photo, removes their access immediately. It cannot
  remove a copy they already saved.
- **Location removed.** Photos are redrawn as JPEG (up to 4096 px on the long side) before upload, which drops
  GPS and camera details. Keep your originals: this is for sharing, not backup.

## Try it on your computer

Needs [Node.js](https://nodejs.org) 22.13 or newer. There are no packages to install.

```sh
npm start
```

Open the one-time link it prints to create the administrator account.

## Put it online

Other people can only reach it once it runs on a server with **HTTPS**; browsers disable the encryption
features on plain `http://`. With Docker on a small server, and a domain name pointing at it:

```sh
DOMAIN=photos.example.com docker compose up -d
docker compose logs app     # shows the one-time administrator link
```

Caddy obtains the HTTPS certificate automatically. On another host, use the `Dockerfile` with a
persistent disk at `/data`, and set `BASE_URL`. Passkeys belong to one domain: if you move to another, people sign in
with their password and add new ones.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST`, `PORT` | `127.0.0.1`, `3000` | Address to listen on |
| `BASE_URL` | `http://localhost:PORT` | Public address. **Must match what people type**, or passkeys will not work |
| `DATA_DIR` | `data` | Database and encrypted photos. **Back this up**, with the app stopped |
| `QUOTA_MB` | `5120` | Storage per person |
| `TRUSTED_PROXIES` | `0` | Number of reverse proxies in front, so rate limits see real addresses |

## Security design

- Each photo is encrypted in the browser with its own AES-256-GCM key. That key is encrypted separately for
  each recipient with their RSA-3072 public key.
- Private keys are stored on the server only in encrypted form, under a key derived from the password
  (PBKDF2, 600,000 rounds). The password itself is never sent.
- A passkey unlocks its own encrypted copy of the private key, using a secret from the WebAuthn PRF extension that
  never leaves the browser. Adding one requires the password.
- The server also checks access on every request, so non-recipients cannot download even the encrypted file.
- Sessions use HttpOnly, SameSite=Strict cookies; sign-in is rate limited; a strict Content Security Policy
  blocks injected scripts; there are no third-party dependencies.

Limits to know about:

- **A forgotten password can only be reset with the recovery code** shown at sign-up. Someone who loses both, and
  has no working passkey, loses the account's photos.
- The server can see usernames, who shares with whom, when, and file sizes. It cannot see pictures or captions.
- Every member can see the list of usernames.
- The server delivers the app's code, so someone who takes over the server could serve altered code. Keep it
  updated. People can compare security codes (on the People and Account pages) to detect swapped keys.
- This has not had an independent security audit.

## Tests

```sh
npm test
```
