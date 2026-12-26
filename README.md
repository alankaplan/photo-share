# Photo Share

Send photos privately from one browser to another. You choose who gets each photo, and nobody else, including
whoever runs the server, can view it. There is no central photo library, and no app to install.

## How it works

1. Pick photos and the people who should get them.
2. If someone is online, the photos go straight from your browser to theirs.
3. Otherwise they wait, encrypted, in a **drop-off** on the server. Each one is deleted as soon as everyone has
   collected it, or after 7 days.

After that the photos exist only on your device and theirs. The *Sent* page shows what happened to each one.

- **Direct only.** Tick this when sending and the photo never touches the server. It is sent when you both have the site open.
- **Changing your mind.** Before delivery you can cancel. After delivery you can ask the other person's app to
  delete the photo; that cannot remove a copy they saved, and a modified app could ignore it.
- **Save what you want to keep.** Received photos live in one browser on one device. Browsers can clear that
  storage, especially Safari, so the app reminds you to save them.
- **Invitation only.** The administrator (the first account) creates one-time links, valid for 7 days.
- **Passkeys, with a password as backup.** Everyone has a password, for devices whose passkeys cannot unlock encrypted data.
- **Location removed.** Photos are redrawn as JPEG (up to 4096 px on the long side), which drops GPS and camera details.

Sending and receiving only happen while the site is open.

## Try it on your computer

Needs [Node.js](https://nodejs.org) 22.13 or newer. There are no packages to install.

```sh
npm start
```

Open the one-time link it prints to create the administrator account. To try sending, open an invitation link in a
different browser or a private window.

## Put it online

Other people can only reach it once it runs on a server with **HTTPS**; browsers disable the encryption
features on plain `http://`. With Docker on a small server, and a domain name pointing at it:

```sh
DOMAIN=photos.example.com docker compose up -d
docker compose logs app     # shows the one-time administrator link
```

Open TCP ports 80 and 443 and **UDP port 3478** in the firewall. Caddy obtains the HTTPS certificate automatically.
The UDP port runs a small STUN service that tells browsers their public address so they can connect directly. If it is
blocked, most photos simply go through the drop-off.

On another host, use the `Dockerfile` with a persistent disk at `/data`, and set `BASE_URL`. Passkeys belong to one
domain: if you move to another, people sign in with their password and add new ones.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST`, `PORT` | `127.0.0.1`, `3000` | Address to listen on |
| `BASE_URL` | `http://localhost:PORT` | Public address. **Must match what people type**, or passkeys will not work |
| `DATA_DIR` | `data` | Accounts and the drop-off. **Back this up**, with the app stopped |
| `QUOTA_MB` | `1024` | How much one person can have waiting in the drop-off |
| `STUN_PORT` | `3478` | UDP port of the built-in STUN service; `0` turns it off |
| `STUN_URL` | | Use another STUN server instead, such as `stun:stun.example.com:3478`. It sees members' IP addresses |
| `TRUSTED_PROXIES` | `0` | Number of reverse proxies in front, so rate limits see real addresses |

Run a single copy of the server: live connections are kept in its memory.

## Security design

- Each photo is encrypted in the browser with its own AES-256-GCM key. That key is encrypted separately for
  each recipient with their RSA-3072 public key. This applies to direct sending too.
- Photos stay encrypted in the browser's storage, and cannot be opened after signing out.
- Private keys are stored on the server only in encrypted form, under a key derived from the password
  (PBKDF2, 600,000 rounds). The password itself is never sent.
- A passkey unlocks its own encrypted copy of the private key, using a secret from the WebAuthn PRF extension that
  never leaves the browser. Adding one requires the password.
- The server also checks access on every request, so non-recipients cannot download even the encrypted file.
- Sessions use HttpOnly, SameSite=Strict cookies; sign-in is rate limited; a strict Content Security Policy
  blocks injected scripts; there are no third-party dependencies.

Limits to know about:

- **A forgotten password can only be reset with the recovery code** shown at sign-up. Someone who loses both, and
  has no working passkey, can no longer open photos they have not saved.
- A direct connection can reveal your IP address to the other person. Turn off *Allow direct connections* on the
  Account page to always use the drop-off.
- The server can see usernames, who connects to or leaves photos for whom, when, and drop-off file sizes. It cannot
  see pictures or captions. It keeps drop-off results for 30 days so senders can see them.
- Every member can see the list of usernames and send to anyone on it.
- The server delivers the app's code, so someone who takes over the server could serve altered code. Keep it
  updated. People can compare security codes (on the People and Account pages) to detect swapped keys.
- This has not had an independent security audit.

## Code

| File | Role |
| --- | --- |
| `server.js` | Accounts, introductions between browsers, drop-off, STUN |
| `public/crypto.js` | All encryption |
| `public/courier.js` | Sending and receiving in the background, delivery states |
| `public/direct.js` | Browser-to-browser transfer (WebRTC) |
| `public/store.js` | Encrypted photos in the browser (IndexedDB) |
| `public/app.js` | User interface |

## Tests

```sh
npm test
```
