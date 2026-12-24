# AuditDeck scan server

This server runs the scans that clients have signed for. It asks AuditDeck for a job, runs one free
scanner against the approved addresses, sends back the result and deletes everything it made.

It holds no customer data and no passwords of AuditDeck. AuditDeck never connects to it.

## 1. Before you rent it

- **Use a separate server.** Never the one that runs AuditDeck: a complaint about scanning could take
  the app offline, and the scan program has full control over its own server.
- **Ask the provider for written permission first.** The client's signature does not bind the hosting
  company. Do not use Hetzner: its cloud terms forbid scanning other networks, without exception.
  Akamai (Linode) requires written permission beforehand. Read the current terms yourself, because
  they change.
- **One fixed public IPv4 address**, 2 CPUs, 4 GB of memory and 20 GB of disk. Clients sign for the
  address, so it must not change.
- Check your local law and your insurance for security testing.

## 2. Prepare the server

Use a current Ubuntu LTS or Debian release and install Docker Engine with the Compose plugin
(<https://docs.docker.com/engine/install/>). Then make sure of the following:

- **Nothing else runs here.** The scan program uses the Docker socket, which is the same as root on
  this server. That is acceptable only because there is nothing else to reach.
- **No incoming traffic except SSH with keys.** Block every other port in the provider's firewall and
  turn off password logins (`PasswordAuthentication no` in the SSH server's settings).
- **Security updates install themselves** (`apt install unattended-upgrades`).
- The clock is right (`timedatectl` says "System clock synchronized: yes"). Scan hours depend on it.

## 3. Install

```bash
git clone https://github.com/chouriat/auditdeck.git
cd auditdeck/deploy/scan-server
cp scan-server.env.example .env
chmod 600 .env                             # then fill in the values
docker compose --profile tools build       # the firewall and the scanners
docker compose up -d --build               # the scan program
docker compose logs -f worker              # shows "started"
```

| Setting                   | Value                                                                     |
| ------------------------- | ------------------------------------------------------------------------- |
| `AUDITDECK_URL`           | The address of AuditDeck, starting with `https://`                        |
| `SCAN_WORKER_TOKEN`       | A shared secret: `openssl rand -hex 32`. Use the same value on AuditDeck. |
| `SCAN_SOURCE_IP`          | This server's public IPv4 address. Use the same value on AuditDeck.       |
| `SCAN_WORKER_PRIVATE_KEY` | Only for scans behind a login, see below                                  |

On the AuditDeck server, set `SCAN_WORKER_TOKEN`, `SCAN_SOURCE_IP` and `SCAN_ORG_IDS`
(`docs/DEPLOYMENT.md`, "Automated scanning").

### Scans behind a login (optional)

An auditor can paste one request header of a test account. AuditDeck encrypts it with a public key,
and only this server can open it. Make the key pair here:

```bash
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out scan-key.pem
openssl pkey -in scan-key.pem -outform DER | base64 -w0; echo           # SCAN_WORKER_PRIVATE_KEY, here
openssl pkey -in scan-key.pem -pubout -outform DER | base64 -w0; echo   # SCAN_WORKER_PUBLIC_KEY, on AuditDeck
rm scan-key.pem
```

Put the first line in `.env` on this server and the second one in the settings of AuditDeck, then
restart both. Never copy the private key to the AuditDeck server.

To replace the key pair, wait until no scan is waiting, and repeat these steps.

## 4. Try it on your own site

Create an audit for **a site you own**, sign its rules of engagement and run every kind of scan you
plan to offer. Look at the site's log: each request carries an `X-AuditDeck-Scan` header, comes from
this server's address and stays under the signed speed. Press stop once and check that the requests
end within 15 seconds. Only then scan a client's site.

## How a scan is kept inside its limits

Each scan gets two containers. The first one, the gate, holds a firewall that drops everything except
the approved addresses and ports. The scanner runs in the second one, behind that firewall, and has no
right to change it. A name that is not approved cannot even be looked up.

Website scans (ZAP) keep the pages they visit in a temporary folder on this server's disk, because a
site can be larger than memory. The folder is deleted when the scan ends. Turn on disk encryption if
your provider offers it. The other scanners write to memory only.

In a scan behind a login, those pages and the test account's header are in that folder too. The
header goes to one site only: the one of the page that the auditor chose for the check. Before the
results leave this server, the header value and every token and cookie value in it are replaced with
`[redacted]`.

If the scan program dies or loses contact with AuditDeck, the scan ends within 75 seconds. When the
program starts, it removes whatever an earlier scan left behind.

## Update

```bash
git pull
docker compose --profile tools build
docker compose up -d --build
```

A running scan is ended by the update and shows as failed in AuditDeck. Start it again.

## Stop all scanning at once

`docker compose down` on this server, or remove `SCAN_WORKER_TOKEN` on the AuditDeck server.
