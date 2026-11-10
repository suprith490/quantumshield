# QuantumShield — Deployment Guide (Module 14)

Getting the platform off your laptop and onto a real Ubuntu server, with
HTTPS, on a domain name.

Read the *why* boxes rather than only copying commands — deployment questions
in interviews are almost always "why did you do it that way?", not "what did
you type?".

---

## 0. What you are building

```
                    Internet
                        │
                        ▼  :443 (HTTPS)
        ┌───────────────────────────────────┐
        │  Ubuntu server                    │
        │                                   │
        │  ┌─────────────────────────────┐  │
        │  │ NGINX (host)                │  │  TLS terminates here
        │  │  · Let's Encrypt cert       │  │
        │  │  · redirects :80 → :443     │  │
        │  └──────────────┬──────────────┘  │
        │                 │ :8080 (plain HTTP, loopback only)
        │  ┌──────────────▼──────────────┐  │
        │  │ Docker Compose stack        │  │
        │  │                             │  │
        │  │  frontend (NGINX + React)   │  │
        │  │      │ /api/   │ /ws/       │  │
        │  │      ▼         ▼            │  │
        │  │  backend (Spring Boot)      │  │
        │  │      │              │       │  │
        │  │  postgres        redis      │  │
        │  └─────────────────────────────┘  │
        └───────────────────────────────────┘
```

**Why two layers of NGINX?** They do different jobs. The one *inside* Compose
serves the React bundle and routes `/api` to Spring — it is part of the
application and ships with it. The one *on the host* owns the public
certificate and the domain. Keeping TLS on the host means renewing a
certificate never requires rebuilding an application image, and if you later
add a second app to this server it can share the same certificate machinery.

---

## 1. Server prerequisites

Any Ubuntu 22.04 or 24.04 box: a €5/month VPS (Hetzner, DigitalOcean, Linode),
an AWS EC2 `t3.small`, or an Oracle Cloud always-free instance.

**Minimum sensible size: 2 GB RAM.** The JVM, Postgres, Redis and two NGINX
processes will technically start in 1 GB and then get OOM-killed the first
time somebody runs an ML-KEM benchmark.

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y ca-certificates curl git ufw
```

### Install Docker

```bash
# Docker's official repository — the version in Ubuntu's default repos is
# usually old enough to lack `docker compose` as a subcommand.
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io \
                    docker-buildx-plugin docker-compose-plugin

# Lets you run docker without sudo. Log out and back in for it to take effect.
sudo usermod -aG docker $USER
```

> **Security note worth understanding:** adding yourself to the `docker` group
> is effectively granting passwordless root. Anyone in that group can start a
> container that mounts the host's root filesystem and edit anything on it.
> That is an accepted trade-off on a server where you are already the admin —
> but it is why you never add a shared/CI user to that group casually.

### Firewall

```bash
sudo ufw allow OpenSSH
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw enable
sudo ufw status
```

Only SSH and HTTP(S) are open. Postgres (5432) and Redis (6379) are *not* —
and `docker-compose.yml` deliberately does not publish them either, so they
are reachable only from inside the Docker network.

> **Why this matters more than it sounds:** an exposed Redis with no password
> is one of the most reliably exploited misconfigurations on the internet.
> Automated scanners find one within hours of it being opened. Defence in
> depth means both the firewall *and* the compose file have to be wrong before
> you are exposed.

---

## 2. Deploy the application

```bash
git clone https://github.com/<your-username>/quantumshield.git
cd quantumshield

cp .env.example .env
nano .env
```

Generate real secrets — do not deploy the example values:

```bash
openssl rand -base64 32   # → JWT_SECRET
openssl rand -base64 24   # → POSTGRES_PASSWORD
```

Set `HTTP_PORT=8080` in `.env`. The stack then listens on `127.0.0.1:8080`
and the host NGINX proxies to it, instead of the stack fighting NGINX for
port 80.

```bash
docker compose up -d --build
docker compose ps        # every service should read "healthy"
docker compose logs -f backend
```

Verify locally on the server before involving DNS:

```bash
curl -s localhost:8080/api/actuator/health   # {"status":"UP"}
curl -s localhost:8080/ | head -5            # the React index.html
```

---

## 3. Host NGINX + HTTPS

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
```

Point your domain's DNS **A record** at the server's IP first and wait for it
to propagate (`dig +short yourdomain.com`) — Let's Encrypt validates by making
an HTTP request to your domain, so it must already resolve.

Create `/etc/nginx/sites-available/quantumshield`:

```nginx
server {
    listen 80;
    server_name yourdomain.com www.yourdomain.com;

    location / {
        proxy_pass http://127.0.0.1:8080;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        # Preserves the original client IP through BOTH proxy hops. Drop this
        # and the rate limiter sees every request as coming from 127.0.0.1 —
        # one "client" for the whole internet, so it throttles all your users
        # together and blocks nobody usefully.
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket upgrade must survive this hop too, or secure chat dies
        # with a 400 at the outer proxy.
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection "upgrade";

        client_max_body_size 50m;   # must match the file-encryption limit
        proxy_read_timeout   300s;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/quantumshield /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t          # ALWAYS test before reloading
sudo systemctl reload nginx
```

### Enable HTTPS

```bash
sudo certbot --nginx -d yourdomain.com -d www.yourdomain.com
```

Certbot edits the config in place to add the certificate, and installs a
systemd timer that renews it automatically (certificates last 90 days).

```bash
sudo certbot renew --dry-run   # prove renewal works before it matters
```

> **Why HTTPS is not optional for this project specifically:** JWTs travel in
> the `Authorization` header, and the WebSocket handshake carries the token in
> the **query string**. Over plain HTTP, anyone on the same network — a café
> Wi-Fi, a compromised router — reads both and impersonates the user
> completely. A platform whose entire subject is cryptography being served
> over cleartext is also the first thing an examiner will notice.

---

## 4. Updating a running deployment

```bash
cd ~/quantumshield
git pull
docker compose up -d --build
```

Compose recreates only containers whose image actually changed. Postgres and
Redis keep running, and their named volumes mean **no data is lost**.

Rollback:

```bash
git log --oneline -10
git checkout <previous-commit-sha>
docker compose up -d --build
```

---

## 5. Operating it

```bash
docker compose ps                     # health of every service
docker compose logs -f backend        # follow backend logs
docker compose logs --tail=100 nginx
docker stats                          # live CPU/memory per container
docker compose restart backend
docker compose down                   # stop (volumes preserved)
```

**`docker compose down -v` deletes the volumes and therefore the entire
database.** There is no confirmation prompt.

### Database backups

Nothing above protects you from a disk failure or a bad migration. A backup
you have never restored is a hypothesis, not a backup — test the restore path
at least once.

```bash
# Back up
docker compose exec -T postgres pg_dump -U quantumshield quantumshield \
  | gzip > backup-$(date +%F).sql.gz

# Restore
gunzip -c backup-2026-08-14.sql.gz \
  | docker compose exec -T postgres psql -U quantumshield quantumshield
```

Automate it with cron:

```bash
crontab -e
# 02:00 daily, keeping 7 days of history
0 2 * * * cd ~/quantumshield && docker compose exec -T postgres pg_dump -U quantumshield quantumshield | gzip > ~/backups/qs-$(date +\%F).sql.gz && find ~/backups -name 'qs-*.sql.gz' -mtime +7 -delete
```

---

## 6. Continuous deployment (optional)

`.github/workflows/ci.yml` already builds and tests everything on each push.
To also deploy automatically, add a second workflow that SSHes in and pulls:

```yaml
name: Deploy
on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: ubuntu-latest
    # Only deploy if CI passed — never ship a red build.
    needs: []
    steps:
      - uses: appleboy/ssh-action@v1
        with:
          host: ${{ secrets.SERVER_HOST }}
          username: ${{ secrets.SERVER_USER }}
          key: ${{ secrets.SERVER_SSH_KEY }}
          script: |
            cd ~/quantumshield
            git pull origin main
            docker compose up -d --build
            docker image prune -f
```

Add `SERVER_HOST`, `SERVER_USER` and `SERVER_SSH_KEY` under
**Settings → Secrets and variables → Actions**. Secrets are write-only: GitHub
masks them in logs and you cannot read them back after saving.

> Use a **dedicated deploy key**, not your personal SSH key. If the repository
> is ever compromised, you revoke one key on one server instead of rotating
> the key that opens every machine you own.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `backend` restarts forever | `JWT_SECRET` missing from `.env` | Set it — `application-docker.properties` has no fallback on purpose |
| `502 Bad Gateway` | Stack not up, or wrong `HTTP_PORT` | `docker compose ps`; confirm `.env` port matches the host NGINX `proxy_pass` |
| API calls 404 | Trailing slash dropped from `proxy_pass` | Must be `http://backend:9797/` — the slash strips the `/api` prefix |
| Chat won't connect | `Upgrade` headers missing at a hop | Both NGINX layers need the four WebSocket lines |
| Login works, refresh 401s | Server clock skew | `timedatectl set-ntp true` — JWT expiry is absolute time |
| `413 Request Entity Too Large` | File over NGINX's cap | Raise `client_max_body_size` in **both** NGINX configs |
| Rate limiter blocks everyone at once | `X-Forwarded-For` not forwarded | Add it to the host NGINX config |
| Out of disk | Old images accumulate | `docker system prune -a --volumes` (⚠ reads volumes too — check first) |

---

## 8. Production hardening checklist

Honest framing: the setup above is solid for a college deployment and a
portfolio demo. Real production would additionally want:

- [ ] **Flyway/Liquibase migrations** instead of `ddl-auto=update` — reviewable, versioned schema changes
- [ ] **Secrets manager** (AWS Secrets Manager, Vault) instead of a `.env` file on disk
- [ ] **Log aggregation** — `docker compose logs` does not survive `docker compose down`
- [ ] **Monitoring/alerting** — Prometheus scraping `/actuator/prometheus`, Grafana dashboards
- [ ] **`fail2ban`** on SSH, plus key-only authentication (`PasswordAuthentication no`)
- [ ] **Automatic security updates** — `unattended-upgrades`
- [ ] **Non-root containers everywhere** — the backend already does this; Postgres/Redis images need review
- [ ] **Resource limits** in compose (`deploy.resources.limits`) so one container cannot starve the host
- [ ] **A tested restore**, not just a backup

Being able to *name what is missing* is a stronger answer in a viva than
claiming the deployment is production-grade. It shows you know where the line
is.
