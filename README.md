# THE ARENA - CTF platform (Flask)

A "battle" CTF competition platform: real-time scoreboard, flags tied to
battles, a **King** system, **first blood** bonus, and a full admin panel.

![THE ARENA Community - Play page](docs/screenshots/play.png)

> This repository is **THE ARENA Community** - the free, source-available
> edition for **noncommercial** use. A separate, fully commercial **THE ARENA
> Pro** edition also exists. See [Editions](#editions).

## Editions

THE ARENA comes in two editions. **This repository is the Community edition.**

| | Community (this repo) | Pro |
|---|---|---|
| License | PolyForm Noncommercial 1.0.0 (source-available) | Commercial license |
| Price | Free | Paid |
| Source code | Public and modifiable | Not public |
| Noncommercial use (personal, study, nonprofits, your own CTF) | Yes | Yes |
| Commercial use / selling / paid service | **Not allowed** | Yes |
| Support | Community (GitHub issues) | Priority support |
| Advanced features | - | Included (see website) |

- **Community** is everything in this repository: the full platform, free for
  **noncommercial** use under the [PolyForm Noncommercial License](LICENSE).
- **Pro** is a separate, fully commercial product with a commercial license,
  additional features, and support. Learn more or get it: **https://bugpwn.com/contact.html**.

If you need to use THE ARENA **commercially** (sell it, or run a paid service
based on it), the Community license does not allow it - use **THE ARENA Pro**
or contact us for a commercial agreement.

## Features

- **Play (public)** - real-time score graph, current battle info (status,
  countdown, King), scoreboard, and flag submission.
- **Battles** - lifecycle `UPCOMING -> ONGOING -> PAUSED -> END` (automatic
  transitions based on start time and duration), one **King per battle**,
  configurable timezone.
- **Submission** - a flag must belong to the current battle; the input is only
  visible to a player assigned to the battle while it is running.
- **Scoring** - score is derived from submissions (never editable), with a
  **first blood** bonus for the first player to solve a flag in the battle.
- **Admin** - CRUD for Flags / Users / Battles, settings (event name, timezone),
  anti-cheat signals (shared IP, shared account, device fingerprint).
- **Security** - hashed passwords, CSRF on every form, rate limiting + attempt
  log, `HttpOnly`/`SameSite` cookies, expiring sessions.

## Requirements

- Python 3.12+ (to run directly), **or** Docker + Docker Compose.

## Configuration

Copy `.env.example` to `.env` and fill in the values. The real `.env` is **not
committed**.

```bash
cp .env.example .env      # then edit: SECRET_KEY, MySQL credentials, etc.
```

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Signs session cookies. **Required in production.** |
| `DATABASE_URL` | Database to use. Unset -> local SQLite. In Docker: MySQL. |
| `SESSION_COOKIE_SECURE` | `1` when served behind HTTPS. |
| `SESSION_HOURS` | Session lifetime (default 8). |
| `FIRST_BLOOD_BONUS_PCT` | First blood bonus in % (default 20). |

Generate a secret key: `python -c "import secrets; print(secrets.token_urlsafe(48))"`

## Run in production

The default **admin/admin** account is created on first start (change its
password). Two options - **both are production servers** (waitress WSGI, never
the Flask dev server).

### Option A - Directly with Python

```bash
pip install -r requirements.txt
python seed.py            # creates admin/admin (idempotent)
python app.py             # production on 0.0.0.0:80 (waitress)
```

- Port/host: `PORT=8080 HOST=0.0.0.0 python app.py`.
- SQLite by default. For MySQL/MariaDB:
  `DATABASE_URL=mysql+pymysql://user:pass@host/db`.

### Option B - Docker Compose (app + MariaDB)

```bash
docker compose up -d --build
```

- App on port 80, MariaDB with a persistent volume (`mysql_data`).
- Requires a `.env` (secrets are mandatory, otherwise startup is refused).

## Development

The Flask development server (auto-reload + debug) is enabled **only** when
`FLASK_DEBUG=1`:

```bash
FLASK_DEBUG=1 PORT=5000 python app.py
```

> Warning: never set `FLASK_DEBUG=1` in production (the debug console allows
> arbitrary code execution).

## Notes

- First start applies lightweight migrations (columns + backfill), with no
  manual action.
- Assets (Chart.js, Font Awesome, flags) are **self-hosted**: the app works
  without internet access (except IP geolocation, which is optional).
- Jinja2 auto-escaping (anti-XSS) and admin access via `@admin_required`.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and
follow the [Code of Conduct](CODE_OF_CONDUCT.md). Use issues for bugs and
feature requests, and open pull requests against `main`.

## Security

Found a vulnerability? Please report it **privately** through GitHub's private
vulnerability reporting. See [SECURITY.md](SECURITY.md). Do not open a public
issue for security problems.

## License

THE ARENA is **source-available** under the
[PolyForm Noncommercial License 1.0.0](LICENSE). You are free to use, modify,
self-host, and share it for any **noncommercial** purpose (personal use, study,
educational institutions, nonprofits, running your own CTF event, etc.).

**Commercial use** (selling the software or a paid service based on it, or any
use for monetary profit) is **not** permitted with the Community edition. For
commercial use, get **THE ARENA Pro** (https://bugpwn.com/contact.html) or contact the maintainers
(BUG|PWN Team) for a commercial agreement. See [Editions](#editions).

The BUG|PWN Team remains the maintainer of the official repository.
