#!/bin/sh
set -e

# En Docker Compose, le service web attend déjà que MySQL soit "healthy"
# (voir docker-compose.yml). Ce court délai couvre les autres cas.
if [ -n "$DATABASE_URL" ]; then
    echo "Waiting for database..."
    sleep 3
fi

# Crée le compte admin par défaut si besoin (idempotent).
python seed.py

# Serveur WSGI de production (waitress) - le même que `python app.py`.
exec waitress-serve --host 0.0.0.0 --port 80 --threads "${WAITRESS_THREADS:-6}" app:app
