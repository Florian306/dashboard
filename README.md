# Mein Digitalarchiv – Control Center

Schlankes, selbst gehostetes Dashboard für `mein-digitalarchiv.de` mit:
- Login-Schutz (Session-Cookie, Rate-Limiting)
- Live-Serverinfos (CPU, RAM, Swap, Speicher, Uptime, Kernel)
- Live-Status aller Docker-Container (read-only über `docker.sock:ro`)
- Projekt-Karten mit Online-Indikatoren

## Konfiguration
`.env` anlegen (nicht committen!):
```env
ADMIN_USER=admin
ADMIN_PASSWORD=dein-starkes-passwort
SESSION_SECRET=langer-zufallswert
```

## Starten
```bash
docker compose up -d --build
```
