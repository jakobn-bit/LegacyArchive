# PostgreSQL conversion for archive platform

Dette oppsettet lar deg beholde dagens frontend og bytte backend-lagring fra JSON-filer til PostgreSQL.

## Filer

- `server.postgres.js` - ny backend som bruker PostgreSQL
- `schema.sql` - databaseschema
- `docker-compose.yml` - lokal PostgreSQL
- `.env.example` - miljøvariabler
- `migrate-json-to-postgres.js` - migrerer eksisterende `data/archives.json` og entity-filer til PostgreSQL
- `package.postgres.json` - dependencies/scripts du kan merge inn i din `package.json`

## Kom i gang lokalt

1. Kopier filene inn i prosjektmappen.
2. Kopier `.env.example` til `.env`.
3. Start PostgreSQL:

```bash
docker compose up -d
```

4. Installer dependencies:

```bash
npm install express cors multer xlsx pg dotenv
```

5. Start ny backend:

```bash
node server.postgres.js
```

Frontend kan fortsatt bruke `http://localhost:3001/api/...`.

## Migrer eksisterende JSON-data

Hvis du har dagens `data/`-mappe i prosjektroten:

```bash
node migrate-json-to-postgres.js
```

Hvis `data/` ligger et annet sted:

```bash
DATA_DIR=/path/to/data node migrate-json-to-postgres.js
```

## Viktig

Denne versjonen bevarer API-kontrakten mest mulig lik dagens frontend:

- `GET /api/archives`
- `POST /api/archives`
- `GET /api/archives/:archiveId/entities/:fileName`
- `POST /api/import/analyze`
- `POST /api/import/analyze-excel`
- `POST /api/archives/:archiveId/upload-entity`
- `POST /api/archives/:archiveId/upload-entities`
- `POST /api/archives/:archiveId/import-excel`

Neste steg etter dette bør være server-side pagination/filter/sort for store datamengder.
