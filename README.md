# Grocercy Production Scaffold

## Backend (Express + SQLite + JWT)

1. cd backend
2. Copy .env.example to .env and edit values
3. npm install
4. npm run start

API will run on http://localhost:8080

## Frontend (Single HTML)

For local dev, serve the root directory with any static server (to avoid CORS/referrer issues), e.g. VS Code Live Server or:

```
npx http-server -p 5500
```

Then open http://localhost:5500/grocercy/grorcy.html

Set FRONTEND_ORIGIN in backend .env accordingly.


