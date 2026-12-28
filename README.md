# Bechedaw.com — Backend (`app/`)

Express + Better Auth (MongoDB, JWT) API for the Bechedaw marketplace. See the root `README.md` for the full feature/API/env documentation.

```bash
npm install
npm run dev     # starts local MongoDB (npm, persistent in ./data/db) + API on http://localhost:8000
npm run seed    # demo categories/listings + test accounts (dev only; run in a 2nd terminal while `npm run dev` is up)
npm run db      # local MongoDB only (mongodb-memory-server, port 27017) — `npm run dev:api` runs just the API against it
npm start       # production (API only, uses Atlas MONGODB_URI from hosting env)
```
Local DB: no MongoDB/Docker install needed — `mongodb-memory-server` runs the DB via npm and stores data in `./data/db` (gitignored). First `npm run dev` downloads the mongod binary once (~1 min). Local `.env` uses `MONGODB_URI=mongodb://127.0.0.1:27017/bechedaw`; production/Vercel uses the Atlas `mongodb+srv://...` URI. Test logins after seeding: `admin@bechedaw.test/Admin123`, `buyer@bechedaw.test/Buyer123`, `seller@bechedaw.test/Seller123`.
Env: copy `.env.example` to `.env` (MongoDB, Better Auth, Stripe secret, Gemini, ImgBB — all server-only).
