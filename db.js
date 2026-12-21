import "dotenv/config";
import dns from "node:dns";
import { MongoClient } from "mongodb";

// Fix MongoDB SRV DNS resolution on networks with flaky resolvers (kept from original server).
dns.setServers(["8.8.8.8", "8.8.4.4"]);

/**
 * Serverless-safe MongoDB singleton.
 *
 * IMPORTANT (Vercel FUNCTION_INVOCATION_FAILED fix): nothing at module scope
 * may throw or await a connection. On Vercel the local `.env` file is NOT
 * deployed (it is gitignored), so a missing/invalid MONGODB_URI — or an
 * unreachable Atlas cluster (IP allowlist) — used to crash the function
 * during cold start, before Express could respond, producing Vercel's
 * opaque "500 FUNCTION_INVOCATION_FAILED" page.
 *
 * Instead: configuration problems are reported via `configError`, the
 * client is connected lazily by `connectDb()` (called per-request by the
 * guard middleware in index.js, with retry on failure), and misconfiguration
 * yields a clean 503 JSON response that names the missing variable.
 */
const rawUri = String(process.env.MONGODB_URI || "")
  .trim()
  .replace(/^"|"$/g, "")
  .trim();

export let configError = null;
let dbName = "pizza-pitha";

if (!rawUri) {
  configError =
    "MONGODB_URI is missing on the server. The local .env file is gitignored and is NOT deployed to Vercel — add MONGODB_URI in Vercel Project Settings > Environment Variables, then redeploy.";
} else {
  try {
    dbName = new URL(rawUri).pathname.replace(/^\/+/, "").split("?")[0] || dbName;
  } catch {
    configError = "MONGODB_URI is not a valid connection URL. Check the value in the server environment variables.";
  }
}

const g = globalThis;

if (!configError) {
  try {
    if (!g._pizzaMongoClient) {
      g._pizzaMongoClient = new MongoClient(rawUri, {
        maxPoolSize: 10,
        minPoolSize: 0,
        // Fail fast (and retry on the next request) instead of hanging until
        // the serverless function times out with FUNCTION_INVOCATION_FAILED.
        serverSelectionTimeoutMS: 5000,
      });
    }
  } catch (err) {
    g._pizzaMongoClient = null;
    configError = `MONGODB_URI is invalid (${err?.message}). Check the server environment variables.`;
  }
}

export const mongoClient = configError ? null : g._pizzaMongoClient;
export const db = mongoClient ? mongoClient.db(dbName) : null;

let connectPromise = g._pizzaMongoPromise || null;

/**
 * Connect (once, cached on globalThis for warm serverless instances).
 * Retries on the next call after a failure. Throws `configError` when the
 * server is not configured at all.
 */
export async function connectDb() {
  if (configError) throw new Error(configError);
  if (!connectPromise) {
    connectPromise = mongoClient.connect().catch((err) => {
      connectPromise = null;
      g._pizzaMongoPromise = null;
      throw err;
    });
    g._pizzaMongoPromise = connectPromise;
  }
  await connectPromise;
  return db;
}

// When unconfigured, collections are inert proxies that throw the clear
// configError if touched — the request guard in index.js normally returns
// the 503 before any handler runs, so this is only a safety net.
const deadCollection = () =>
  new Proxy(
    {},
    {
      get: () => () => {
        throw new Error(configError || "Database is not configured");
      },
    }
  );

export const collections = db
  ? {
      users: db.collection("user"), // Better Auth user collection (existing name, preserved)
      sessions: db.collection("session"),
      accounts: db.collection("account"),
      verifications: db.collection("verification"),
      products: db.collection("products"),
      orders: db.collection("orders"),
      payments: db.collection("payments"),
    }
  : {
      users: deadCollection(),
      sessions: deadCollection(),
      accounts: deadCollection(),
      verifications: deadCollection(),
      products: deadCollection(),
      orders: deadCollection(),
      payments: deadCollection(),
    };

// Helpful indexes (idempotent). Unique sessionId makes payment verification idempotent.
export async function ensureIndexes() {
  if (!db) return;
  try {
    await Promise.all([
      collections.payments.createIndex({ sessionId: 1 }, { unique: true }),
      collections.products.createIndex({ status: 1, category: 1, createdAt: -1 }),
      collections.products.createIndex({ vendorId: 1, createdAt: -1 }),
      collections.orders.createIndex({ customerId: 1, createdAt: -1 }),
      collections.orders.createIndex({ vendorId: 1, createdAt: -1 }),
      collections.orders.createIndex({ status: 1 }),
      collections.users.createIndex({ email: 1 }),
      collections.users.createIndex({ role: 1 }),
    ]);
  } catch (err) {
    console.error("Index creation failed (non-fatal):", err?.message);
  }
}
