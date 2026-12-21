import "dotenv/config";
import dns from "node:dns";
import { MongoClient } from "mongodb";

// Fix MongoDB SRV DNS resolution on networks with flaky resolvers (kept from original server).
dns.setServers(["8.8.8.8", "8.8.4.4"]);

if (!process.env.MONGODB_URI) {
  throw new Error("MONGODB_URI is missing in environment variables");
}

/**
 * Single reusable MongoClient singleton.
 * - One client + one cached connect() promise for the whole process.
 * - Never create a new MongoClient per request and never close it per request.
 * - On serverless (Vercel) the instance is cached on globalThis so warm
 *   invocations reuse the same topology instead of leaking new connections.
 *   This is the fix for MongoTopologyClosedError caused by connect/close churn.
 */
const g = globalThis;

if (!g._pizzaMongoClient) {
  g._pizzaMongoClient = new MongoClient(process.env.MONGODB_URI, {
    maxPoolSize: 10,
    minPoolSize: 0,
  });
}
export const mongoClient = g._pizzaMongoClient;

if (!g._pizzaMongoPromise) {
  g._pizzaMongoPromise = mongoClient.connect().catch((err) => {
    // Allow a later retry if the very first connection attempt fails.
    g._pizzaMongoPromise = null;
    throw err;
  });
}

await g._pizzaMongoPromise;

const dbName =
  new URL(process.env.MONGODB_URI).pathname.replace(/^\/+/, "").split("?")[0] ||
  "pizza-pitha";
export const db = mongoClient.db(dbName);

export const collections = {
  users: db.collection("user"), // Better Auth user collection (existing name, preserved)
  sessions: db.collection("session"),
  accounts: db.collection("account"),
  verifications: db.collection("verification"),
  products: db.collection("products"),
  orders: db.collection("orders"),
  payments: db.collection("payments"),
};

// Helpful indexes (idempotent). Unique sessionId makes payment verification idempotent.
export async function ensureIndexes() {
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
