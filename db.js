import "dotenv/config";
import dns from "node:dns";
import { MongoClient } from "mongodb";
dns.setServers(["8.8.8.8", "8.8.4.4"]);
const rawUri = String(process.env.MONGODB_URI || "").trim().replace(/^"|"$/g, "").trim();
export let configError = null;
let dbName = "bechedaw";
if (!rawUri) configError = "MONGODB_URI is missing on the server. Set it in app/.env (local) or hosting env vars.";
else { try { dbName = new URL(rawUri).pathname.replace(/^\/+/, "").split("?")[0] || dbName; } catch { configError = "MONGODB_URI is not a valid connection URL."; } }
const g = globalThis;
if (!configError) { try { if (!g._bechedawMongoClient) g._bechedawMongoClient = new MongoClient(rawUri, { maxPoolSize: 10, minPoolSize: 0, serverSelectionTimeoutMS: 8000 }); } catch (e) { g._bechedawMongoClient = null; configError = `MONGODB_URI is invalid (${e?.message}).`; } }
export const mongoClient = configError ? null : g._bechedawMongoClient;
export const db = mongoClient ? mongoClient.db(dbName) : null;
let connectPromise = g._bechedawMongoPromise || null;
export async function connectDb() { if (configError) throw new Error(configError); if (!connectPromise) { connectPromise = mongoClient.connect().catch((e) => { connectPromise = null; g._bechedawMongoPromise = null; throw e; }); g._bechedawMongoPromise = connectPromise; } await connectPromise; return db; }
const dead = () => new Proxy({}, { get: () => () => { throw new Error(configError || "Database is not configured"); } });
const mk = db ? (n) => db.collection(n) : dead;
export const collections = db ? {
  users: db.collection("user"), sessions: db.collection("session"), accounts: db.collection("account"), verifications: db.collection("verification"),
  categories: db.collection("categories"), listings: db.collection("listings"), products: db.collection("products"),
  orders: db.collection("orders"), payments: db.collection("payments"), reviews: db.collection("reviews"),
  sellerApplications: db.collection("sellerApplications"), notifications: db.collection("notifications"), subscribers: db.collection("subscribers"),
} : Object.fromEntries(["users","sessions","accounts","verifications","categories","listings","products","orders","payments","reviews","sellerApplications","notifications","subscribers"].map(k=>[k,dead()]));
export async function ensureIndexes() {
  if (!db) return;
  const jobs = [
      collections.payments.createIndex({ sessionId: 1 }, { unique: true }),
      collections.payments.createIndex({ orderId: 1 }),
      collections.payments.createIndex({ transactionId: 1 }, { unique: true, sparse: true }),
      collections.listings.createIndex({ status: 1, categoryId: 1, createdAt: -1 }),
      collections.listings.createIndex({ sellerId: 1, createdAt: -1 }),
      collections.listings.createIndex({ title: "text", description: "text" }),
      collections.orders.createIndex({ buyerId: 1, createdAt: -1 }),
      collections.orders.createIndex({ sellerId: 1, createdAt: -1 }),
      collections.orders.createIndex({ status: 1 }),
      collections.reviews.createIndex({ orderId: 1 }, { unique: true }),
      collections.reviews.createIndex({ sellerId: 1, rating: -1 }),
      collections.sellerApplications.createIndex({ userId: 1, createdAt: -1 }),
      collections.sellerApplications.createIndex({ status: 1 }),
      collections.notifications.createIndex({ userId: 1, createdAt: -1 }),
      collections.users.createIndex({ email: 1 }),
      collections.users.createIndex({ role: 1, sellerStatus: 1 }),
      collections.categories.createIndex({ name: 1 }, { unique: true }),
  ];
  // Run individually so one legacy conflict (e.g. old payments index) cannot skip the rest.
  for (const job of jobs) { try { await job; } catch (e) { console.error("Index skipped (non-fatal):", e?.message); } }
}
