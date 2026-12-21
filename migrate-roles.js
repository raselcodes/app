// One-time migration for users created by the previous version of this project.
// Old enum was student/teacher/admin with isPremium; new roles are user/vendor/admin with premium.
// Run once: node migrate-roles.js
import "dotenv/config";
import dns from "node:dns";
import { MongoClient } from "mongodb";

dns.setServers(["8.8.8.8", "8.8.4.4"]);
const client = new MongoClient(process.env.MONGODB_URI);
await client.connect();
const dbName = new URL(process.env.MONGODB_URI).pathname.replace(/^\/+/, "").split("?")[0] || "pizza-pitha";
const users = client.db(dbName).collection("user"); // Better Auth user collection

const a = await users.updateMany({ role: "student" }, { $set: { role: "user" } });
const b = await users.updateMany({ role: "teacher" }, { $set: { role: "vendor" } });
const c = await users.updateMany(
  { isPremium: true, premium: { $ne: true } },
  { $set: { premium: true } }
);
const d = await users.updateMany(
  { premium: true, isPremium: { $ne: true } },
  { $set: { isPremium: true } }
);
const e = await users.updateMany(
  { role: { $exists: false } },
  { $set: { role: "user", premium: false, isPremium: false } }
);
console.log({ studentToUser: a.modifiedCount, teacherToVendor: b.modifiedCount, premiumSyncA: c.modifiedCount, premiumSyncB: d.modifiedCount, defaultsAdded: e.modifiedCount });
await client.close();
