// Local MongoDB via npm (mongodb-memory-server) — no MongoDB install / Docker needed.
// Persistent on disk in ./data/db, so data survives restarts (unlike in-memory mode).
// Runs as a single-node replica set ("rs0"): Better Auth's MongoDB adapter uses
// transactions, which a standalone mongod rejects with "Transaction numbers are
// only allowed on a replica set member or mongos" (sign-up/login would 500).
// First run downloads the mongod binary (~600 MB, one-time) to ~/.cache/mongodb-binaries.
// Run standalone:  npm run db
// Normally started for you by: npm run dev
import fs from "node:fs";
import path from "node:path";
import { MongoMemoryReplSet } from "mongodb-memory-server";

const dbPath = process.env.LOCAL_DB_PATH
  ? path.resolve(process.env.LOCAL_DB_PATH)
  : path.resolve("data/db");
const port = Number(process.env.LOCAL_DB_PORT || 27017);

fs.mkdirSync(dbPath, { recursive: true });
console.log(`[local-db] Starting MongoDB on 127.0.0.1:${port} (data: ${dbPath}) — first run downloads the binary, please wait...`);

let mongod;
try {
  // Single-node replica set: the member inherits instanceOpts[0].dbPath/port, so
  // data persists in ./data/db and the URI gains ?replicaSet=rs0 (see app/.env).
  // NOTE: this must be MongoMemoryReplSet.create() — passing `replSet` to
  // MongoMemoryServer.create() is silently ignored (starts standalone).
  // mongod pinned to 7.0.16 LTS: the 8.x binary downloaded by default needs a
  // newer Windows build than Windows 10 (19041) here — it exits with
  // STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139). Override with MONGOMS_VERSION.
  // NOTE: mongod still needs the VC++ 2015-2022 runtime DLLs (vcruntime140.dll,
  // msvcp140.dll). If startup fails with exit code 3221225781 (0xC0000135),
  // install the Microsoft Visual C++ Redistributable (x64), e.g.:
  //   winget install --id Microsoft.VCRedist.2015+.x64 -e
  mongod = await MongoMemoryReplSet.create({
    binary: { version: process.env.MONGOMS_VERSION || "7.0.16" },
    instanceOpts: [{
      dbPath,
      ip: "127.0.0.1",
      port,
      dbName: "bechedaw",
      storageEngine: "wiredTiger",
    }],
    replSet: {
      name: "rs0",
      count: 1,
      dbName: "bechedaw",
      storageEngine: "wiredTiger",
    },
  });
} catch (e) {
  console.error(`[local-db] Failed to start: ${e?.message}`);
  console.error(`[local-db] Is port ${port} already in use (e.g. a real MongoDB service)? Set LOCAL_DB_PORT + MONGODB_URI in .env to another port, or stop that process.`);
  process.exit(1);
}

console.log(`[local-db] Ready: ${mongod.getUri("bechedaw")} — press Ctrl+C to stop`);

let stopping = false;
async function shutdown() {
  if (stopping) return;
  stopping = true;
  // doCleanup:false — ReplSet.stop() defaults to cleanup, which would delete dbPath.
  try { await mongod.stop({ doCleanup: false }); } catch { /* already stopped */ }
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

// Stay alive until Ctrl+C / concurrently kills us.
await new Promise(() => {});
