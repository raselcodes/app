import "dotenv/config";
import express from "express";
import cors from "cors";
import { ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";
import multer from "multer";
import { toNodeHandler } from "better-auth/node";
import { db, collections, ensureIndexes, connectDb, configError } from "./db.js";
import { auth } from "./auth.js";

const app = express();
const PORT = process.env.PORT || 8000;

// Behind Vercel's proxy: trust the first hop so Express/Better Auth see the
// real https protocol and host (needed for Secure cross-site cookies).
app.set("trust proxy", 1);

// Safety net for async handlers (Express 4 does not forward rejected
// promises to the error handler): log instead of letting Node kill the
// serverless function, which Vercel surfaces as FUNCTION_INVOCATION_FAILED.
process.on("unhandledRejection", (err) => {
  console.error("Unhandled rejection:", err?.message || err);
});
const CLIENT = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/+$/, "");
const AUTH_BASE = (process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");

const allowedOrigins = new Set([
  "http://localhost:3000",
  "http://localhost:3001",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:3001",
  // Production frontend, explicit so credentialed CORS works even if
  // CLIENT_URL/CLIENT_ORIGINS on Vercel still hold an older domain.
  "https://client2-ten-eta.vercel.app",
  CLIENT,
  ...String(process.env.CLIENT_ORIGINS || "")
    .split(",")
    .map((o) => o.trim().replace(/\/+$/, ""))
    .filter(Boolean),
]);

// Vercel preview deployments get a fresh hostname per deploy
// (client2-<hash>-<team>.vercel.app), so an exact-match env list breaks on
// every preview ("Failed to fetch" in the browser). Our own frontend
// projects' production + preview domains are allowed automatically;
// anything else still needs CLIENT_URL / CLIENT_ORIGINS.
const vercelPreviewOrigin = /^https:\/\/(client2|client)(-[a-z0-9]+)*\.vercel\.app$/i;
const isAllowedOrigin = (origin) => allowedOrigins.has(origin) || vercelPreviewOrigin.test(origin);

app.use(
  cors({
    origin: (origin, callback) => {
      if (!origin || isAllowedOrigin(origin)) callback(null, true);
      else callback(new Error("Origin not allowed"));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: "2mb" }));

// NOTE: no top-level `await` here. Connecting/indexing at import time made
// any missing env var or unreachable MongoDB crash the whole function on
// cold start (Vercel: 500 FUNCTION_INVOCATION_FAILED). Connection now happens
// lazily per-request in dbReadyMiddleware below, with a warm-up attempt at
// startup (bottom of file) that never blocks module load.

const { users, products, orders, payments } = collections;

// ---------- helpers ----------
const oid = (id) => (typeof id === "string" && ObjectId.isValid(id) ? new ObjectId(id) : null);
const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const fail = (res, status, message) => res.status(status).json({ success: false, message });
const pageParams = (req, defLimit = 12) => {
  const page = Math.max(1, parseInt(req.query.page || "1", 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || String(defLimit), 10) || defLimit));
  return { page, limit, skip: (page - 1) * limit };
};
const paged = (items, total, page, limit) => ({
  items,
  total,
  page,
  limit,
  pages: Math.max(1, Math.ceil(total / limit)),
});

// Legacy role values from the previous version (student/teacher) are normalised.
export const normalizeRole = (r) => {
  if (r === "admin") return "admin";
  if (r === "vendor" || r === "teacher") return "vendor";
  return "user"; // user | student | anything else
};
export const isPremiumUser = (u) => Boolean(u && (u.premium === true || u.isPremium === true));

// Better Auth's MongoDB adapter stores user _id as an ObjectId, while JWT
// payloads / URLs carry it as a hex string — match both forms.
const userFilter = (id) => {
  const s = String(id);
  const o = oid(s);
  return o ? { _id: { $in: [o, s] } } : { _id: s };
};

// Public-safe user shape (never leak password/account/token fields).
const safeUser = (u) => ({
  id: String(u._id),
  name: u.name || "",
  email: u.email || "",
  image: u.image || "",
  role: normalizeRole(u.role),
  premium: isPremiumUser(u),
  isPremium: isPremiumUser(u),
  emailVerified: Boolean(u.emailVerified),
  createdAt: u.createdAt || null,
});

// ---------- health / root (registered before the DB guard so they always answer) ----------
app.get("/api/health", (_req, res) => {
  if (configError || !auth) {
    return res.status(503).json({
      status: "error",
      db: db ? db.databaseName : null,
      message:
        configError ||
        "Better Auth is not configured (BETTER_AUTH_SECRET missing?). Set the server environment variables and redeploy.",
    });
  }
  return res.json({ status: "ok", db: db.databaseName });
});
app.get("/", (_req, res) => res.json({ status: "Pizza & Pitha Marketplace API running" }));

// ---------- DB-ready guard ----------
// Lazily connects MongoDB (cached singleton, retries after failure) and runs
// index creation once. Any configuration/connection problem returns a clear
// 503 JSON here instead of crashing the function at cold start.
let indexesReady = false;
const dbReadyMiddleware = async (_req, res, next) => {
  if (configError) return fail(res, 503, configError);
  if (!auth) {
    return fail(
      res,
      503,
      "Server auth is not configured. Set BETTER_AUTH_SECRET (and MONGODB_URI) in the server environment variables, then redeploy."
    );
  }
  try {
    await connectDb();
    if (!indexesReady) {
      await ensureIndexes();
      indexesReady = true;
    }
    return next();
  } catch (err) {
    console.error("Database connection failed:", err?.message);
    return fail(
      res,
      503,
      `Database unavailable right now (${err?.message}). If deployed on Vercel, check MONGODB_URI and MongoDB Atlas Network Access (allow 0.0.0.0/0 for Vercel's dynamic IPs), then redeploy.`
    );
  }
};
app.use(dbReadyMiddleware);

// ---------- Better Auth (on Express, NOT a Next.js route) ----------
if (auth) {
  app.all("/api/auth/*", toNodeHandler(auth));
  app.all("/api/auth", toNodeHandler(auth));
}

// ---------- auth middleware (Better Auth JWT -> fresh MongoDB user) ----------
const JWKS = createRemoteJWKSet(new URL(`${AUTH_BASE}/api/auth/jwks`));

async function verifyToken(req) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;
  const { payload } = await jwtVerify(token, JWKS, { issuer: AUTH_BASE });
  return payload;
}

/** Required login. Loads the real user doc from MongoDB (role/premium are never trusted from the client/token alone). */
const requireAuth = async (req, res, next) => {
  try {
    const payload = await verifyToken(req);
    if (!payload?.sub) return fail(res, 401, "Login required");
    const user = await users.findOne(userFilter(payload.sub));
    if (!user) return fail(res, 401, "User not found. Please log in again.");
    req.user = user;
    req.userInfo = safeUser(user);
    req.role = normalizeRole(user.role);
    return next();
  } catch {
    return fail(res, 401, "Invalid or expired token");
  }
};

/** Optional login (e.g. ImgBB upload during signup, before an account exists). */
const optionalAuth = async (req, _res, next) => {
  try {
    const payload = await verifyToken(req);
    if (payload?.sub) {
      const user = await users.findOne(userFilter(payload.sub));
      if (user) {
        req.user = user;
        req.userInfo = safeUser(user);
        req.role = normalizeRole(user.role);
      }
    }
  } catch {
    /* anonymous is allowed for this route */
  }
  return next();
};

const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.role)) {
    return fail(res, 403, `This action requires role: ${roles.join(" or ")}`);
  }
  return next();
};
const requireAdmin = requireRole("admin");
const requireVendor = requireRole("vendor");

// ---------- ImgBB upload (API key stays server-side) ----------
const acceptedImageTypes = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
const imageUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) =>
    acceptedImageTypes.has(file.mimetype)
      ? cb(null, true)
      : cb(new Error("Upload a JPG, PNG, GIF or WEBP image")),
}).single("image");

const handleImageUpload = (req, res) => {
  imageUpload(req, res, async (error) => {
    if (error instanceof multer.MulterError && error.code === "LIMIT_FILE_SIZE") {
      return fail(res, 413, "Image must be 5 MB or smaller");
    }
    if (error) return fail(res, 400, error.message || "Invalid image upload");
    if (!process.env.IMGBB_API_KEY) return fail(res, 503, "Image upload is not configured on the server");
    if (!req.file) return fail(res, 400, "Choose an image to upload");
    try {
      const body = new URLSearchParams({ image: req.file.buffer.toString("base64") });
      const response = await fetch(
        `https://api.imgbb.com/1/upload?key=${encodeURIComponent(process.env.IMGBB_API_KEY)}`,
        { method: "POST", body }
      );
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result.success || !result.data?.url) {
        return fail(res, 502, "Image host rejected the upload");
      }
      return res.status(201).json({ success: true, url: result.data.display_url || result.data.url });
    } catch {
      return fail(res, 502, "Unable to upload image right now");
    }
  });
};
// Optional auth so the signup form can upload a profile photo before the account exists.
app.post("/api/images/upload", optionalAuth, handleImageUpload);
app.post("/images/upload", optionalAuth, handleImageUpload); // legacy alias

// ---------- Stripe (Checkout one-time payment + backend verification) ----------
let stripeClient = null;
const getStripe = () => {
  if (!process.env.STRIPE_SECRET_KEY) return null;
  if (!stripeClient) stripeClient = new Stripe(process.env.STRIPE_SECRET_KEY);
  return stripeClient;
};

async function createCheckoutSession(req, res) {
  const stripe = getStripe();
  const priceId = process.env.STRIPE_PRICE_ID;
  if (!stripe || !priceId) {
    return fail(res, 503, "Stripe is not configured. Set STRIPE_SECRET_KEY and STRIPE_PRICE_ID on the server.");
  }
  const user = req.user;
  if (isPremiumUser(user)) {
    return fail(res, 409, "Premium is already active on this account. No further payment is needed.");
  }
  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      line_items: [{ price: priceId, quantity: 1 }],
      customer_email: user.email, // vendor email auto-filled from the trusted session
      client_reference_id: String(user._id),
      metadata: { userId: String(user._id), email: user.email },
      payment_intent_data: { metadata: { userId: String(user._id) } },
      success_url: `${CLIENT}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${CLIENT}/payment-cancel`,
    });
    if (!session.url) return fail(res, 502, "Stripe did not return a checkout URL");
    return res.status(201).json({ success: true, url: session.url, sessionId: session.id });
  } catch (err) {
    console.error("Stripe checkout creation failed:", err?.message);
    return fail(res, 502, "Unable to create Stripe checkout session");
  }
}

async function verifyPayment(req, res) {
  const stripe = getStripe();
  if (!stripe) return fail(res, 503, "Stripe is not configured on the server");
  const sessionId = req.body?.sessionId || req.body?.session_id;
  if (typeof sessionId !== "string" || !sessionId.startsWith("cs_")) {
    return fail(res, 400, "A valid Checkout Session ID is required");
  }
  const userId = String(req.user._id);
  try {
    // Idempotent fast path: this session was already verified & recorded.
    const existing = await payments.findOne({ sessionId });
    if (existing) {
      if (String(existing.userId) !== userId) return fail(res, 403, "This checkout session belongs to another user");
      await users.updateOne(userFilter(userId), { $set: { premium: true, isPremium: true } });
      return res.json({ success: true, alreadyVerified: true, premium: true, isPremium: true, payment: existing });
    }

    // Never trust the frontend: retrieve the real session from Stripe.
    const session = await stripe.checkout.sessions.retrieve(sessionId, { expand: ["payment_intent"] });
    if (session.client_reference_id !== userId || session.metadata?.userId !== userId) {
      return fail(res, 403, "This checkout session belongs to another user");
    }
    if (session.mode !== "payment") return fail(res, 409, "Checkout mode must be a one-time payment");
    if (session.payment_status !== "paid") return fail(res, 409, "Payment is not completed yet");

    // Verify the actual price + quantity from Stripe line items.
    const priceId = process.env.STRIPE_PRICE_ID;
    const lineItems = await stripe.checkout.sessions.listLineItems(sessionId, { limit: 10 });
    const lines = lineItems?.data || [];
    const validLine = lines.some(
      (li) => li.quantity === 1 && (priceId ? li.price?.id === priceId : Boolean(li.price?.id))
    );
    if (!validLine || lines.length !== 1) {
      return fail(res, 409, "Checkout line items do not match the Premium product");
    }
    const amountTotal = session.amount_total ?? lines[0]?.amount_total ?? null;

    const paymentIntentId =
      typeof session.payment_intent === "string" ? session.payment_intent : session.payment_intent?.id || null;

    // Record payment first (unique sessionId upsert = safe under duplicate/concurrent calls).
    const now = new Date();
    await payments.updateOne(
      { sessionId },
      {
        $setOnInsert: {
          userId,
          userEmail: req.user.email,
          sessionId,
          paymentIntentId,
          priceId: lines[0]?.price?.id || priceId || null,
          amount: amountTotal,
          currency: session.currency || lines[0]?.currency || "usd",
          status: "paid",
          paymentStatus: session.payment_status,
          premiumActivated: true,
          createdAt: now,
          verifiedAt: now,
        },
      },
      { upsert: true }
    );

    // Activate Premium on the actual Better Auth user document.
    const upd = await users.updateOne(
      userFilter(userId),
      { $set: { premium: true, isPremium: true, stripeSessionId: sessionId, premiumActivatedAt: now } }
    );
    if (!upd.matchedCount) return fail(res, 404, "User not found");

    const payment = await payments.findOne({ sessionId });
    return res.json({
      success: true,
      alreadyVerified: false,
      premium: true,
      isPremium: true,
      status: session.status,
      payment_status: session.payment_status,
      customer_email: session.customer_details?.email || session.customer_email || req.user.email,
      payment_intent: paymentIntentId,
      amount: amountTotal,
      currency: session.currency,
      payment,
    });
  } catch (err) {
    if (err?.code === 11000) {
      // Concurrent duplicate verification won the race; treat as already verified.
      const payment = await payments.findOne({ sessionId }).catch(() => null);
      return res.json({ success: true, alreadyVerified: true, premium: true, isPremium: true, payment });
    }
    console.error("Stripe verification failed:", err?.message);
    return fail(res, 502, "Unable to verify payment with Stripe");
  }
}

app.post("/api/stripe/create-checkout-session", requireAuth, createCheckoutSession);
app.post("/api/stripe/verify-payment", requireAuth, verifyPayment);
app.post("/billing/checkout-sessions", requireAuth, createCheckoutSession); // legacy alias
app.post("/billing/verify", requireAuth, verifyPayment); // legacy alias
app.post("/payments/checkout-verify", requireAuth, verifyPayment); // legacy alias

app.get("/api/stripe/payment-status", requireAuth, async (req, res) => {
  const last = await payments.findOne({ userId: String(req.user._id) }, { sort: { createdAt: -1 } });
  res.json({ premium: isPremiumUser(req.user), isPremium: isPremiumUser(req.user), lastPayment: last });
});
app.get("/api/stripe/payments", requireAuth, async (req, res) => {
  const list = await payments.find({ userId: String(req.user._id) }).sort({ createdAt: -1 }).toArray();
  res.json(list);
});

// ---------- Users / profile / role intent ----------
app.get("/api/users/me", requireAuth, (req, res) => res.json({ user: req.userInfo }));

// Signup role intent: user <-> vendor only. Admin can NEVER be set here.
// Called by the frontend right after email/password signup (or from Profile Settings).
app.post("/api/users/me/set-role", requireAuth, async (req, res) => {
  const wanted = req.body?.role;
  if (!["user", "vendor"].includes(wanted)) {
    return fail(res, 400, "role must be 'user' or 'vendor'");
  }
  if (req.role === "admin") return fail(res, 403, "Admin role cannot be changed here");
  await users.updateOne(userFilter(req.user._id), { $set: { role: wanted } });
  const fresh = await users.findOne(userFilter(req.user._id));
  res.json({ success: true, user: safeUser(fresh) });
});

// ---------- Products ----------
const CATEGORIES = ["Pizza", "Pitha"];
const cleanProduct = (b) => ({
  name: String(b.name || "").trim(),
  description: String(b.description || "").trim(),
  price: Number(b.price),
  category: CATEGORIES.includes(b.category) ? b.category : "",
  image: String(b.image || b.imageUrl || "").trim(),
});
const validProduct = (p) =>
  p.name.length >= 3 && p.description.length >= 10 && Number.isFinite(p.price) && p.price > 0 && p.category && /^https?:\/\/.+/i.test(p.image);

// Create (vendor + premium, backend-checked). New products start as pending.
app.post("/api/products", requireAuth, requireVendor, async (req, res) => {
  if (!isPremiumUser(req.user)) {
    return fail(res, 403, "Premium is required to add products. Please upgrade first.");
  }
  const p = cleanProduct(req.body || {});
  if (!validProduct(p)) {
    return fail(res, 400, "Name (3+), description (10+), valid price, category (Pizza/Pitha) and image URL are required");
  }
  const now = new Date();
  const doc = {
    ...p,
    vendorId: String(req.user._id),
    vendorName: req.user.name || "",
    vendorEmail: req.user.email || "",
    status: "pending", // approval status is never trusted from the frontend
    createdAt: now,
    updatedAt: now,
  };
  const r = await products.insertOne(doc);
  res.status(201).json({ success: true, product: { ...doc, _id: r.insertedId } });
});

// Public approved products (search / category / price range / sort / pagination).
app.get("/api/products/public", async (req, res) => {
  const { search, q, category, minPrice, maxPrice, sort } = req.query;
  const filter = { status: "approved" };
  const term = String(search || q || "").trim();
  if (term) filter.name = { $regex: esc(term), $options: "i" };
  if (category && CATEGORIES.includes(category)) filter.category = category;
  const priceFilter = {};
  if (Number.isFinite(Number(minPrice)) && minPrice !== "") priceFilter.$gte = Number(minPrice);
  if (Number.isFinite(Number(maxPrice)) && maxPrice !== "") priceFilter.$lte = Number(maxPrice);
  if (Object.keys(priceFilter).length) filter.price = priceFilter;

  const sortMap = {
    newest: { createdAt: -1 },
    "price-asc": { price: 1 },
    "price-desc": { price: -1 },
    price: { price: 1 },
    name: { name: 1 },
  };
  const { page, limit, skip } = pageParams(req);
  const [items, total] = await Promise.all([
    products.find(filter).sort(sortMap[sort] || { createdAt: -1 }).skip(skip).limit(limit).toArray(),
    products.countDocuments(filter),
  ]);
  res.json(paged(items, total, page, limit));
});

// Vendor's own products (all statuses).
app.get("/api/products/mine", requireAuth, requireVendor, async (req, res) => {
  const list = await products.find({ vendorId: String(req.user._id) }).sort({ createdAt: -1 }).toArray();
  res.json(list);
});

// Admin: all / pending products.
app.get("/api/products/admin/pending", requireAuth, requireAdmin, async (req, res) => {
  const list = await products.find({ status: "pending" }).sort({ createdAt: -1 }).toArray();
  res.json(list);
});
app.get("/api/products/admin/all", requireAuth, requireAdmin, async (req, res) => {
  const filter = {};
  if (req.query.status) filter.status = String(req.query.status);
  if (req.query.category) filter.category = String(req.query.category);
  if (req.query.search) filter.name = { $regex: esc(req.query.search), $options: "i" };
  const { page, limit, skip } = pageParams(req, 20);
  const [items, total] = await Promise.all([
    products.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    products.countDocuments(filter),
  ]);
  res.json(paged(items, total, page, limit));
});

// Single product: public sees approved only; owner/admin can see any of theirs.
app.get("/api/products/:id", optionalAuth, async (req, res) => {
  const id = oid(req.params.id);
  const p = id && (await products.findOne({ _id: id }));
  if (!p) return fail(res, 404, "Product not found");
  const isOwner = req.user && String(req.user._id) === String(p.vendorId);
  if (p.status !== "approved" && !isOwner && req.role !== "admin") {
    return fail(res, 404, "Product not found");
  }
  res.json(p);
});

// Update own product. Editing an approved product sends it back to pending.
app.put("/api/products/:id", requireAuth, requireVendor, async (req, res) => {
  const id = oid(req.params.id);
  if (!id) return fail(res, 400, "Invalid product ID");
  const existing = await products.findOne({ _id: id, vendorId: String(req.user._id) });
  if (!existing) return fail(res, 403, "You can only edit your own products");
  const p = cleanProduct({ ...existing, ...(req.body || {}) });
  if (!validProduct(p)) return fail(res, 400, "Invalid product data");
  const changed =
    p.name !== existing.name || p.description !== existing.description ||
    p.price !== existing.price || p.category !== existing.category || p.image !== existing.image;
  const status = changed && existing.status === "approved" ? "pending" : existing.status === "rejected" ? "pending" : existing.status;
  await products.updateOne({ _id: id }, { $set: { ...p, status, updatedAt: new Date() } });
  res.json({ success: true, status });
});

app.delete("/api/products/:id", requireAuth, requireVendor, async (req, res) => {
  const id = oid(req.params.id);
  if (!id) return fail(res, 400, "Invalid product ID");
  const r = await products.deleteOne({ _id: id, vendorId: String(req.user._id) });
  if (!r.deletedCount) return fail(res, 403, "You can only delete your own products");
  res.json({ success: true });
});

// Admin approve / reject.
const adminProductStatus = (status) => async (req, res) => {
  const id = oid(req.params.id);
  if (!id) return fail(res, 400, "Invalid product ID");
  const r = await products.updateOne(
    { _id: id },
    { $set: { status, reviewedAt: new Date(), updatedAt: new Date() } }
  );
  if (!r.matchedCount) return fail(res, 404, "Product not found");
  res.json({ success: true, status });
};
app.post("/api/products/admin/:id/approve", requireAuth, requireAdmin, adminProductStatus("approved"));
app.post("/api/products/admin/:id/reject", requireAuth, requireAdmin, adminProductStatus("rejected"));

// ---------- Orders (no real payment; prices computed on the server) ----------
app.post("/api/orders", requireAuth, async (req, res) => {
  const id = oid(req.body?.productId);
  const quantity = Math.max(1, Math.min(99, parseInt(req.body?.quantity || "1", 10) || 1));
  const p = id && (await products.findOne({ _id: id, status: "approved" }));
  if (!p) return fail(res, 404, "Product not found or not approved yet");
  const now = new Date();
  const doc = {
    customerId: String(req.user._id),
    customerName: req.user.name || "",
    customerEmail: req.user.email || "",
    productId: String(p._id),
    vendorId: String(p.vendorId),
    vendorName: p.vendorName || "",
    productName: p.name,
    productImage: p.image,
    category: p.category,
    price: p.price, // snapshot from MongoDB, never from the client
    quantity,
    totalAmount: Math.round(p.price * quantity * 100) / 100,
    status: "pending",
    paymentNote: "Demo Payment — no real online payment is taken for food orders",
    createdAt: now,
    updatedAt: now,
  };
  const r = await orders.insertOne(doc);
  res.status(201).json({ success: true, order: { ...doc, _id: r.insertedId } });
});

app.get("/api/orders/mine", requireAuth, async (req, res) => {
  const list = await orders.find({ customerId: String(req.user._id) }).sort({ createdAt: -1 }).toArray();
  res.json(list);
});

app.get("/api/orders/incoming", requireAuth, requireVendor, async (req, res) => {
  const filter = { vendorId: String(req.user._id) };
  if (req.query.status) filter.status = String(req.query.status);
  const list = await orders.find(filter).sort({ createdAt: -1 }).toArray();
  res.json(list);
});

app.get("/api/orders/admin/all", requireAuth, requireAdmin, async (req, res) => {
  const filter = {};
  if (req.query.status) filter.status = String(req.query.status);
  if (req.query.search) {
    const rx = { $regex: esc(req.query.search), $options: "i" };
    filter.$or = [{ productName: rx }, { customerName: rx }, { customerEmail: rx }, { vendorName: rx }];
  }
  const { page, limit, skip } = pageParams(req, 20);
  const [items, total] = await Promise.all([
    orders.find(filter).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    orders.countDocuments(filter),
  ]);
  res.json(paged(items, total, page, limit));
});

const transitionOrder = (allowedFrom, toStatus, who) => async (req, res) => {
  const id = oid(req.params.id);
  if (!id) return fail(res, 400, "Invalid order ID");
  const order = await orders.findOne({ _id: id });
  if (!order) return fail(res, 404, "Order not found");
  if (who === "customer" && String(order.customerId) !== String(req.user._id)) {
    return fail(res, 403, "You can only manage your own orders");
  }
  if (who === "vendor" && String(order.vendorId) !== String(req.user._id)) {
    return fail(res, 403, "You can only manage orders for your own products");
  }
  if (!allowedFrom.includes(order.status)) {
    return fail(res, 409, `Order cannot move from "${order.status}" to "${toStatus}"`);
  }
  await orders.updateOne({ _id: id }, { $set: { status: toStatus, updatedAt: new Date() } });
  res.json({ success: true, status: toStatus });
};

// Customer cancel (own pending orders) + vendor cancel (own pending/accepted orders) share one safe route.
app.post("/api/orders/:id/cancel", requireAuth, async (req, res) => {
  const id = oid(req.params.id);
  const order = id && (await orders.findOne({ _id: id }));
  if (!order) return fail(res, 404, "Order not found");
  const isCustomer = String(order.customerId) === String(req.user._id);
  const isVendor = String(order.vendorId) === String(req.user._id);
  if (req.role === "admin") {
    await orders.updateOne({ _id: id }, { $set: { status: "cancelled", updatedAt: new Date() } });
    return res.json({ success: true, status: "cancelled" });
  }
  if (isCustomer) return transitionOrder(["pending"], "cancelled", "customer")(req, res);
  if (isVendor && req.role === "vendor") return transitionOrder(["pending", "accepted"], "cancelled", "vendor")(req, res);
  return fail(res, 403, "You are not allowed to cancel this order");
});
app.post("/api/orders/:id/accept", requireAuth, requireVendor, transitionOrder(["pending"], "accepted", "vendor"));
app.post("/api/orders/:id/complete", requireAuth, requireVendor, transitionOrder(["accepted"], "completed", "vendor"));
app.post("/api/orders/:id/vendor-cancel", requireAuth, requireVendor, transitionOrder(["pending", "accepted"], "cancelled", "vendor"));

// ---------- Dashboard stats ----------
app.get("/api/dashboard/stats", requireAuth, async (req, res) => {
  const uid = String(req.user._id);
  const [myOrders, incoming, myProducts] = await Promise.all([
    orders.countDocuments({ customerId: uid }),
    req.role === "vendor" ? orders.countDocuments({ vendorId: uid }) : 0,
    req.role === "vendor" ? products.countDocuments({ vendorId: uid }) : 0,
  ]);
  const countStatus = (coll, filter, status) => coll.countDocuments({ ...filter, status });
  const data = { role: req.role, premium: isPremiumUser(req.user) };
  if (req.role === "admin") {
    const [totalUsers, totalVendors, totalCustomers, totalPremiumVendors, totalProducts, pendingProducts, totalOrders, pendingOrders, completedOrders] =
      await Promise.all([
        users.countDocuments(),
        users.countDocuments({ role: { $in: ["vendor", "teacher"] } }),
        users.countDocuments({ role: { $in: ["user", "student"] } }),
        users.countDocuments({ role: { $in: ["vendor", "teacher"] }, $or: [{ premium: true }, { isPremium: true }] }),
        products.countDocuments(),
        products.countDocuments({ status: "pending" }),
        orders.countDocuments(),
        orders.countDocuments({ status: "pending" }),
        orders.countDocuments({ status: "completed" }),
      ]);
    Object.assign(data, { totalUsers, totalVendors, totalCustomers, totalPremiumVendors, totalProducts, pendingProducts, totalOrders, pendingOrders, completedOrders });
  } else if (req.role === "vendor") {
    const [approved, pending, rejected, pOrders, aOrders, cOrders] = await Promise.all([
      products.countDocuments({ vendorId: uid, status: "approved" }),
      products.countDocuments({ vendorId: uid, status: "pending" }),
      products.countDocuments({ vendorId: uid, status: "rejected" }),
      orders.countDocuments({ vendorId: uid, status: "pending" }),
      orders.countDocuments({ vendorId: uid, status: "accepted" }),
      orders.countDocuments({ vendorId: uid, status: "cancelled" }),
    ]);
    Object.assign(data, { totalProducts: myProducts, approvedProducts: approved, pendingProducts: pending, rejectedProducts: rejected, totalOrders: incoming, pendingOrders: pOrders, acceptedOrders: aOrders, cancelledOrders: cOrders });
  } else {
    const [p, a, c, done] = await Promise.all([
      countStatus(orders, { customerId: uid }, "pending"),
      countStatus(orders, { customerId: uid }, "accepted"),
      countStatus(orders, { customerId: uid }, "cancelled"),
      countStatus(orders, { customerId: uid }, "completed"),
    ]);
    Object.assign(data, { totalOrders: myOrders, pendingOrders: p, acceptedOrders: a, cancelledOrders: c, completedOrders: done });
  }
  const recentOrders = await orders
    .find(req.role === "admin" ? {} : req.role === "vendor" ? { vendorId: uid } : { customerId: uid })
    .sort({ createdAt: -1 })
    .limit(5)
    .toArray();
  res.json({ ...data, recentOrders });
});

// ---------- Admin: users / vendors / customers / payments ----------
const adminUserList = async (req, res) => {
  const { search, role, premium: prem } = req.query;
  const filter = {};
  if (role) {
    if (role === "vendor") filter.role = { $in: ["vendor", "teacher"] };
    else if (role === "user") filter.role = { $in: ["user", "student", null] };
    else filter.role = role;
  }
  const and = [];
  if (prem === "true") and.push({ $or: [{ premium: true }, { isPremium: true }] });
  if (prem === "false") and.push({ premium: { $ne: true } }, { isPremium: { $ne: true } });
  if (search) {
    const rx = { $regex: esc(search), $options: "i" };
    and.push({ $or: [{ name: rx }, { email: rx }] });
  }
  if (and.length) filter.$and = and;
  const { page, limit, skip } = pageParams(req, 20);
  const [docs, total] = await Promise.all([
    users.find(filter).skip(skip).limit(limit).toArray(),
    users.countDocuments(filter),
  ]);
  const items = docs.map(safeUser);
  res.json(paged(items, total, page, limit));
};
app.get("/api/admin/users", requireAuth, requireAdmin, adminUserList);
app.get("/api/admin/vendors", requireAuth, requireAdmin, (req, res) => {
  req.query.role = "vendor";
  return adminUserList(req, res);
});
app.get("/api/admin/customers", requireAuth, requireAdmin, (req, res) => {
  req.query.role = "user";
  return adminUserList(req, res);
});
app.get("/api/admin/users/:id", requireAuth, requireAdmin, async (req, res) => {
  const u = await users.findOne(userFilter(req.params.id));
  if (!u) return fail(res, 404, "User not found");
  const uid = String(u._id);
  const [userProducts, userOrders, userPayments] = await Promise.all([
    products.countDocuments({ vendorId: uid }),
    orders.countDocuments({ $or: [{ customerId: uid }, { vendorId: uid }] }),
    payments.countDocuments({ userId: uid }),
  ]);
  res.json({ user: safeUser(u), products: userProducts, orders: userOrders, payments: userPayments });
});
app.get("/api/admin/payments", requireAuth, requireAdmin, async (req, res) => {
  const { page, limit, skip } = pageParams(req, 20);
  const [items, total] = await Promise.all([
    payments.find({}).sort({ createdAt: -1 }).skip(skip).limit(limit).toArray(),
    payments.countDocuments({}),
  ]);
  res.json(paged(items, total, page, limit));
});
app.get("/api/admin/stats", requireAuth, requireAdmin, async (_req, res) => {
  reqRoleAdminStats();
  async function reqRoleAdminStats() {
    const convert = await payments.aggregate([{ $match: { status: "paid" } }, { $group: { _id: null, total: { $sum: "$amount" } } }]).toArray();
    const [totalUsers, totalVendors, totalCustomers, totalPremiumVendors, totalProducts, pendingProducts, totalOrders, pendingOrders, completedOrders] =
      await Promise.all([
        users.countDocuments(),
        users.countDocuments({ role: { $in: ["vendor", "teacher"] } }),
        users.countDocuments({ role: { $in: ["user", "student"] } }),
        users.countDocuments({ role: { $in: ["vendor", "teacher"] }, $or: [{ premium: true }, { isPremium: true }] }),
        products.countDocuments(),
        products.countDocuments({ status: "pending" }),
        orders.countDocuments(),
        orders.countDocuments({ status: "pending" }),
        orders.countDocuments({ status: "completed" }),
      ]);
    res.json({ totalUsers, totalVendors, totalCustomers, totalPremiumVendors, totalProducts, pendingProducts, totalOrders, pendingOrders, completedOrders, premiumRevenue: convert[0]?.total || 0 });
  }
});

// Public marketplace stats for the homepage.
app.get("/api/stats", async (_req, res) => {
  const [totalProducts, vendors] = await Promise.all([
    products.countDocuments({ status: "approved" }),
    users.countDocuments({ role: { $in: ["vendor", "teacher"] } }),
  ]);
  res.json({ totalProducts, vendors, totalOrders: await orders.countDocuments() });
});
// GET /api/health and GET / are registered above, before dbReadyMiddleware,
// so they answer even when MongoDB/env configuration is broken.

// Fallback for relative OAuth callbackURLs from older/cached frontend bundles:
// Better Auth resolves "/dashboard" against this API origin, and this server
// has no such page ("Cannot GET /dashboard"). Bounce it to the real frontend.
// The frontend now sends absolute callbackURLs, so this is only a safety net;
// req.originalUrl preserves the path + query string.
app.get("/dashboard", (req, res) => res.redirect(302, `${CLIENT}${req.originalUrl}`));

// Central error handler keeps responses consistent.
app.use((err, _req, res, _next) => {
  console.error("Unhandled error:", err?.message);
  if (res.headersSent) return;
  res.status(err?.status || 500).json({ success: false, message: err?.message || "Server error" });
});

// Warm the MongoDB connection without blocking module load (non-Vercel runs
// listen immediately; Vercel connects lazily on the first request instead).
connectDb()
  .then(() => console.log("MongoDB connected"))
  .catch((err) => console.error("Initial DB connection failed (will retry on request):", err?.message));

if (!process.env.VERCEL) {
  app.listen(PORT, () => console.log(`Pizza & Pitha API listening on ${PORT} (auth at ${AUTH_BASE}/api/auth)`));
}

export default app;
