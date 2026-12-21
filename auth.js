import { betterAuth } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { jwt } from "better-auth/plugins";
import { db, mongoClient } from "./db.js";

const SERVER_URL = (process.env.BETTER_AUTH_URL || `http://localhost:${process.env.PORT || 8000}`).replace(/\/+$/, "");
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/+$/, "");
const extraOrigins = String(process.env.CLIENT_ORIGINS || "")
  .split(",")
  .map((o) => o.trim().replace(/\/+$/, ""))
  .filter(Boolean);

// Trim copy/paste whitespace/quotes — a stray space in GOOGLE_CLIENT_ID makes
// Google return "Error 401: invalid_client / The OAuth client was not found".
const googleClientId = String(process.env.GOOGLE_CLIENT_ID || "")
  .trim()
  .replace(/^"|"$/g, "")
  .trim();
const googleClientSecret = String(process.env.GOOGLE_CLIENT_SECRET || "")
  .trim()
  .replace(/^"|"$/g, "")
  .trim();
const googleConfigured = Boolean(googleClientId && googleClientSecret);

if (googleClientId && !googleClientSecret) {
  console.warn(
    "[google-auth] GOOGLE_CLIENT_ID is set but GOOGLE_CLIENT_SECRET is missing — Google login disabled."
  );
} else if (!googleClientId && googleClientSecret) {
  console.warn(
    "[google-auth] GOOGLE_CLIENT_SECRET is set but GOOGLE_CLIENT_ID is missing — Google login disabled."
  );
} else if (googleConfigured) {
  if (!/^\S+\.apps\.googleusercontent\.com$/.test(googleClientId)) {
    console.warn(
      `[google-auth] GOOGLE_CLIENT_ID looks malformed (expected "<id>.apps.googleusercontent.com"): "${googleClientId.slice(0, 12)}…". Google will likely return Error 401 invalid_client.`
    );
  } else {
    console.log(
      `[google-auth] Google login enabled (client ${googleClientId.slice(0, 9)}…${googleClientId.slice(-12)}). ` +
        `Required redirect URI in Google Cloud Console: ${SERVER_URL}/api/auth/callback/google`
    );
  }
}

/**
 * Better Auth runs on the Express server (mounted at /api/auth/* via toNodeHandler
 * in index.js) instead of a Next.js route handler.
 * Same MongoDB singleton/client as the REST APIs -> no connection duplication.
 * Same BETTER_AUTH_SECRET as before -> existing sessions keep working.
 */
// On Vercel the local .env is not deployed, so MongoDB/BETTER_AUTH_SECRET can
// be missing at cold start. Exporting `null` (instead of letting betterAuth
// or the Mongo adapter throw during module load) lets index.js answer with a
// clear 503 JSON naming the missing configuration instead of Vercel's opaque
// 500 FUNCTION_INVOCATION_FAILED page.
const authConfigured = Boolean(db && mongoClient && process.env.BETTER_AUTH_SECRET);
if (!authConfigured) {
  console.warn(
    "[auth] Better Auth disabled: MongoDB and/or BETTER_AUTH_SECRET is not configured on the server. " +
      "Set MONGODB_URI and BETTER_AUTH_SECRET in the server environment variables (Vercel dashboard for deployments), then redeploy/restart."
  );
}

const authConfig = {
  baseURL: SERVER_URL,
  secret: process.env.BETTER_AUTH_SECRET || undefined,
  database: mongodbAdapter(db, { client: mongoClient }),
  trustedOrigins: [
    "http://localhost:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:3001",
    CLIENT_URL,
    ...extraOrigins,
    // Production frontend (explicit, in addition to the wildcards below, so
    // sign-in works even if CLIENT_URL/CLIENT_ORIGINS on Vercel still hold
    // an older frontend domain).
    "https://client2-ten-eta.vercel.app",
    // Vercel preview hostnames change per deploy (client2-<hash>-<team>);
    // wildcard patterns keep previews/production trusted without env updates.
    // Keep in sync with vercelPreviewOrigin in index.js.
    "https://client2.vercel.app",
    "https://client2-*.vercel.app",
    "https://client.vercel.app",
    "https://client-*.vercel.app",
  ],
  // Frontend (client2-ten-eta.vercel.app) and backend
  // (server2-n4uf.vercel.app) are different *sites* in production, so
  // Better Auth's default SameSite=Lax session cookie is neither stored
  // nor sent on cross-site fetch/XHR calls — signup/login succeeded but
  // the app still looked logged-out. Cross-site cookies require
  // SameSite=None + Secure (+ Partitioned for Chrome's CHIPS handling).
  // Only apply this over HTTPS: on plain-http localhost a Secure/None
  // cookie would be rejected, and same-site Lax works fine there.
  advanced: SERVER_URL.startsWith("https://")
    ? {
        defaultCookieAttributes: {
          sameSite: "none",
          secure: true,
          partitioned: true,
        },
      }
    : {},
  emailAndPassword: { enabled: true },
  account: {
    accountLinking: {
      enabled: true,
      // This app sends no verification emails, so every password signup stays
      // emailVerified:false forever. Better Auth's default gate
      // (requireLocalEmailVerified:true) therefore rejects EVERY Google
      // sign-in whose email already has a password account with
      // "account_not_linked", even though Google proved ownership.
      // Relaxing ONLY the local gate still requires Google's signed ID token
      // to carry email_verified:true for the exact same email (no
      // trustedProviders / allowDifferentEmails shortcut), and Better Auth
      // flips the local row to emailVerified:true after the first link.
      requireLocalEmailVerified: false,
    },
  },
  // Google is registered only when credentials exist on the SERVER.
  socialProviders: googleConfigured
    ? {
        google: {
          clientId: googleClientId,
          clientSecret: googleClientSecret,
          mapProfileToUser: () => ({ role: "user" }),
        },
      }
    : {},
  user: {
    additionalFields: {
      // Client can never set role/premium at signup (input:false).
      // Signup intent (user/vendor) is applied by the Express backend after
      // signup through POST /api/users/me/set-role, which only allows
      // user <-> vendor and never admin. Admin is promoted manually in MongoDB.
      role: {
        type: ["user", "vendor", "admin"],
        required: false,
        input: false,
        defaultValue: "user",
      },
      // Spec field name:
      premium: {
        type: "boolean",
        required: false,
        input: false,
        defaultValue: false,
      },
      // Legacy field used by the previous version of this project; kept in
      // sync with `premium` by the backend so old documents keep working.
      isPremium: {
        type: "boolean",
        required: false,
        input: false,
        defaultValue: false,
      },
    },
  },
  plugins: [jwt()],
};

export const auth = authConfigured ? betterAuth(authConfig) : null;
