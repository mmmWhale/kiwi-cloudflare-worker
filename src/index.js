/**
 * KIWI Unified Zero-Login & Zero-Daemon Serverless Relay (Scheme A + Scheme B + Scheme C)
 * =======================================================================================
 * Bind a KV namespace named `KIWI_KV` and secret `KIWI_AUTH_TOKEN` in Cloudflare Workers
 * (optional secret `KIWI_E2E_KEY` for AES-256-GCM E2E encryption at rest, and optional Cron
 * Trigger e.g. `"0,15,30,45 * * * *"` every 15 minutes in `wrangler.toml` / Cloudflare Dashboard):
 *
 *   1. Quota Bridge & Hook Relay (`/api/v1/quota`, KV key `"latest_quota"`, 7-day TTL):
 *      - Scheme A CLI Hooks (`Stop` / `notify`) & Desktop `KIWI Studio` push via `PUT /api/v1/quota`
 *      - iPhone / Mac / Windows KIWI app & widgets pull via `GET /api/v1/quota`
 *   2. Mac <-> iPhone <-> Windows Two-Way E2E Sync (`/api/v1/sync`, KV key `"latest_sync"`):
 *      - Encrypted LWW + tombstone sync envelopes via `GET / PUT / POST /api/v1/sync`
 *   3. Scheme B Serverless 7x24 Headless Quota Cron (`scheduled()` + Write-Only Vault):
 *      - `PUT /api/v1/headless-auth`: Write-only provisioning of ISOLATED OAuth sessions
 *        (Codex / Claude Code / Antigravity) & Scheme C Read-Only API Keys (raw secrets can NEVER be read back via GET!)
 *      - `DELETE /api/v1/headless-auth`: Revokes stored headless credentials (`?provider=codex|claude|...` or all)
 *      - `GET /api/v1/headless-status`: Returns masked 4-char hints & last Cron execution diagnostics only
 *      - `POST /api/v1/cron-trigger`: Triggers an immediate serverless quota sample & E2E KV update
 *
 * Cryptographic Wire Compatibility:
 *   - WebCrypto `HKDF-SHA256` (`info = "KIWI-QUOTA-E2E-V1"`) + `AES-256-GCM` (16B salt, 12B nonce, 16B tag)
 *     is 100% byte-for-byte compatible with iOS/macOS Swift `CryptoKit`, `kiwi_quota_bridge.py`, and Windows Rust.
 */

const QUOTA_PATH = "/api/v1/quota";
const SYNC_PATH = "/api/v1/sync";
const HEADLESS_AUTH_PATH = "/api/v1/headless-auth";
const HEADLESS_STATUS_PATH = "/api/v1/headless-status";
const CRON_TRIGGER_PATH = "/api/v1/cron-trigger";
const BOOTSTRAP_PATH = "/api/v1/bootstrap";
const BOOTSTRAP_STATUS_PATH = "/api/v1/bootstrap-status";
const SETUP_PATH = "/setup";

const KV_KEY_QUOTA = "latest_quota";
const KV_KEY_SYNC = "latest_sync";
const KV_KEY_HEADLESS_AUTH = "headless_auth_v1";
const KV_KEY_HEADLESS_META = "headless_meta_v1";
const KV_KEY_CRON_LOCK = "cron_lock_v1";
const KV_KEY_BOOTSTRAP_CONFIG = "bootstrap_config_v1";

const QUOTA_TTL_SECONDS = 7 * 86400; // 7 days (survives multi-day laptop sleep / weekends)
const CRON_LOCK_TTL_SECONDS = 60;    // Cloudflare KV minimum expirationTtl is 60s
const MAX_QUOTA_PAYLOAD_BYTES = 65536;
const MAX_SYNC_PAYLOAD_BYTES = 1048576;
const MAX_AUTH_PAYLOAD_BYTES = 32768;

const CODEX_OAUTH_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
const CLAUDE_DEFAULT_OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const QUOTA_HKDF_INFO = "KIWI-QUOTA-E2E-V1";

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: JSON_HEADERS
  });
}

async function timingSafeEqualStrings(a, b) {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b))
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const clean = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function deriveQuotaAesKey(passphrase, saltBytes, usages, hkdfInfo = QUOTA_HKDF_INFO) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes,
      info: enc.encode(hkdfInfo)
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

export async function encryptQuotaEnvelope(payloadObj, passphrase) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveQuotaAesKey(passphrase, salt, ["encrypt"]);
  const plaintext = enc.encode(JSON.stringify(payloadObj));
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, key, plaintext)
  );
  const ciphertext = sealed.slice(0, sealed.length - 16);
  const tag = sealed.slice(sealed.length - 16);
  return {
    encrypted: true,
    alg: "AES-256-GCM",
    salt: bytesToBase64(salt),
    nonce: bytesToBase64(nonce),
    ciphertext: bytesToBase64(ciphertext),
    tag: bytesToBase64(tag)
  };
}

export async function decryptQuotaEnvelope(envelope, passphrase, hkdfInfo = QUOTA_HKDF_INFO) {
  if (!passphrase) return null;
  try {
    const salt = base64ToBytes(envelope.salt);
    const nonce = base64ToBytes(envelope.nonce);
    const ciphertext = base64ToBytes(envelope.ciphertext);
    const tag = base64ToBytes(envelope.tag);
    const combined = new Uint8Array(ciphertext.length + tag.length);
    combined.set(ciphertext, 0);
    combined.set(tag, ciphertext.length);
    const key = await deriveQuotaAesKey(passphrase, salt, ["decrypt"], hkdfInfo);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, tagLength: 128 },
      key,
      combined
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  } catch {
    return null;
  }
}

function isEncryptedEnvelope(parsed) {
  return (
    parsed &&
    parsed.encrypted === true &&
    typeof parsed.alg === "string" &&
    parsed.alg.length > 0 &&
    typeof parsed.salt === "string" &&
    parsed.salt.length > 0 &&
    typeof parsed.nonce === "string" &&
    parsed.nonce.length > 0 &&
    typeof parsed.ciphertext === "string" &&
    parsed.ciphertext.length > 0 &&
    typeof parsed.tag === "string" &&
    parsed.tag.length > 0
  );
}

function isValidQuotaPayload(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false;
  }
  if (parsed.encrypted === true) {
    return isEncryptedEnvelope(parsed);
  }
  return Array.isArray(parsed.accounts);
}

function isValidSyncPayload(parsed) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false;
  }
  if (parsed.encrypted === true) {
    return isEncryptedEnvelope(parsed);
  }
  return (
    typeof parsed.schemaVersion === "number" &&
    parsed.schemaVersion >= 1 &&
    typeof parsed.syncMetadata === "object" &&
    parsed.syncMetadata !== null &&
    !Array.isArray(parsed.syncMetadata)
  );
}

function maskHint(secret) {
  if (typeof secret !== "string") return "";
  const s = secret.trim();
  if (!s) return "";
  return s.length > 4 ? `••••${s.slice(-4)}` : "••••";
}

function optNumber(val) {
  if (val === null || val === undefined || typeof val === "boolean") return null;
  const n = typeof val === "number" ? val : Number(String(val).trim());
  return Number.isFinite(n) ? n : null;
}

function isoToEpochSec(raw) {
  if (!raw) return null;
  if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
    return raw > 1e10 ? Math.round(raw / 1000) : Math.round(raw);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const asNum = Number(trimmed);
    if (Number.isFinite(asNum) && asNum > 0) {
      return asNum > 1e10 ? Math.round(asNum / 1000) : Math.round(asNum);
    }
    const ms = Date.parse(trimmed);
    if (Number.isFinite(ms) && ms > 0) {
      return Math.round(ms / 1000);
    }
  }
  return null;
}

function decodeJwtClaims(jwt) {
  if (typeof jwt !== "string") return {};
  const parts = jwt.split(".");
  if (parts.length < 2) return {};
  try {
    return JSON.parse(new TextDecoder().decode(base64ToBytes(parts[1])));
  } catch {
    return {};
  }
}

function isJwtExpired(jwt, leewaySec = 120) {
  const claims = decodeJwtClaims(jwt);
  const exp = optNumber(claims.exp);
  if (!exp) return true;
  return Math.floor(Date.now() / 1000) + leewaySec >= exp;
}

export function planSpecificityRank(label) {
  if (typeof label !== "string" || !label.trim()) return 0;
  const low = label.trim().toLowerCase();
  const genericExact = new Set([
    "google antigravity",
    "antigravity",
    "openai codex",
    "codex",
    "claude code",
    "claude",
    "cursor",
    "openrouter",
    "deepseek",
    "mac 同步",
    "mac sync",
    "win 同步",
    "windows 同步",
    "lan bridge",
    "cloudflare cron",
    "serverless cron",
    "antigravity (quota unknown)",
    "codex (quota unknown)",
    "claude (quota unknown)"
  ]);
  if (genericExact.has(low)) return 0;
  if (
    low.includes("pro/ultra") ||
    low.includes("ultra/pro") ||
    low.includes("free/plus") ||
    low.includes("plus/free") ||
    low.includes("/")
  ) {
    return 1;
  }
  if (
    low.includes("live") ||
    low.includes("sync") ||
    low.includes("remote") ||
    low.includes("oauth") ||
    low.includes("quota unknown")
  ) {
    return 0;
  }
  return 2;
}

export function formatCodexPlanLabel(rawPlan) {
  if (typeof rawPlan !== "string" || !rawPlan.trim()) return "";
  const trimmed = rawPlan.trim();
  const low = trimmed.toLowerCase();
  const table = {
    free: "Codex Free",
    go: "Codex Go",
    plus: "Codex Plus",
    pro: "Codex Pro",
    team: "Codex Team",
    business: "Codex Business",
    edu: "Codex Edu",
    enterprise: "Codex Enterprise"
  };
  if (table[low]) return table[low];
  if (low.startsWith("codex")) {
    const suffix = trimmed.slice(5).trim();
    if (suffix && table[suffix.toLowerCase()]) return table[suffix.toLowerCase()];
    return trimmed;
  }
  if (planSpecificityRank(trimmed) === 0) return "";
  return `Codex ${trimmed[0].toUpperCase()}${trimmed.slice(1)}`;
}

export function extractCodexJwtPlanLabel(jwt) {
  if (typeof jwt !== "string" || !jwt.trim()) return "";
  const claims = decodeJwtClaims(jwt.trim());
  const authClaim =
    claims["https://api.openai.com/auth"] && typeof claims["https://api.openai.com/auth"] === "object"
      ? claims["https://api.openai.com/auth"]
      : {};
  const raw = String(
    authClaim.chatgpt_plan_type ||
      claims.chatgpt_plan_type ||
      claims.plan_type ||
      ""
  ).trim();
  return formatCodexPlanLabel(raw);
}

export function inferClaudePlanLabelFromObject(obj) {
  if (!obj || typeof obj !== "object") return "";
  const acct = obj.account && typeof obj.account === "object" ? obj.account : {};
  const org = obj.organization && typeof obj.organization === "object" ? obj.organization : {};
  const tokens = [
    org.rate_limit_tier,
    org.rateLimitTier,
    obj.rate_limit_tier,
    obj.rateLimitTier,
    org.organization_type,
    org.organizationType,
    obj.organization_type,
    obj.organizationType,
    obj.subscription_type,
    obj.subscriptionType,
    org.subscription_type,
    org.subscriptionType,
    org.billing_type,
    org.billingType,
    obj.billing_type,
    obj.billingType,
    obj.plan,
    obj.tier
  ]
    .filter((v) => typeof v === "string" && v.trim())
    .map((v) => v.trim().toLowerCase());
  const combined = tokens.join(" ");
  if (combined.includes("20x")) return "Claude Max 20x";
  if (combined.includes("5x")) return "Claude Max 5x";
  if (combined.includes("max") || acct.has_claude_max === true || obj.has_claude_max === true) {
    return "Claude Max";
  }
  if (combined.includes("enterprise")) return "Claude Enterprise";
  if (combined.includes("team")) return "Claude Team";
  if (combined.includes("pro") || acct.has_claude_pro === true || obj.has_claude_pro === true) {
    return "Claude Pro";
  }
  if (combined.includes("free")) return "Claude Free";
  if (
    typeof acct.has_claude_pro === "boolean" &&
    acct.has_claude_pro === false &&
    acct.has_claude_max !== true &&
    typeof acct.email === "string" &&
    acct.email.includes("@")
  ) {
    return "Claude Free";
  }
  return "";
}

export function normalizeAntigravityTierLabel(rawTier) {
  if (typeof rawTier !== "string" || !rawTier.trim()) return "";
  const trimmed = rawTier.trim();
  const low = trimmed.toLowerCase();
  if (low.includes("pro/ultra") || low.includes("ultra/pro")) return "Antigravity Pro/Ultra";
  if (low.includes("free/plus") || low.includes("plus/free")) return "Antigravity Free/Plus";
  if (low.includes("ultra")) return "Antigravity Google AI Ultra";
  if (low.includes("team") && (low.includes("premium") || low.includes("pro"))) {
    return "Antigravity Team Premium";
  }
  if (low.includes("team")) return "Antigravity Team Standard";
  if (low.includes("enterprise")) return "Antigravity Gemini Enterprise";
  if (low.includes("pay-as-you-go") || low.includes("pay as you go") || low.includes("payg")) {
    return "Antigravity Pay-As-You-Go";
  }
  if (low.includes("plus")) return "Antigravity Google AI Plus";
  if (low.includes("pro") || low.includes("premium")) return "Antigravity Google AI Pro";
  if (low.includes("free") || low.includes("starter quota")) return "Antigravity Free";
  return "";
}

export function extractAntigravityTierFromLoadCodeAssist(doc) {
  if (!doc || typeof doc !== "object") return "";
  const readTierNode = (node) => {
    if (!node) return "";
    if (typeof node === "string") return normalizeAntigravityTierLabel(node);
    if (typeof node === "object") {
      return (
        normalizeAntigravityTierLabel(node.name) ||
        normalizeAntigravityTierLabel(node.displayName) ||
        normalizeAntigravityTierLabel(node.id) ||
        normalizeAntigravityTierLabel(node.tierId) ||
        ""
      );
    }
    return "";
  };
  return (
    readTierNode(doc.paidTier || doc.paid_tier) ||
    readTierNode(doc.currentTier || doc.current_tier) ||
    readTierNode(doc.userTier || doc.user_tier) ||
    normalizeAntigravityTierLabel(doc.planTier || doc.plan_tier || doc.planName || "")
  );
}

function canonicalPlatformKey(raw) {
  if (typeof raw !== "string") return "";
  const c = raw.trim().toLowerCase().replace(/[-_\s]/g, "");
  if (["antigravity", "anti", "agy", "googleantigravity"].includes(c)) return "antigravity";
  if (["codex", "openai", "openaicodex", "chatgpt"].includes(c)) return "codex";
  if (["claudecode", "claude", "anthropic"].includes(c)) return "claudeCode";
  if (["cursor", "cursorpro"].includes(c)) return "cursor";
  if (c === "openrouter") return "openRouter";
  if (["deepseek", "deepseekapi"].includes(c)) return "deepSeek";
  return raw.trim();
}

// ============================================================================
// Scheme B Upstream Headless Quota Fetchers (Isolated OAuth + Read-Only Keys)
// ============================================================================

async function fetchWithTimeout(url, options = {}, timeoutMs = 8500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function sampleCodexHeadless(codexCfg, nowSec) {
  let accessToken = (codexCfg.accessToken || "").trim();
  let refreshToken = (codexCfg.refreshToken || "").trim();
  let idToken = (codexCfg.idToken || "").trim();
  let accountId = (codexCfg.accountId || "").trim();
  let accountName = (codexCfg.accountName || "").trim();
  let mutated = false;

  const doRefresh = async () => {
    if (!refreshToken) return false;
    const resp = await fetchWithTimeout("https://auth.openai.com/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "codex_cli_rs/0.1.0"
      },
      body: JSON.stringify({
        client_id: codexCfg.clientId || CODEX_OAUTH_CLIENT_ID,
        grant_type: "refresh_token",
        refresh_token: refreshToken
      })
    });
    if (!resp.ok) {
      throw new Error(`Codex OAuth refresh HTTP ${resp.status}`);
    }
    const data = await resp.json();
    if (!data || !data.access_token) {
      throw new Error("Codex OAuth refresh missing access_token");
    }
    accessToken = data.access_token.trim();
    if (data.refresh_token && typeof data.refresh_token === "string" && data.refresh_token.trim()) {
      refreshToken = data.refresh_token.trim();
    }
    if (data.id_token && typeof data.id_token === "string" && data.id_token.trim()) {
      idToken = data.id_token.trim();
    }
    const claims = decodeJwtClaims(accessToken);
    const idClaims = idToken ? decodeJwtClaims(idToken) : {};
    const authClaim = claims["https://api.openai.com/auth"] || {};
    const profClaim = claims["https://api.openai.com/profile"] || {};
    accountId = authClaim.chatgpt_account_id || claims.chatgpt_account_id || accountId;
    accountName = idClaims.email || profClaim.email || claims.email || accountName;
    mutated = true;
    return true;
  };

  if (!accessToken || isJwtExpired(accessToken)) {
    await doRefresh();
  }
  if (!accessToken) {
    throw new Error("No valid Codex accessToken or refreshToken");
  }

  const queryUsage = async () => {
    const headers = {
      "Authorization": `Bearer ${accessToken}`,
      "Accept": "application/json",
      "User-Agent": "codex_cli_rs/0.1.0"
    };
    if (accountId) headers["ChatGPT-Account-Id"] = accountId;
    return fetchWithTimeout("https://chatgpt.com/backend-api/wham/usage", { headers });
  };

  let resp = await queryUsage();
  if ((resp.status === 401 || resp.status === 403) && refreshToken) {
    await doRefresh();
    resp = await queryUsage();
  }
  if (!resp.ok) {
    throw new Error(`Codex wham/usage HTTP ${resp.status}`);
  }
  const parsed = await resp.json();

  const windows = [];
  const pushRateLimit = (rl) => {
    if (!rl || typeof rl !== "object") return;
    if (rl.primary_window) windows.push(["primary", rl.primary_window]);
    if (rl.secondary_window) windows.push(["secondary", rl.secondary_window]);
    if (Array.isArray(rl.windows)) {
      for (const w of rl.windows) windows.push(["list", w]);
    }
  };
  pushRateLimit(parsed.rate_limit);
  if (Array.isArray(parsed.additional_rate_limits)) {
    for (const item of parsed.additional_rate_limits) pushRateLimit(item && item.rate_limit);
  }

  let u5 = null, r5 = null, u7 = null, r7 = null, fbShort = null;
  for (const [role, win] of windows) {
    if (!win || typeof win !== "object") continue;
    const used = optNumber(win.used_percent);
    if (used === null) continue;
    const rstAt = isoToEpochSec(win.reset_at) ||
      (optNumber(win.reset_after_seconds) > 0 ? nowSec + Math.round(optNumber(win.reset_after_seconds)) : null);
    const dur = optNumber(win.limit_window_seconds);
    if (dur && dur > 0) {
      if (dur >= 86400) {
        if (u7 === null) { u7 = used; r7 = rstAt; }
      } else if (dur >= 14400 && dur <= 21600) {
        if (u5 === null) { u5 = used; r5 = rstAt; }
      } else if (!fbShort) {
        fbShort = [used, rstAt];
      }
    } else if (rstAt && rstAt - nowSec > 21600) {
      if (u7 === null) { u7 = used; r7 = rstAt; }
    } else if (role === "primary" && u5 === null) {
      u5 = used; r5 = rstAt;
    } else if (u7 === null) {
      u7 = used; r7 = rstAt;
    }
  }
  if (u5 === null && fbShort) {
    u5 = fbShort[0];
    r5 = fbShort[1];
  }
  if (u5 === null && u7 === null) {
    throw new Error("Codex wham/usage returned no active quota windows");
  }

  const rawPlan = String(
    parsed.plan_type ||
      (parsed.account && parsed.account.plan_type) ||
      ""
  ).trim();
  const resolvedExactPlan =
    formatCodexPlanLabel(rawPlan) ||
    extractCodexJwtPlanLabel(idToken) ||
    extractCodexJwtPlanLabel(accessToken);
  const storedPlan =
    planSpecificityRank(codexCfg.planLabel) > 0 ? String(codexCfg.planLabel).trim() : "";
  const planLabel = resolvedExactPlan || storedPlan || "Codex Live";
  const resolvedEmail = (
    parsed.email ||
    parsed.account_email ||
    (parsed.user && parsed.user.email) ||
    accountName ||
    ""
  ).trim();

  if (resolvedExactPlan && codexCfg.planLabel !== resolvedExactPlan) {
    codexCfg.planLabel = resolvedExactPlan;
    mutated = true;
  }
  if (resolvedEmail && codexCfg.accountName !== resolvedEmail) {
    codexCfg.accountName = resolvedEmail;
    mutated = true;
  }

  if (mutated) {
    codexCfg.accessToken = accessToken;
    codexCfg.refreshToken = refreshToken;
    if (idToken) codexCfg.idToken = idToken;
    codexCfg.accountId = accountId;
    if (resolvedEmail) codexCfg.accountName = resolvedEmail;
  }

  return {
    mutated,
    item: {
      platform: "codex",
      planLabel,
      usedValue: u5,
      totalLimit: u5 !== null ? 100.0 : null,
      weeklyUsedValue: u7,
      weeklyTotalLimit: u7 !== null ? 100.0 : null,
      unit: "%",
      resetAt: r5,
      weeklyResetAt: r7,
      sampledAt: nowSec,
      metricKind: "rollingWindow",
      secondaryLabel: "Cloudflare Cron",
      accountName: resolvedEmail || undefined,
      accountIdentity: resolvedEmail || undefined,
      syncMode: "serverless_cron"
    }
  };
}

async function sampleClaudeHeadless(claudeCfg, nowSec) {
  let accessToken = (claudeCfg.accessToken || "").trim();
  let refreshToken = (claudeCfg.refreshToken || "").trim();
  let expiresAtSec = optNumber(claudeCfg.expiresAtSec) || 0;
  const clientId = (claudeCfg.clientId || CLAUDE_DEFAULT_OAUTH_CLIENT_ID).trim();
  let mutated = false;

  const doRefresh = async () => {
    if (!refreshToken) return false;
    const endpoints = [
      "https://auth.claude.com/v1/oauth/token",
      "https://console.anthropic.com/v1/oauth/token"
    ];
    let lastStatus = 0;
    for (const ep of endpoints) {
      const resp = await fetchWithTimeout(ep, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json"
        },
        body: JSON.stringify({
          grant_type: "refresh_token",
          refresh_token: refreshToken,
          client_id: clientId
        })
      });
      lastStatus = resp.status;
      if (!resp.ok) continue;
      const data = await resp.json();
      if (data && data.access_token) {
        accessToken = data.access_token.trim();
        if (data.refresh_token && typeof data.refresh_token === "string" && data.refresh_token.trim()) {
          refreshToken = data.refresh_token.trim();
        }
        const expIn = optNumber(data.expires_in) || 3600;
        expiresAtSec = nowSec + Math.round(expIn);
        mutated = true;
        return true;
      }
    }
    throw new Error(`Claude OAuth refresh HTTP ${lastStatus}`);
  };

  if (!accessToken || (expiresAtSec > 0 && nowSec + 120 >= expiresAtSec)) {
    if (refreshToken) await doRefresh();
  }
  if (!accessToken) {
    throw new Error("No valid Claude accessToken or refreshToken");
  }

  const queryUsage = () =>
    fetchWithTimeout("https://api.anthropic.com/api/oauth/usage", {
      headers: {
        "Authorization": `Bearer ${accessToken}`,
        "anthropic-beta": "oauth-2025-04-20",
        "Accept": "application/json"
      }
    });

  let resp = await queryUsage();
  if ((resp.status === 401 || resp.status === 403) && refreshToken) {
    await doRefresh();
    resp = await queryUsage();
  }
  if (!resp.ok) {
    throw new Error(`Claude oauth/usage HTTP ${resp.status}`);
  }
  const data = await resp.json();
  const fh = data && data.five_hour;
  const sd = data && data.seven_day;
  const normPct = (win) => {
    if (!win || typeof win !== "object") return null;
    const raw = optNumber(win.utilization);
    if (raw === null) return null;
    const scaled = raw > 0 && raw <= 1.0 && !win.resets_at ? raw * 100.0 : raw;
    return Math.min(100.0, Math.max(0.0, Math.round(scaled * 10) / 10));
  };
  const u5 = normPct(fh);
  const u7 = normPct(sd);
  if (u5 === null && u7 === null) {
    throw new Error("Claude oauth/usage returned empty windows");
  }

  const lastProfileCheck = optNumber(claudeCfg.profileCheckedAtSec) || 0;
  if (
    planSpecificityRank(claudeCfg.planLabel) < 2 ||
    !claudeCfg.accountName ||
    nowSec - lastProfileCheck >= 21600
  ) {
    try {
      const profResp = await fetchWithTimeout(
        "https://api.anthropic.com/api/oauth/profile",
        {
          headers: {
            "Authorization": `Bearer ${accessToken}`,
            "anthropic-beta": "oauth-2025-04-20",
            "Accept": "application/json"
          }
        },
        5000
      );
      if (profResp.ok) {
        const profData = await profResp.json();
        const detectedPlan = inferClaudePlanLabelFromObject(profData);
        if (detectedPlan && claudeCfg.planLabel !== detectedPlan) {
          claudeCfg.planLabel = detectedPlan;
        }
        const profEmail = String(
          (profData && profData.account && profData.account.email) ||
            (profData && profData.email) ||
            ""
        ).trim();
        if (profEmail && claudeCfg.accountName !== profEmail) {
          claudeCfg.accountName = profEmail;
        }
        claudeCfg.profileCheckedAtSec = nowSec;
        mutated = true;
      } else if (profResp.status === 403 || profResp.status === 404) {
        claudeCfg.profileCheckedAtSec = nowSec;
        mutated = true;
      }
    } catch {
      // Non-fatal: tokens lacking user:profile scope or transient profile outages must not fail quota sampling
    }
  }

  if (mutated) {
    claudeCfg.accessToken = accessToken;
    claudeCfg.refreshToken = refreshToken;
    claudeCfg.expiresAtSec = expiresAtSec;
  }

  const effectiveClaudePlan =
    planSpecificityRank(claudeCfg.planLabel) > 0
      ? String(claudeCfg.planLabel).trim()
      : "Claude OAuth Live";

  return {
    mutated,
    item: {
      platform: "claudeCode",
      planLabel: effectiveClaudePlan,
      usedValue: u5,
      totalLimit: u5 !== null ? 100.0 : null,
      weeklyUsedValue: u7,
      weeklyTotalLimit: u7 !== null ? 100.0 : null,
      unit: "%",
      resetAt: fh ? isoToEpochSec(fh.resets_at) : null,
      weeklyResetAt: sd ? isoToEpochSec(sd.resets_at) : null,
      sampledAt: nowSec,
      metricKind: "rollingWindow",
      secondaryLabel: "Cloudflare Cron",
      accountName: claudeCfg.accountName || undefined,
      accountIdentity: claudeCfg.accountName || undefined,
      syncMode: "serverless_cron"
    }
  };
}

function parseAntigravityBucketsFromJson(root, nowSec) {
  const groups = new Map();
  const isDisabled = (d) =>
    d.disabled === true ||
    d.isDisabled === true ||
    d.enabled === false ||
    d.isEnabled === false ||
    ["disabled", "inactive", "unavailable", "off"].includes(String(d.status || "").toLowerCase());

  const detectGroup = (label) => {
    const low = label.toLowerCase();
    if (["lite", "autocomplete", "image", "tab"].some((k) => low.includes(k))) return ["hidden_auxiliary", -20];
    if (["claude", "gpt", "openai", "anthropic", "third"].some((k) => low.includes(k))) return ["third_party", 1];
    if (low.includes("gemini")) {
      if (["argon", "carbon", "neon", "hydrogen", "experimental"].some((k) => low.includes(k))) {
        return ["gemini_specialized", 5];
      }
      return ["gemini", 10];
    }
    return ["default", 3];
  };

  const extractUsed = (d) => {
    for (const k of ["usedPercent", "used_percent", "utilization"]) {
      const v = optNumber(d[k]);
      if (v !== null) return Math.min(100, Math.max(0, Math.round((k === "utilization" && v <= 1 ? v * 100 : v) * 10) / 10));
    }
    for (const k of ["remainingFraction", "remaining_fraction"]) {
      const v = optNumber(d[k]);
      if (v !== null) {
        const rem = v <= 1 ? v * 100 : v;
        return Math.min(100, Math.max(0, Math.round((100 - rem) * 10) / 10));
      }
    }
    for (const k of ["remainingPercent", "remaining_percent", "remaining"]) {
      const v = optNumber(d[k]);
      if (v !== null) {
        const rem = v > 0 && v < 1 ? v * 100 : v;
        return Math.min(100, Math.max(0, Math.round((100 - rem) * 10) / 10));
      }
    }
    return null;
  };

  const walk = (node, ctxLabel, gKey, gPrio) => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item, ctxLabel, gKey, gPrio);
      return;
    }
    if (!node || typeof node !== "object" || isDisabled(node)) return;
    const own = ["id", "bucketId", "groupId", "groupName", "name", "displayName", "title", "label", "cadence", "window", "model"]
      .map((k) => (typeof node[k] === "string" ? node[k] : ""))
      .filter(Boolean)
      .join(" ");
    const combined = [ctxLabel, own].filter(Boolean).join(" ");
    let curG = gKey;
    let curP = gPrio;
    if (own) {
      const [dg, dp] = detectGroup(own);
      if (dg !== "default" || !curG) {
        curG = dg;
        curP = dp;
      }
    }
    const qinfo = node.quotaInfo && typeof node.quotaInfo === "object" ? node.quotaInfo : null;
    if (!qinfo || !isDisabled(qinfo)) {
      const target = qinfo || node;
      const used = extractUsed(target);
      if (used !== null) {
        const rAt = isoToEpochSec(target.resetTime || target.reset_time || target.resetAt || target.resets_at || node.resetTime);
        const low = combined.toLowerCase();
        const winSec = optNumber(target.limitWindowSeconds ?? target.limit_window_seconds ?? target.windowSeconds);
        let bucket = null;
        if (["weekly", "7-day", "7 day", "7d", "week"].some((k) => low.includes(k))) bucket = "7d";
        else if (["five hour", "five-hour", "5-hour", "5h"].some((k) => low.includes(k))) bucket = "5h";
        else if (winSec !== null) bucket = winSec >= 86400 ? "7d" : "5h";
        else if (rAt !== null) bucket = rAt - nowSec > 21600 ? "7d" : "5h";

        const [fbG, fbP] = detectGroup(combined);
        const effG = curG || fbG;
        const effP = curG ? curP : fbP;
        if (bucket && effG !== "hidden_auxiliary") {
          const entry = groups.get(effG) || { prio: effP, c5: [], c7: [] };
          entry.prio = Math.max(entry.prio, effP);
          if (bucket === "5h") entry.c5.push({ used, rAt });
          else entry.c7.push({ used, rAt });
          groups.set(effG, entry);
        }
      }
    }
    for (const [k, v] of Object.entries(node)) {
      if (v && typeof v === "object") {
        walk(v, k === "quotaInfo" ? combined : [combined, k].filter(Boolean).join(" "), curG, curP);
      }
    }
  };

  walk(root, "", null, 0);
  let best = null;
  for (const val of groups.values()) {
    const both = val.c5.length > 0 && val.c7.length > 0 ? 1 : 0;
    const score = val.prio * 10 + both;
    if (!best || score > best.score) best = { score, val };
  }
  if (!best) return null;
  const pick = (arr) => arr.sort((a, b) => ((b.rAt ? 1 : 0) - (a.rAt ? 1 : 0)) || b.used - a.used)[0] || null;
  const b5 = pick(best.val.c5);
  const b7 = pick(best.val.c7);
  const has3P = groups.has("third_party");
  let plan = "Antigravity Live";
  if (b5 && b7 && has3P) plan = "Antigravity Pro/Ultra";
  else if (!b5 && b7 && !has3P) plan = "Antigravity Free/Plus";
  return {
    u5: b5 ? b5.used : null,
    r5: b5 ? b5.rAt : null,
    u7: b7 ? b7.used : null,
    r7: b7 ? b7.rAt : null,
    plan
  };
}

async function sampleAntigravityHeadless(agyCfg, nowSec) {
  let accessToken = (agyCfg.accessToken || "").trim();
  const refreshToken = (agyCfg.refreshToken || "").trim();
  const clientId = (agyCfg.clientId || "").trim();
  const clientSecret = (agyCfg.clientSecret || "").trim();
  let expiresAtSec = optNumber(agyCfg.expiresAtSec) || 0;
  let mutated = false;

  const doRefresh = async () => {
    if (!refreshToken || !clientId) return false;
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: clientId
    });
    if (clientSecret) form.set("client_secret", clientSecret);
    const resp = await fetchWithTimeout("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString()
    });
    if (!resp.ok) throw new Error(`Google OAuth refresh HTTP ${resp.status}`);
    const data = await resp.json();
    if (!data || !data.access_token) throw new Error("Google OAuth refresh missing access_token");
    accessToken = data.access_token.trim();
    expiresAtSec = nowSec + Math.round(optNumber(data.expires_in) || 3600);
    mutated = true;
    return true;
  };

  if ((!accessToken || (expiresAtSec > 0 && nowSec + 120 >= expiresAtSec)) && refreshToken && clientId) {
    await doRefresh();
  }
  if (!accessToken) {
    throw new Error("No valid Antigravity accessToken or refreshToken+clientId");
  }

  const queryCloudCode = () =>
    fetchWithTimeout("https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${accessToken}`,
        "Content-Type": "application/json; charset=utf-8",
        "Accept": "application/json",
        "User-Agent": "antigravity/1.104.0"
      },
      body: "{}"
    });

  let resp = await queryCloudCode();
  if ((resp.status === 401 || resp.status === 403) && refreshToken && clientId) {
    await doRefresh();
    resp = await queryCloudCode();
  }
  if (!resp.ok) {
    throw new Error(`Cloud Code quota HTTP ${resp.status}`);
  }
  const parsed = parseAntigravityBucketsFromJson(await resp.json(), nowSec);
  if (!parsed || (parsed.u5 === null && parsed.u7 === null)) {
    throw new Error("Cloud Code quota returned no buckets");
  }

  const lastTierCheck = optNumber(agyCfg.tierCheckedAtSec) || 0;
  if (planSpecificityRank(agyCfg.planLabel) < 2 || nowSec - lastTierCheck >= 21600) {
    try {
      const lcaResp = await fetchWithTimeout(
        "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${accessToken}`,
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "antigravity/1.104.0"
          },
          body: JSON.stringify({
            metadata: {
              ideType: "IDE_UNSPECIFIED",
              platform: "PLATFORM_UNSPECIFIED",
              pluginType: "GEMINI"
            }
          })
        },
        5000
      );
      if (lcaResp.ok) {
        const lcaJson = await lcaResp.json();
        const exactTier = extractAntigravityTierFromLoadCodeAssist(lcaJson);
        if (exactTier && agyCfg.planLabel !== exactTier) {
          agyCfg.planLabel = exactTier;
        }
        agyCfg.tierCheckedAtSec = nowSec;
        mutated = true;
      } else if (lcaResp.status === 403 || lcaResp.status === 404) {
        agyCfg.tierCheckedAtSec = nowSec;
        mutated = true;
      }
    } catch {
      // Non-fatal fallback to structural bucket inference
    }
  }

  if (!agyCfg.accountName) {
    try {
      const uiResp = await fetchWithTimeout(
        "https://www.googleapis.com/oauth2/v3/userinfo",
        {
          headers: {
            "Authorization": `Bearer ${accessToken}`,
            "Accept": "application/json"
          }
        },
        4500
      );
      if (uiResp.ok) {
        const uiJson = await uiResp.json();
        const email = String((uiJson && uiJson.email) || "").trim();
        if (email) {
          agyCfg.accountName = email;
          mutated = true;
        }
      }
    } catch {
      // Non-fatal
    }
  }

  const effectiveAgyPlan =
    planSpecificityRank(agyCfg.planLabel) >= planSpecificityRank(parsed.plan) && agyCfg.planLabel
      ? String(agyCfg.planLabel).trim()
      : parsed.plan;
  if (planSpecificityRank(effectiveAgyPlan) > planSpecificityRank(agyCfg.planLabel)) {
    agyCfg.planLabel = effectiveAgyPlan;
    mutated = true;
  }

  if (mutated) {
    agyCfg.accessToken = accessToken;
    agyCfg.expiresAtSec = expiresAtSec;
  }

  return {
    mutated,
    item: {
      platform: "antigravity",
      planLabel: effectiveAgyPlan,
      usedValue: parsed.u5,
      totalLimit: parsed.u5 !== null ? 100.0 : null,
      weeklyUsedValue: parsed.u7,
      weeklyTotalLimit: parsed.u7 !== null ? 100.0 : null,
      unit: "%",
      resetAt: parsed.r5,
      weeklyResetAt: parsed.r7,
      sampledAt: nowSec,
      metricKind: "rollingWindow",
      secondaryLabel: "Cloudflare Cron",
      accountName: agyCfg.accountName || undefined,
      accountIdentity: agyCfg.accountName || undefined,
      syncMode: "serverless_cron"
    }
  };
}

async function sampleOpenRouterBalance(apiKey, nowSec) {
  const resp = await fetchWithTimeout("https://openrouter.ai/api/v1/credits", {
    headers: { "Authorization": `Bearer ${apiKey.trim()}`, "Accept": "application/json" }
  });
  if (!resp.ok) throw new Error(`OpenRouter HTTP ${resp.status}`);
  const data = (await resp.json()).data || {};
  const total = Math.max(0, optNumber(data.total_credits) ?? 0);
  const used = Math.max(0, optNumber(data.total_usage) ?? 0);
  const effLimit = total <= 0.0001 ? 0.01 : total;
  const effUsed = total <= 0.0001 ? 0.01 : Math.min(effLimit, used);
  return {
    platform: "openRouter",
    planLabel: "OpenRouter API",
    usedValue: null,
    totalLimit: null,
    weeklyUsedValue: effUsed,
    weeklyTotalLimit: effLimit,
    unit: "$",
    sampledAt: nowSec,
    metricKind: "accountBalance",
    secondaryLabel: `余额 $${Math.max(0, total - used).toFixed(2)}`,
    syncMode: "serverless_cron"
  };
}

async function sampleDeepSeekBalance(apiKey, nowSec) {
  const resp = await fetchWithTimeout("https://api.deepseek.com/user/balance", {
    headers: { "Authorization": `Bearer ${apiKey.trim()}`, "Accept": "application/json" }
  });
  if (!resp.ok) throw new Error(`DeepSeek HTTP ${resp.status}`);
  const infos = (await resp.json()).balance_infos || [];
  if (!infos.length) throw new Error("DeepSeek balance_infos empty");
  const bal = Math.max(0, optNumber(infos[0].total_balance) ?? 0);
  const cur = String(infos[0].currency || "CNY").toUpperCase() === "USD" ? "$" : "¥";
  const cap = Math.max(bal, 50.0);
  return {
    platform: "deepSeek",
    planLabel: "DeepSeek API",
    usedValue: null,
    totalLimit: null,
    weeklyUsedValue: Math.max(0, cap - bal),
    weeklyTotalLimit: cap,
    unit: cur,
    sampledAt: nowSec,
    metricKind: "accountBalance",
    secondaryLabel: `余额 ${cur}${bal.toFixed(2)}`,
    syncMode: "serverless_cron"
  };
}

// ============================================================================
// Scheme A + Scheme B Per-Platform Hybrid Merge & Scheduled Cron Coordinator
// ============================================================================

function canonicalAccountSlotKey(acc) {
  if (!acc || typeof acc !== "object") return "default";
  const id = String(acc.accountIdentity || acc.accountId || "").trim().toLowerCase();
  const email = String(acc.accountName || "").trim().toLowerCase();
  if (email && email.includes("@")) return email;
  if (id) return id;
  if (email) return email;
  return "default";
}

function mergeSingleAccountRecord(prev, fresh) {
  const prevTs = optNumber(prev.sampledAt) || 0;
  const freshTs = optNumber(fresh.sampledAt) || 0;
  if (freshTs < prevTs) return { ...prev };
  const merged = { ...fresh };
  // Monotonic tier preservation: never downgrade exact "Antigravity Google AI Ultra" from Mac Hook to "Pro/Ultra"
  if (planSpecificityRank(prev.planLabel) > planSpecificityRank(fresh.planLabel)) {
    merged.planLabel = prev.planLabel;
  }
  if (!merged.accountName && prev.accountName) merged.accountName = prev.accountName;
  if (!merged.accountIdentity && prev.accountIdentity) merged.accountIdentity = prev.accountIdentity;
  return merged;
}

function mergePlatformAccounts(existingAccounts, incomingAccounts) {
  const byKey = new Map();
  for (const acc of existingAccounts || []) {
    if (!acc || typeof acc !== "object" || !acc.platform) continue;
    const plat = canonicalPlatformKey(acc.platform);
    const slot = canonicalAccountSlotKey(acc);
    const compKey = `${plat}::${slot}`;
    const prev = byKey.get(compKey);
    byKey.set(compKey, prev ? mergeSingleAccountRecord(prev, acc) : { ...acc });
  }

  for (const fresh of incomingAccounts || []) {
    if (!fresh || typeof fresh !== "object" || !fresh.platform) continue;
    const plat = canonicalPlatformKey(fresh.platform);
    const slot = canonicalAccountSlotKey(fresh);
    const compKey = `${plat}::${slot}`;

    if (byKey.has(compKey)) {
      byKey.set(compKey, mergeSingleAccountRecord(byKey.get(compKey), fresh));
      continue;
    }

    // Smooth promotion between a single unnamed `default` slot and a newly named slot on the same platform
    const samePlatKeys = Array.from(byKey.keys()).filter((k) => k.startsWith(`${plat}::`));
    if (slot !== "default" && samePlatKeys.length === 1 && samePlatKeys[0] === `${plat}::default`) {
      const promoted = mergeSingleAccountRecord(byKey.get(`${plat}::default`), fresh);
      byKey.delete(`${plat}::default`);
      byKey.set(compKey, promoted);
      continue;
    }
    if (slot === "default" && samePlatKeys.length === 1) {
      byKey.set(samePlatKeys[0], mergeSingleAccountRecord(byKey.get(samePlatKeys[0]), fresh));
      continue;
    }

    byKey.set(compKey, { ...fresh });
  }
  return Array.from(byKey.values());
}

function enrichOAuthSlotFromJwt(entry) {
  const out = { ...(entry || {}) };
  const idTok = String(out.idToken || "").trim();
  const accTok = String(out.accessToken || "").trim();
  if (idTok || accTok) {
    const idClaims = idTok ? decodeJwtClaims(idTok) : {};
    const accClaims = accTok ? decodeJwtClaims(accTok) : {};
    const idAuth =
      idClaims["https://api.openai.com/auth"] && typeof idClaims["https://api.openai.com/auth"] === "object"
        ? idClaims["https://api.openai.com/auth"]
        : {};
    const accAuth =
      accClaims["https://api.openai.com/auth"] && typeof accClaims["https://api.openai.com/auth"] === "object"
        ? accClaims["https://api.openai.com/auth"]
        : {};
    const idProf =
      idClaims["https://api.openai.com/profile"] && typeof idClaims["https://api.openai.com/profile"] === "object"
        ? idClaims["https://api.openai.com/profile"]
        : {};
    const accProf =
      accClaims["https://api.openai.com/profile"] && typeof accClaims["https://api.openai.com/profile"] === "object"
        ? accClaims["https://api.openai.com/profile"]
        : {};
    if (!out.accountId) {
      out.accountId = String(
        idAuth.chatgpt_account_id ||
          accAuth.chatgpt_account_id ||
          idClaims.chatgpt_account_id ||
          accClaims.chatgpt_account_id ||
          idClaims.sub ||
          accClaims.sub ||
          ""
      ).trim();
    }
    if (!out.accountName) {
      out.accountName = String(
        idClaims.email ||
          idProf.email ||
          accClaims.email ||
          accProf.email ||
          ""
      ).trim();
    }
    if (planSpecificityRank(out.planLabel) < 2) {
      const jwtPlan = extractCodexJwtPlanLabel(idTok) || extractCodexJwtPlanLabel(accTok);
      if (jwtPlan) {
        out.planLabel = jwtPlan;
      }
    }
  }
  const emailLower = String(out.accountName || "").trim().toLowerCase();
  const acctId = String(out.accountId || "").trim();
  const tokSeed = String(out.refreshToken || out.accessToken || "").trim();
  const fallbackSlot = tokSeed ? `acct_${tokSeed.slice(-10).replace(/[^a-zA-Z0-9]/g, "")}` : "acct_default";
  if (!out.slotId || (String(out.slotId).startsWith("acct_") && emailLower.includes("@"))) {
    out.slotId = String(emailLower.includes("@") ? emailLower : (acctId || emailLower || fallbackSlot)).trim();
  } else {
    out.slotId = String(out.slotId).trim();
  }
  return out;
}

function normalizeProviderAccountsList(vault, singularKey, pluralKey) {
  const rawList = [];
  if (Array.isArray(vault[pluralKey])) {
    for (const item of vault[pluralKey]) {
      if (item && typeof item === "object" && (item.refreshToken || item.accessToken)) {
        rawList.push(enrichOAuthSlotFromJwt(item));
      }
    }
  }
  if (vault[singularKey] && typeof vault[singularKey] === "object" && (vault[singularKey].refreshToken || vault[singularKey].accessToken)) {
    rawList.push(enrichOAuthSlotFromJwt(vault[singularKey]));
  }
  const dedup = [];
  for (const item of rawList) {
    const emailLower = String(item.accountName || "").trim().toLowerCase();
    const acctId = String(item.accountId || "").trim().toLowerCase();
    const slotLower = String(item.slotId || "").trim().toLowerCase();
    const idx = dedup.findIndex((x) => {
      const xEmail = String(x.accountName || "").trim().toLowerCase();
      const xAcct = String(x.accountId || "").trim().toLowerCase();
      const xSlot = String(x.slotId || "").trim().toLowerCase();
      return (emailLower && xEmail && emailLower === xEmail) ||
             (acctId && xAcct && acctId === xAcct) ||
             (slotLower && xSlot && slotLower === xSlot);
    });
    if (idx >= 0) {
      const prev = dedup[idx];
      const mergedSlot = { ...prev, ...item };
      if (planSpecificityRank(prev.planLabel) > planSpecificityRank(item.planLabel)) {
        mergedSlot.planLabel = prev.planLabel;
      }
      dedup[idx] = mergedSlot;
    } else {
      dedup.push(item);
    }
  }
  return dedup;
}

function upsertProviderAccountSlot(vault, singularKey, pluralKey, incomingObj, nowSec) {
  const list = normalizeProviderAccountsList(vault, singularKey, pluralKey);
  const enriched = enrichOAuthSlotFromJwt({ ...incomingObj, updatedAt: nowSec });
  const emailLower = String(enriched.accountName || "").trim().toLowerCase();
  const acctId = String(enriched.accountId || "").trim().toLowerCase();
  const slotLower = String(enriched.slotId || "").trim().toLowerCase();
  const idx = list.findIndex((x) => {
    const xEmail = String(x.accountName || "").trim().toLowerCase();
    const xAcct = String(x.accountId || "").trim().toLowerCase();
    const xSlot = String(x.slotId || "").trim().toLowerCase();
    return (emailLower && xEmail && emailLower === xEmail) ||
           (acctId && xAcct && acctId === xAcct) ||
           (slotLower && xSlot && slotLower === xSlot);
  });
  if (idx >= 0) {
    const prev = list[idx];
    const mergedSlot = { ...prev, ...enriched, updatedAt: nowSec };
    if (planSpecificityRank(prev.planLabel) > planSpecificityRank(enriched.planLabel)) {
      mergedSlot.planLabel = prev.planLabel;
    }
    list[idx] = mergedSlot;
  } else {
    list.push(enriched);
  }
  vault[pluralKey] = list;
  delete vault[singularKey];
}

function removeProviderAccountSlot(vault, singularKey, pluralKey, targetAccount) {
  const needle = String(targetAccount || "").trim().toLowerCase();
  if (!needle) {
    delete vault[singularKey];
    delete vault[pluralKey];
    return 0;
  }
  const list = normalizeProviderAccountsList(vault, singularKey, pluralKey);
  const kept = list.filter((x) => {
    const xEmail = String(x.accountName || "").trim().toLowerCase();
    const xAcct = String(x.accountId || "").trim().toLowerCase();
    const xSlot = String(x.slotId || "").trim().toLowerCase();
    return xEmail !== needle && xAcct !== needle && xSlot !== needle;
  });
  delete vault[singularKey];
  if (kept.length > 0) {
    vault[pluralKey] = kept;
  } else {
    delete vault[pluralKey];
  }
  return list.length - kept.length;
}

function summarizeProviderStatus(list) {
  const first = list[0] || null;
  return {
    configured: list.length > 0,
    count: list.length,
    hint: first ? maskHint(first.refreshToken || first.accessToken || "") : "",
    accountName: first ? (first.accountName || first.accountId || "") : "",
    planLabel: first ? (first.planLabel || "") : "",
    accounts: list.map((a) => ({
      slotId: a.slotId || "",
      accountId: a.accountId || "",
      accountName: a.accountName || "",
      planLabel: a.planLabel || "",
      hint: maskHint(a.refreshToken || a.accessToken || ""),
      updatedAt: a.updatedAt || 0
    }))
  };
}

async function loadVaultWithEnvFallback(env) {
  let vault = {};
  const rawVault = await env.KIWI_KV.get(KV_KEY_HEADLESS_AUTH);
  if (rawVault) {
    try {
      vault = JSON.parse(rawVault) || {};
    } catch {
      vault = {};
    }
  }
  vault.codexAccounts = normalizeProviderAccountsList(vault, "codex", "codexAccounts");
  vault.claudeAccounts = normalizeProviderAccountsList(vault, "claude", "claudeAccounts");
  vault.antigravityAccounts = normalizeProviderAccountsList(vault, "antigravity", "antigravityAccounts");

  if (vault.codexAccounts.length === 0 && typeof env.CODEX_REFRESH_TOKEN === "string" && env.CODEX_REFRESH_TOKEN.trim()) {
    vault.codexAccounts = [enrichOAuthSlotFromJwt({ refreshToken: env.CODEX_REFRESH_TOKEN.trim() })];
  }
  if (vault.claudeAccounts.length === 0 && typeof env.CLAUDE_REFRESH_TOKEN === "string" && env.CLAUDE_REFRESH_TOKEN.trim()) {
    vault.claudeAccounts = [enrichOAuthSlotFromJwt({ refreshToken: env.CLAUDE_REFRESH_TOKEN.trim() })];
  }
  if (vault.antigravityAccounts.length === 0 && typeof env.AGY_REFRESH_TOKEN === "string" && env.AGY_REFRESH_TOKEN.trim()) {
    vault.antigravityAccounts = [enrichOAuthSlotFromJwt({
      refreshToken: env.AGY_REFRESH_TOKEN.trim(),
      clientId: typeof env.AGY_CLIENT_ID === "string" ? env.AGY_CLIENT_ID.trim() : "",
      clientSecret: typeof env.AGY_CLIENT_SECRET === "string" ? env.AGY_CLIENT_SECRET.trim() : ""
    })];
  }
  if (!vault.openRouterKey && typeof env.OPENROUTER_API_KEY === "string" && env.OPENROUTER_API_KEY.trim()) {
    vault.openRouterKey = env.OPENROUTER_API_KEY.trim();
  }
  if (!vault.deepSeekKey && typeof env.DEEPSEEK_API_KEY === "string" && env.DEEPSEEK_API_KEY.trim()) {
    vault.deepSeekKey = env.DEEPSEEK_API_KEY.trim();
  }
  return vault;
}

async function resolveEffectiveAuthConfig(env) {
  const envToken = typeof env.KIWI_AUTH_TOKEN === "string" ? env.KIWI_AUTH_TOKEN.trim() : "";
  const envE2E = typeof env.KIWI_E2E_KEY === "string" ? env.KIWI_E2E_KEY.trim() : "";
  if (envToken) {
    return {
      authToken: envToken,
      bootstrapE2EKey: envE2E,
      initialized: true,
      source: "env_secret"
    };
  }
  if (env.KIWI_KV) {
    const raw = await env.KIWI_KV.get(KV_KEY_BOOTSTRAP_CONFIG);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        const kvToken = typeof parsed.authToken === "string" ? parsed.authToken.trim() : "";
        const kvE2E = typeof parsed.e2eKey === "string" ? parsed.e2eKey.trim() : "";
        if (kvToken) {
          return {
            authToken: kvToken,
            bootstrapE2EKey: envE2E || kvE2E,
            initialized: true,
            source: "kv_bootstrap"
          };
        }
      } catch {
        // ignore corrupt bootstrap entry
      }
    }
  }
  return {
    authToken: "",
    bootstrapE2EKey: envE2E,
    initialized: false,
    source: "none"
  };
}

function generatePrefixedRandomToken(prefix, byteLen = 24) {
  const raw = crypto.getRandomValues(new Uint8Array(byteLen));
  const b64url = bytesToBase64(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${prefix}${b64url}`;
}

function buildKiwiPairingURI(origin, authToken, e2ePassphrase) {
  const payloadObj = {
    transportMode: "relayOrGist",
    endpointURL: `${origin}${SYNC_PATH}`,
    authToken,
    e2ePassphrase
  };
  const jsonBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const b64url = bytesToBase64(jsonBytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `kiwi-sync://pair?v=1&p=${b64url}`;
}

function resolveEffectiveE2EKey(env, vault, bootstrapE2EKey = "") {
  if (typeof env.KIWI_E2E_KEY === "string" && env.KIWI_E2E_KEY.trim()) {
    return env.KIWI_E2E_KEY.trim();
  }
  if (typeof bootstrapE2EKey === "string" && bootstrapE2EKey.trim()) {
    return bootstrapE2EKey.trim();
  }
  if (vault && typeof vault.e2eKey === "string" && vault.e2eKey.trim()) {
    return vault.e2eKey.trim();
  }
  return "";
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'"
    }
  });
}

function escapeHtmlAttr(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderSetupPageHTML(origin, { initialized, source }) {
  const safeOrigin = escapeHtmlAttr(origin);
  const initJson = JSON.stringify({
    origin,
    initialized: Boolean(initialized),
    source: source || "none"
  }).replace(/</g, "\\u003c");

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>KIWI 云端中继 · 一键初始化与扫码配对</title>
<style>
  :root {
    --bg: #07090f;
    --card: rgba(18, 22, 34, 0.88);
    --border: rgba(208, 188, 255, 0.22);
    --accent: #d0bcff;
    --accent-strong: #9f7aea;
    --green: #38e0a8;
    --amber: #ffb340;
    --red: #ff6b7a;
    --text: #f4f6fb;
    --muted: rgba(244, 246, 251, 0.64);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, sans-serif;
    color: var(--text);
    background:
      radial-gradient(circle at 18% 12%, rgba(208,188,255,0.16), transparent 42%),
      radial-gradient(circle at 82% 84%, rgba(56,224,168,0.10), transparent 46%),
      radial-gradient(rgba(255,255,255,0.06) 1px, transparent 1px),
      var(--bg);
    background-size: 100% 100%, 100% 100%, 18px 18px, 100% 100%;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
  }
  .shell { width: 100%; max-width: 560px; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 26px;
    padding: 24px 22px;
    backdrop-filter: blur(22px);
    box-shadow: 0 24px 64px rgba(0, 0, 0, 0.52);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: var(--accent);
    background: rgba(208, 188, 255, 0.12);
    border: 1px solid rgba(208, 188, 255, 0.28);
    padding: 5px 12px;
    border-radius: 999px;
  }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--green); box-shadow: 0 0 10px var(--green); }
  h1 { margin: 14px 0 6px; font-size: 22px; line-height: 1.3; letter-spacing: -0.01em; }
  .sub { margin: 0 0 18px; font-size: 13.5px; line-height: 1.55; color: var(--muted); }
  .endpoint {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px;
    color: var(--accent);
    background: rgba(0, 0, 0, 0.34);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 12px;
    padding: 10px 12px;
    word-break: break-all;
    margin-bottom: 16px;
  }
  .btn {
    width: 100%;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    border: 0;
    border-radius: 14px;
    padding: 13px 16px;
    font-size: 14.5px;
    font-weight: 700;
    cursor: pointer;
    text-decoration: none;
    transition: transform 0.12s ease, opacity 0.15s ease;
  }
  .btn:active { transform: scale(0.985); }
  .btn-primary {
    color: #0b0d14;
    background: linear-gradient(135deg, #e1d4ff 0%, #c4a7ff 100%);
    box-shadow: 0 10px 28px rgba(196, 167, 255, 0.28);
  }
  .btn-secondary {
    color: var(--text);
    background: rgba(255, 255, 255, 0.08);
    border: 1px solid rgba(255, 255, 255, 0.14);
  }
  .btn-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
  .qr-wrap {
    margin: 18px 0 14px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
  }
  .qr-frame {
    background: #ffffff;
    border-radius: 18px;
    padding: 14px;
    box-shadow: 0 12px 34px rgba(0, 0, 0, 0.45);
    line-height: 0;
  }
  .qr-frame svg { width: 224px; height: 224px; display: block; }
  .warn {
    margin: 12px 0;
    padding: 11px 13px;
    border-radius: 12px;
    background: rgba(255, 179, 64, 0.11);
    border: 1px solid rgba(255, 179, 64, 0.30);
    color: #ffd79a;
    font-size: 12.5px;
    line-height: 1.5;
  }
  .ok-banner {
    margin: 0 0 14px;
    padding: 12px 13px;
    border-radius: 13px;
    background: rgba(56, 224, 168, 0.10);
    border: 1px solid rgba(56, 224, 168, 0.30);
    color: #a6f7db;
    font-size: 13px;
    line-height: 1.5;
  }
  .field { margin-top: 10px; }
  .field label { display: block; font-size: 11.5px; color: var(--muted); margin-bottom: 5px; }
  .field input {
    width: 100%;
    padding: 10px 12px;
    border-radius: 11px;
    border: 1px solid rgba(255, 255, 255, 0.14);
    background: rgba(0, 0, 0, 0.34);
    color: var(--text);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12.5px;
  }
  details {
    margin-top: 14px;
    border: 1px solid rgba(255, 255, 255, 0.10);
    border-radius: 14px;
    padding: 10px 13px;
    background: rgba(0, 0, 0, 0.22);
  }
  summary { cursor: pointer; font-size: 12.5px; font-weight: 600; color: var(--muted); }
  .kv-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-top: 8px;
    font-size: 11.5px;
  }
  .kv-row code {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    color: var(--text);
    word-break: break-all;
    flex: 1;
  }
  .mini-btn {
    border: 1px solid rgba(255,255,255,0.16);
    background: rgba(255,255,255,0.08);
    color: var(--text);
    border-radius: 8px;
    padding: 4px 9px;
    font-size: 11px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .toast {
    margin-top: 10px;
    min-height: 18px;
    font-size: 12.5px;
    text-align: center;
    color: var(--green);
  }
  .hidden { display: none !important; }
  .steps { margin: 14px 0 0; padding-left: 18px; color: var(--muted); font-size: 12.5px; line-height: 1.65; }
</style>
</head>
<body>
<div class="shell">
  <div class="card">
    <div class="badge"><span class="dot"></span> KIWI SERVERLESS RELAY</div>
    <h1>KIWI 个人加密云中继</h1>
    <p class="sub">端到端 AES-256-GCM 加密 · 7×24 云端无头巡检 · 零第三方服务器中转</p>
    <div class="endpoint" id="originBox">${safeOrigin}</div>

    <div id="freshPane" class="${initialized ? "hidden" : ""}">
      <p class="sub">你的专属 Cloudflare Worker 已部署成功！点击下方按钮一次性生成随机鉴权令牌与端到端加密密钥，并直接渲染手机扫码配对二维码。</p>
      <button class="btn btn-primary" id="bootstrapBtn">一键生成加密密钥与配对二维码</button>
    </div>

    <div id="lockedPane" class="${initialized ? "" : "hidden"}">
      <div class="ok-banner">
        <strong>✓ 该中继已完成安全初始化（密钥已锁定保护）</strong><br>
        你之前已经部署并初始化过该 Worker。出于安全保护，服务端不会再次明文展示已保存密钥；在下方输入旧密钥即可重新生成配对二维码并一键拉起本机 KIWI。
      </div>
      <div class="field">
        <label>Auth Token（KIWI_AUTH_TOKEN）</label>
        <input id="manualToken" type="password" autocomplete="off" placeholder="粘贴你的 KIWI_AUTH_TOKEN">
      </div>
      <div class="field">
        <label>端到端加密密钥（KIWI_E2E_KEY）</label>
        <input id="manualE2E" type="password" autocomplete="off" placeholder="粘贴你的 KIWI_E2E_KEY">
      </div>
      <div style="margin-top:12px;">
        <button class="btn btn-primary" id="regenBtn">验证连通性并生成配对二维码</button>
      </div>
      <details>
        <summary>忘记旧密钥 / 重复部署如何处理？</summary>
        <ol class="steps" style="margin-top:8px;">
          <li><strong>方式 1（已有其他设备绑定）</strong>：打开已绑定的 iPhone / Mac / Windows 版 KIWI →「双端同步」，直接复制配对码或扫码导入新设备即可，无需重置。</li>
          <li><strong>方式 2（重置并重新初始化）</strong>：登录 Cloudflare 控制台 → <code>Storage &amp; Databases → KV → KIWI_KV</code> 删除键 <code>bootstrap_config_v1</code>（若在环境变量手动设置了 <code>KIWI_AUTH_TOKEN</code>，请先在 Worker <code>Settings → Variables and Secrets</code> 更新或删除），然后刷新本页即可重新一键生成新密钥。</li>
        </ol>
      </details>
    </div>

    <div id="resultPane" class="hidden">
      <div class="qr-wrap">
        <div class="qr-frame" id="qrMount"></div>
        <div style="font-size:12.5px;color:var(--muted);text-align:center;">
          手机端直接扫码 · Windows / Mac 桌面端点击下方主按钮一键自动配对
        </div>
      </div>
      <a class="btn btn-primary" id="openAppBtn" href="#">一键打开本机 KIWI 自动配对</a>
      <div class="btn-row">
        <button class="btn btn-secondary" id="copyPairBtn" type="button">复制配对码</button>
        <button class="btn btn-secondary" id="copyAllBtn" type="button">复制全部密钥备份</button>
      </div>
      <div class="warn" id="onceWarn">
        <strong>请立即扫码或备份密钥：</strong>出于零知识安全原则，刷新本页面后服务端将锁定不再显示明文密钥。
      </div>
      <details>
        <summary>展开手动配置参数（Quota URL / Token / E2E 密钥）</summary>
        <div class="kv-row"><span>Quota</span><code id="outQuota"></code><button class="mini-btn" data-copy="outQuota">复制</button></div>
        <div class="kv-row"><span>Sync</span><code id="outSync"></code><button class="mini-btn" data-copy="outSync">复制</button></div>
        <div class="kv-row"><span>Token</span><code id="outToken"></code><button class="mini-btn" data-copy="outToken">复制</button></div>
        <div class="kv-row"><span>E2E</span><code id="outE2E"></code><button class="mini-btn" data-copy="outE2E">复制</button></div>
      </details>
      <ol class="steps">
        <li><strong>Windows / Mac 端</strong>：点击上方「一键打开本机 KIWI 自动配对」直接完成双绑；若浏览器未自动拉起，请回到 KIWI Studio 点「从剪贴板导入配对码」（已自动复制）。</li>
        <li><strong>iPhone 端</strong>：直接扫描上方二维码，自动同时绑定双向同步与云端额度，随后即可在任一端一键授权云端 Codex 多账号或开启电脑免挂机。</li>
      </ol>
    </div>

    <div class="toast" id="toast"></div>
  </div>
</div>
<script>
(() => {
  const BOOT = ${initJson};
  const $ = (id) => document.getElementById(id);

  // ========================================================================
  // Self-Contained ISO/IEC 18004 Byte-Mode QR Code Encoder (ECC-L, V1..V16)
  // Zero external CDN — secrets NEVER leave the user's browser!
  // ========================================================================
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();
  const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
  function rsGenPoly(deg) {
    let poly = [1];
    for (let i = 0; i < deg; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }
  function rsRemainder(data, ecLen) {
    const gen = rsGenPoly(ecLen);
    const out = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ out[0];
      out.copyWithin(0, 1);
      out[ecLen - 1] = 0;
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) out[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return out;
  }
  // ECC Level L table for Versions 1..16: [totalCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCoords]
  const QR_L_TABLE = [
    null,
    [26, 7, 1, 19, 0, 0, []],
    [44, 10, 1, 34, 0, 0, [6, 18]],
    [70, 15, 1, 55, 0, 0, [6, 22]],
    [100, 20, 1, 80, 0, 0, [6, 26]],
    [134, 26, 1, 108, 0, 0, [6, 30]],
    [172, 18, 2, 68, 0, 0, [6, 34]],
    [196, 20, 2, 78, 0, 0, [6, 22, 38]],
    [242, 24, 2, 97, 0, 0, [6, 24, 42]],
    [292, 30, 2, 116, 0, 0, [6, 26, 46]],
    [346, 18, 2, 68, 2, 69, [6, 28, 50]],
    [404, 20, 4, 81, 0, 0, [6, 30, 54]],
    [466, 24, 2, 92, 2, 93, [6, 32, 58]],
    [532, 26, 4, 107, 0, 0, [6, 34, 62]],
    [581, 30, 3, 115, 1, 116, [6, 26, 46, 66]],
    [655, 22, 5, 87, 1, 88, [6, 26, 48, 70]],
    [733, 24, 5, 98, 1, 99, [6, 26, 50, 74]]
  ];
  function bchFormatInfo(format5) {
    let d = format5 << 10;
    for (let i = 4; i >= 0; i--) {
      if ((d >>> (i + 10)) & 1) d ^= (0x537 << i);
    }
    return ((format5 << 10) | d) ^ 0x5412;
  }
  function bchVersionInfo(ver) {
    let d = ver << 12;
    for (let i = 5; i >= 0; i--) {
      if ((d >>> (i + 12)) & 1) d ^= (0x1f25 << i);
    }
    return (ver << 12) | d;
  }
  function encodeQRMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    let ver = 0;
    for (let v = 1; v < QR_L_TABLE.length; v++) {
      const t = QR_L_TABLE[v];
      const dataCap = t[2] * t[3] + t[4] * t[5];
      const headerBits = 4 + (v < 10 ? 8 : 16);
      if (headerBits + bytes.length * 8 <= dataCap * 8) { ver = v; break; }
    }
    if (!ver) throw new Error("QR payload too long");
    const t = QR_L_TABLE[ver];
    const ecPerBlock = t[1], g1B = t[2], g1D = t[3], g2B = t[4], g2D = t[5], align = t[6];
    const totalData = g1B * g1D + g2B * g2D;

    const bits = [];
    const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
    pushBits(0b0100, 4);
    pushBits(bytes.length, ver < 10 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);
    const maxBits = totalData * 8;
    for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const padBytes = [0xec, 0x11];
    let pi = 0;
    while (bits.length < maxBits) { pushBits(padBytes[pi++ & 1], 8); }

    const dataCW = new Uint8Array(totalData);
    for (let i = 0; i < totalData; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
      dataCW[i] = b;
    }

    const blocks = [];
    const ecBlocks = [];
    let offset = 0;
    for (let i = 0; i < g1B; i++) {
      const blk = dataCW.slice(offset, offset + g1D);
      offset += g1D;
      blocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }
    for (let i = 0; i < g2B; i++) {
      const blk = dataCW.slice(offset, offset + g2D);
      offset += g2D;
      blocks.push(blk);
      ecBlocks.push(rsRemainder(blk, ecPerBlock));
    }
    const finalCW = [];
    const maxD = Math.max(g1D, g2D);
    for (let i = 0; i < maxD; i++) {
      for (const blk of blocks) if (i < blk.length) finalCW.push(blk[i]);
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (const ec of ecBlocks) finalCW.push(ec[i]);
    }

    const size = ver * 4 + 17;
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
    const mod = Array.from({ length: size }, () => new Uint8Array(size));
    const setFunc = (r, c, v) => {
      if (r >= 0 && r < size && c >= 0 && c < size) { isFunc[r][c] = 1; mod[r][c] = v ? 1 : 0; }
    };
    const drawFinder = (tr, tc) => {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = tr + dr, c = tc + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const dark = (dr >= 0 && dr <= 6 && (dc === 0 || dc === 6)) ||
                       (dc >= 0 && dc <= 6 && (dr === 0 || dr === 6)) ||
                       (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4);
          setFunc(r, c, dark ? 1 : 0);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);
    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0 ? 1 : 0);
      setFunc(i, 6, i % 2 === 0 ? 1 : 0);
    }
    for (const r0 of align) {
      for (const c0 of align) {
        if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === size - 7) || (r0 === size - 7 && c0 === 6)) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(r0 + dr, c0 + dc, dist !== 1 ? 1 : 0);
          }
        }
      }
    }
    setFunc(size - 8, 8, 1);
    for (let i = 0; i < 9; i++) {
      if (i !== 6) { isFunc[8][i] = 1; isFunc[i][8] = 1; }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][size - 1 - i] = 1;
      isFunc[size - 1 - i][8] = 1;
    }
    if (ver >= 7) {
      const vBits = bchVersionInfo(ver);
      for (let i = 0; i < 18; i++) {
        const bit = (vBits >>> i) & 1;
        const r = Math.floor(i / 3);
        const c = size - 11 + (i % 3);
        setFunc(r, c, bit);
        setFunc(c, r, bit);
      }
    }

    const totalBits = finalCW.length * 8;
    let bitIdx = 0;
    let upward = true;
    for (let col = size - 1; col >= 1; col -= 2) {
      if (col === 6) col = 5;
      for (let step = 0; step < size; step++) {
        const r = upward ? (size - 1 - step) : step;
        for (let k = 0; k < 2; k++) {
          const c = col - k;
          if (!isFunc[r][c]) {
            let bit = 0;
            if (bitIdx < totalBits) {
              bit = (finalCW[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            mod[r][c] = bit;
          }
        }
      }
      upward = !upward;
    }

    const masks = [
      (r, c) => (r + c) % 2 === 0,
      (r) => r % 2 === 0,
      (_, c) => c % 3 === 0,
      (r, c) => (r + c) % 3 === 0,
      (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
      (r, c) => ((r * c) % 2 + (r * c) % 3) === 0,
      (r, c) => (((r * c) % 2 + (r * c) % 3) % 2) === 0,
      (r, c) => (((r + c) % 2 + (r * c) % 3) % 2) === 0
    ];

    function applyFormat(grid, maskId) {
      // ECC Level L = 0b01
      const fBits = bchFormatInfo((0b01 << 3) | maskId);
      for (let i = 0; i < 6; i++) grid[8][i] = (fBits >>> (14 - i)) & 1;
      grid[8][7] = (fBits >>> 8) & 1;
      grid[8][8] = (fBits >>> 7) & 1;
      grid[7][8] = (fBits >>> 6) & 1;
      for (let i = 0; i < 6; i++) grid[5 - i][8] = (fBits >>> (5 - i)) & 1;
      for (let i = 0; i < 8; i++) grid[8][size - 1 - i] = (fBits >>> i) & 1;
      for (let i = 0; i < 7; i++) grid[size - 7 + i][8] = (fBits >>> (14 - i)) & 1;
    }

    function penalty(grid) {
      let score = 0;
      for (let r = 0; r < size; r++) {
        let run = 1;
        for (let c = 1; c < size; c++) {
          if (grid[r][c] === grid[r][c - 1]) {
            run++;
            if (run === 5) score += 3;
            else if (run > 5) score += 1;
          } else run = 1;
        }
      }
      for (let c = 0; c < size; c++) {
        let run = 1;
        for (let r = 1; r < size; r++) {
          if (grid[r][c] === grid[r - 1][c]) {
            run++;
            if (run === 5) score += 3;
            else if (run > 5) score += 1;
          } else run = 1;
        }
      }
      for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
          const v = grid[r][c];
          if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) score += 3;
        }
      }
      let dark = 0;
      for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) dark += grid[r][c];
      const pct = Math.abs((dark * 100) / (size * size) - 50);
      score += Math.floor(pct / 5) * 10;
      return score;
    }

    let bestGrid = null;
    let bestScore = Infinity;
    for (let m = 0; m < 8; m++) {
      const g = mod.map((row) => new Uint8Array(row));
      const fn = masks[m];
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (!isFunc[r][c] && fn(r, c)) g[r][c] ^= 1;
        }
      }
      applyFormat(g, m);
      const sc = penalty(g);
      if (sc < bestScore) { bestScore = sc; bestGrid = g; }
    }
    return bestGrid;
  }

  function qrMatrixToSVG(matrix) {
    const n = matrix.length;
    const quiet = 4;
    const dim = n + quiet * 2;
    let d = "";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r][c]) d += \`M\${c + quiet},\${r + quiet}h1v1h-1z\`;
      }
    }
    return \`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 \${dim} \${dim}" shape-rendering="crispEdges"><rect width="\${dim}" height="\${dim}" fill="#fff"/><path d="\${d}" fill="#0b0d14"/></svg>\`;
  }

  function makePairingURI(origin, authToken, e2ePassphrase) {
    const payload = JSON.stringify({
      transportMode: "relayOrGist",
      endpointURL: origin + "/api/v1/sync",
      authToken,
      e2ePassphrase
    });
    const bytes = new TextEncoder().encode(payload);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const b64url = btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
    return "kiwi-sync://pair?v=1&p=" + b64url;
  }

  let currentBundle = null;
  function showToast(msg, isErr) {
    const el = $("toast");
    el.textContent = msg;
    el.style.color = isErr ? "var(--red)" : "var(--green)";
  }

  function renderBundle(bundle, isFirstBootstrap) {
    currentBundle = bundle;
    const mat = encodeQRMatrix(bundle.pairingURI);
    $("qrMount").innerHTML = qrMatrixToSVG(mat);
    $("openAppBtn").href = bundle.pairingURI;
    $("outQuota").textContent = bundle.quotaURL;
    $("outSync").textContent = bundle.syncURL;
    $("outToken").textContent = bundle.authToken;
    $("outE2E").textContent = bundle.e2eKey;
    $("onceWarn").classList.toggle("hidden", !isFirstBootstrap);
    $("freshPane").classList.add("hidden");
    $("resultPane").classList.remove("hidden");
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast("✓ 已复制" + label);
    } catch {
      showToast("复制失败，请手动选中复制", true);
    }
  }

  $("bootstrapBtn")?.addEventListener("click", async () => {
    const btn = $("bootstrapBtn");
    btn.disabled = true;
    btn.textContent = "正在生成随机加密密钥…";
    try {
      const resp = await fetch("/api/v1/bootstrap", { method: "POST" });
      const data = await resp.json();
      if (!resp.ok || !data.ok) {
        if (resp.status === 409) {
          $("freshPane").classList.add("hidden");
          $("lockedPane").classList.remove("hidden");
          showToast("该中继已完成过初始化，请在下方输入已备份密钥生成二维码", true);
          return;
        }
        throw new Error(data.error || ("HTTP " + resp.status));
      }
      renderBundle(data, true);
      try { await navigator.clipboard.writeText(data.pairingURI); } catch {}
      showToast("✓ 初始化完成！配对码已自动复制到剪贴板，回 KIWI 点一下即可自动填充");
    } catch (err) {
      btn.disabled = false;
      btn.textContent = "一键生成加密密钥与配对二维码";
      showToast("初始化失败：" + (err.message || err), true);
    }
  });

  $("regenBtn")?.addEventListener("click", async () => {
    const tok = ($("manualToken").value || "").trim();
    const e2e = ($("manualE2E").value || "").trim();
    if (!tok) { showToast("请先输入你的 KIWI_AUTH_TOKEN", true); return; }
    const btn = $("regenBtn");
    btn.disabled = true;
    btn.textContent = "正在校验 Token…";
    try {
      const resp = await fetch("/api/v1/headless-status", {
        headers: { "Authorization": "Bearer " + tok }
      });
      if (resp.status === 401 || resp.status === 403) {
        throw new Error("Token 校验失败（401），请核对 KIWI_AUTH_TOKEN");
      }
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const status = await resp.json();
      const pairingURI = makePairingURI(BOOT.origin, tok, e2e);
      renderBundle({
        quotaURL: BOOT.origin + "/api/v1/quota",
        syncURL: BOOT.origin + "/api/v1/sync",
        authToken: tok,
        e2eKey: e2e,
        pairingURI
      }, false);
      $("lockedPane").classList.add("hidden");
      try { await navigator.clipboard.writeText(pairingURI); } catch {}
      const configured = Object.entries(status.providers || {})
        .filter(([, v]) => v && v.configured)
        .map(([k]) => k);
      showToast(configured.length
        ? "✓ 校验通过（云端已配置：" + configured.join(", ") + "）· 配对码已自动复制，点击上方按钮或回 KIWI 粘贴即可"
        : "✓ 校验通过 · 配对码已自动复制，点击上方「一键打开本机 KIWI 自动配对」或回 KIWI 粘贴即可");
    } catch (err) {
      showToast(String(err.message || err), true);
    } finally {
      btn.disabled = false;
      btn.textContent = "验证连通性并生成配对二维码";
    }
  });

  $("copyPairBtn")?.addEventListener("click", () => {
    if (currentBundle) copyText(currentBundle.pairingURI, " kiwi-sync:// 配对码");
  });
  $("copyAllBtn")?.addEventListener("click", () => {
    if (!currentBundle) return;
    const summary = [
      "KIWI Cloudflare Worker 密钥备份",
      "Quota URL: " + currentBundle.quotaURL,
      "Sync URL: " + currentBundle.syncURL,
      "KIWI_AUTH_TOKEN: " + currentBundle.authToken,
      "KIWI_E2E_KEY: " + currentBundle.e2eKey,
      "Pairing URI: " + currentBundle.pairingURI
    ].join("\\n");
    copyText(summary, "全部密钥备份");
  });
  document.querySelectorAll("[data-copy]").forEach((el) => {
    el.addEventListener("click", () => {
      const target = $(el.getAttribute("data-copy"));
      if (target) copyText(target.textContent || "", "参数");
    });
  });
})();
</script>
</body>
</html>`;
}

export async function runHeadlessQuotaCron(env, { manualTrigger = false } = {}) {
  const nowSec = Math.floor(Date.now() / 1000);

  // Single-flight guard to prevent concurrent OAuth single-use refresh_token double-spending
  if (!manualTrigger) {
    const existingLock = await env.KIWI_KV.get(KV_KEY_CRON_LOCK);
    if (existingLock && nowSec - (optNumber(existingLock) || 0) < 50) {
      return { ok: true, skipped: "single_flight_locked", sampledAt: nowSec, updatedPlatforms: [], errors: {} };
    }
  }
  await env.KIWI_KV.put(KV_KEY_CRON_LOCK, String(nowSec), { expirationTtl: CRON_LOCK_TTL_SECONDS });

  const authCfg = await resolveEffectiveAuthConfig(env);
  const vault = await loadVaultWithEnvFallback(env);
  let vaultMutated = false;
  const freshItems = [];
  const errors = {};

  for (let i = 0; i < (vault.codexAccounts || []).length; i++) {
    const slot = vault.codexAccounts[i];
    if (!slot || (!slot.refreshToken && !slot.accessToken)) continue;
    try {
      const res = await sampleCodexHeadless(slot, nowSec);
      if (res.mutated) {
        vault.codexAccounts[i] = enrichOAuthSlotFromJwt(slot);
        vaultMutated = true;
      }
      if (!res.item.accountName && slot.accountName) res.item.accountName = slot.accountName;
      if (!res.item.accountIdentity) res.item.accountIdentity = slot.accountId || slot.accountName || slot.slotId || "";
      freshItems.push(res.item);
    } catch (err) {
      const tag = slot.accountName || slot.slotId || `slot_${i + 1}`;
      errors[`codex(${tag})`] = String(err && err.message ? err.message : err);
    }
  }

  for (let i = 0; i < (vault.claudeAccounts || []).length; i++) {
    const slot = vault.claudeAccounts[i];
    if (!slot || (!slot.refreshToken && !slot.accessToken)) continue;
    try {
      const res = await sampleClaudeHeadless(slot, nowSec);
      if (res.mutated) {
        vault.claudeAccounts[i] = enrichOAuthSlotFromJwt(slot);
        vaultMutated = true;
      }
      if (!res.item.accountName && slot.accountName) res.item.accountName = slot.accountName;
      if (!res.item.accountIdentity) res.item.accountIdentity = slot.accountId || slot.accountName || slot.slotId || "";
      freshItems.push(res.item);
    } catch (err) {
      const tag = slot.accountName || slot.slotId || `slot_${i + 1}`;
      errors[`claudeCode(${tag})`] = String(err && err.message ? err.message : err);
    }
  }

  for (let i = 0; i < (vault.antigravityAccounts || []).length; i++) {
    const slot = vault.antigravityAccounts[i];
    if (!slot || (!slot.refreshToken && !slot.accessToken)) continue;
    try {
      const res = await sampleAntigravityHeadless(slot, nowSec);
      if (res.mutated) {
        vault.antigravityAccounts[i] = enrichOAuthSlotFromJwt(slot);
        vaultMutated = true;
      }
      if (!res.item.accountName && slot.accountName) res.item.accountName = slot.accountName;
      if (!res.item.accountIdentity) res.item.accountIdentity = slot.accountId || slot.accountName || slot.slotId || "";
      freshItems.push(res.item);
    } catch (err) {
      const tag = slot.accountName || slot.slotId || `slot_${i + 1}`;
      errors[`antigravity(${tag})`] = String(err && err.message ? err.message : err);
    }
  }

  if (typeof vault.openRouterKey === "string" && vault.openRouterKey.trim()) {
    try {
      freshItems.push(await sampleOpenRouterBalance(vault.openRouterKey, nowSec));
    } catch (err) {
      errors.openRouter = String(err && err.message ? err.message : err);
    }
  }

  if (typeof vault.deepSeekKey === "string" && vault.deepSeekKey.trim()) {
    try {
      freshItems.push(await sampleDeepSeekBalance(vault.deepSeekKey, nowSec));
    } catch (err) {
      errors.deepSeek = String(err && err.message ? err.message : err);
    }
  }

  if (vaultMutated) {
    await env.KIWI_KV.put(KV_KEY_HEADLESS_AUTH, JSON.stringify(vault));
  }

  const updatedPlatforms = freshItems.map((i) => i.platform);
  if (freshItems.length > 0) {
    const e2eKey = resolveEffectiveE2EKey(env, vault, authCfg.bootstrapE2EKey);
    let existingAccounts = [];
    const prevStored = await env.KIWI_KV.get(KV_KEY_QUOTA);
    if (prevStored) {
      try {
        const prevParsed = JSON.parse(prevStored);
        if (isEncryptedEnvelope(prevParsed) && e2eKey) {
          const opened = await decryptQuotaEnvelope(prevParsed, e2eKey);
          if (opened && Array.isArray(opened.accounts)) existingAccounts = opened.accounts;
        } else if (prevParsed && Array.isArray(prevParsed.accounts)) {
          existingAccounts = prevParsed.accounts;
        }
      } catch {
        existingAccounts = [];
      }
    }

    const mergedAccounts = mergePlatformAccounts(existingAccounts, freshItems);
    const maxSampledAt = mergedAccounts.reduce((acc, item) => Math.max(acc, optNumber(item.sampledAt) || nowSec), nowSec);
    const rawSnapshot = {
      sampledAt: maxSampledAt,
      syncMode: "serverless_cron",
      accounts: mergedAccounts
    };
    const toStore = e2eKey ? await encryptQuotaEnvelope(rawSnapshot, e2eKey) : rawSnapshot;
    await env.KIWI_KV.put(KV_KEY_QUOTA, JSON.stringify(toStore), { expirationTtl: QUOTA_TTL_SECONDS });
  }

  const meta = {
    lastCronAt: nowSec,
    updatedPlatforms,
    errors
  };
  await env.KIWI_KV.put(KV_KEY_HEADLESS_META, JSON.stringify(meta));
  return { ok: true, sampledAt: nowSec, updatedPlatforms, errors };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const normalizedPath = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
    const isSetupRoute = normalizedPath === "/" || normalizedPath === SETUP_PATH;
    const isBootstrapRoute = normalizedPath === BOOTSTRAP_PATH;
    const isBootstrapStatusRoute = normalizedPath === BOOTSTRAP_STATUS_PATH;
    const isQuotaRoute = normalizedPath === QUOTA_PATH;
    const isSyncRoute = normalizedPath === SYNC_PATH;
    const isHeadlessAuthRoute = normalizedPath === HEADLESS_AUTH_PATH;
    const isHeadlessStatusRoute = normalizedPath === HEADLESS_STATUS_PATH;
    const isCronTriggerRoute = normalizedPath === CRON_TRIGGER_PATH;

    if (isSetupRoute) {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ error: "Method Not Allowed" }, 405);
      }
      const authCfg = await resolveEffectiveAuthConfig(env);
      return htmlResponse(renderSetupPageHTML(url.origin, authCfg), 200);
    }

    if (isBootstrapStatusRoute) {
      if (request.method !== "GET") return jsonResponse({ error: "Method Not Allowed" }, 405);
      const authCfg = await resolveEffectiveAuthConfig(env);
      return jsonResponse({ ok: true, initialized: authCfg.initialized, source: authCfg.source }, 200);
    }

    if (isBootstrapRoute) {
      if (request.method !== "POST") return jsonResponse({ error: "Method Not Allowed" }, 405);
      if (!env.KIWI_KV) {
        return jsonResponse({ ok: false, error: "KIWI_KV namespace binding is missing" }, 500);
      }
      const authCfg = await resolveEffectiveAuthConfig(env);
      if (authCfg.initialized) {
        return jsonResponse({ ok: false, error: "Already initialized", initialized: true }, 409);
      }
      const authToken = generatePrefixedRandomToken("kiwi_auth_", 24);
      const e2eKey = authCfg.bootstrapE2EKey || generatePrefixedRandomToken("kiwi_e2e_", 24);
      await env.KIWI_KV.put(
        KV_KEY_BOOTSTRAP_CONFIG,
        JSON.stringify({
          authToken,
          e2eKey,
          createdAt: Math.floor(Date.now() / 1000)
        })
      );
      // Purge any orphaned ciphertexts left over from a prior key rotation and align headless vault E2E key
      await env.KIWI_KV.delete(KV_KEY_QUOTA);
      await env.KIWI_KV.delete(KV_KEY_SYNC);
      const existingVaultRaw = await env.KIWI_KV.get(KV_KEY_HEADLESS_AUTH);
      if (existingVaultRaw) {
        try {
          const vObj = JSON.parse(existingVaultRaw);
          if (vObj && typeof vObj === "object" && !Array.isArray(vObj)) {
            vObj.e2eKey = e2eKey;
            await env.KIWI_KV.put(KV_KEY_HEADLESS_AUTH, JSON.stringify(vObj));
          }
        } catch {}
      }
      const pairingURI = buildKiwiPairingURI(url.origin, authToken, e2eKey);
      return jsonResponse({
        ok: true,
        initialized: true,
        quotaURL: `${url.origin}${QUOTA_PATH}`,
        syncURL: `${url.origin}${SYNC_PATH}`,
        authToken,
        e2eKey,
        pairingURI
      }, 201);
    }

    if (!isQuotaRoute && !isSyncRoute && !isHeadlessAuthRoute && !isHeadlessStatusRoute && !isCronTriggerRoute) {
      return jsonResponse({ error: "Not Found" }, 404);
    }

    const authCfg = await resolveEffectiveAuthConfig(env);
    const secret = authCfg.authToken;
    const authHeader = request.headers.get("Authorization") || "";
    const expectedHeader = `Bearer ${secret}`;
    const authorized = secret.length > 0 && (await timingSafeEqualStrings(authHeader, expectedHeader));
    if (!authorized) {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }

    // Write-only Headless Credential Vault (`PUT` / `DELETE` only — `GET` strictly forbidden!)
    if (isHeadlessAuthRoute) {
      if (request.method === "PUT" || request.method === "POST") {
        const body = await request.text();
        const byteLen = new TextEncoder().encode(body).byteLength;
        if (byteLen === 0 || byteLen > MAX_AUTH_PAYLOAD_BYTES) {
          return jsonResponse({ error: byteLen > MAX_AUTH_PAYLOAD_BYTES ? "Payload too large" : "Empty payload" }, byteLen > MAX_AUTH_PAYLOAD_BYTES ? 413 : 400);
        }
        let incoming;
        try {
          incoming = JSON.parse(body);
        } catch {
          return jsonResponse({ error: "Invalid JSON payload" }, 400);
        }
        if (!incoming || typeof incoming !== "object" || Array.isArray(incoming)) {
          return jsonResponse({ error: "Expected JSON object" }, 400);
        }

        let current = {};
        const rawCur = await env.KIWI_KV.get(KV_KEY_HEADLESS_AUTH);
        if (rawCur) {
          try { current = JSON.parse(rawCur) || {}; } catch { current = {}; }
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const providerPairs = [
          ["codex", "codexAccounts"],
          ["claude", "claudeAccounts"],
          ["antigravity", "antigravityAccounts"]
        ];
        for (const [singular, plural] of providerPairs) {
          current[plural] = normalizeProviderAccountsList(current, singular, plural);
          delete current[singular];
          if (incoming[singular] && typeof incoming[singular] === "object" && !Array.isArray(incoming[singular])) {
            upsertProviderAccountSlot(current, singular, plural, incoming[singular], nowSec);
          }
          if (Array.isArray(incoming[plural])) {
            for (const item of incoming[plural]) {
              if (item && typeof item === "object" && (item.refreshToken || item.accessToken)) {
                upsertProviderAccountSlot(current, singular, plural, item, nowSec);
              }
            }
          }
        }
        for (const strKey of ["openRouterKey", "deepSeekKey", "e2eKey"]) {
          if (typeof incoming[strKey] === "string") {
            current[strKey] = incoming[strKey].trim();
          }
        }
        current.updatedAt = nowSec;
        await env.KIWI_KV.put(KV_KEY_HEADLESS_AUTH, JSON.stringify(current));
        return jsonResponse({
          ok: true,
          provisioned: {
            codex: (current.codexAccounts || []).length > 0,
            codexCount: (current.codexAccounts || []).length,
            claude: (current.claudeAccounts || []).length > 0,
            claudeCount: (current.claudeAccounts || []).length,
            antigravity: (current.antigravityAccounts || []).length > 0,
            antigravityCount: (current.antigravityAccounts || []).length,
            openRouter: Boolean(current.openRouterKey),
            deepSeek: Boolean(current.deepSeekKey),
            e2eEncryption: Boolean(resolveEffectiveE2EKey(env, current, authCfg.bootstrapE2EKey))
          }
        });
      }
      if (request.method === "DELETE") {
        const targetProviderRaw = (url.searchParams.get("provider") || "").trim();
        const targetAccount = (url.searchParams.get("account") || "").trim();
        if (!targetProviderRaw) {
          await env.KIWI_KV.delete(KV_KEY_HEADLESS_AUTH);
          return jsonResponse({ ok: true, cleared: "all" });
        }
        const providerAlias = targetProviderRaw === "claudeCode" ? "claude" : targetProviderRaw;
        const rawCur = await env.KIWI_KV.get(KV_KEY_HEADLESS_AUTH);
        let removedCount = 0;
        if (rawCur) {
          try {
            const current = JSON.parse(rawCur) || {};
            if (providerAlias === "codex") {
              removedCount = removeProviderAccountSlot(current, "codex", "codexAccounts", targetAccount);
            } else if (providerAlias === "claude") {
              removedCount = removeProviderAccountSlot(current, "claude", "claudeAccounts", targetAccount);
            } else if (providerAlias === "antigravity") {
              removedCount = removeProviderAccountSlot(current, "antigravity", "antigravityAccounts", targetAccount);
            } else {
              delete current[providerAlias];
              delete current[`${providerAlias}Key`];
            }
            await env.KIWI_KV.put(KV_KEY_HEADLESS_AUTH, JSON.stringify(current));
          } catch {
            // ignore corrupt vault
          }
        }
        return jsonResponse({ ok: true, cleared: providerAlias, account: targetAccount || "all", removedCount });
      }
      return jsonResponse({ error: "Method Not Allowed (write-only credential vault)" }, 405);
    }

    if (isHeadlessStatusRoute) {
      if (request.method !== "GET") return jsonResponse({ error: "Method Not Allowed" }, 405);
      const vault = await loadVaultWithEnvFallback(env);
      let meta = {};
      const rawMeta = await env.KIWI_KV.get(KV_KEY_HEADLESS_META);
      if (rawMeta) {
        try { meta = JSON.parse(rawMeta) || {}; } catch { meta = {}; }
      }
      return jsonResponse({
        ok: true,
        e2eEnabled: Boolean(resolveEffectiveE2EKey(env, vault, authCfg.bootstrapE2EKey)),
        providers: {
          codex: summarizeProviderStatus(vault.codexAccounts || []),
          claudeCode: summarizeProviderStatus(vault.claudeAccounts || []),
          antigravity: summarizeProviderStatus(vault.antigravityAccounts || []),
          openRouter: { configured: Boolean(vault.openRouterKey), hint: maskHint(vault.openRouterKey || "") },
          deepSeek: { configured: Boolean(vault.deepSeekKey), hint: maskHint(vault.deepSeekKey || "") }
        },
        lastCron: meta
      });
    }

    if (isCronTriggerRoute) {
      if (request.method !== "POST") return jsonResponse({ error: "Method Not Allowed" }, 405);
      const result = await runHeadlessQuotaCron(env, { manualTrigger: true });
      return jsonResponse(result, 200);
    }

    const maxBytes = isSyncRoute ? MAX_SYNC_PAYLOAD_BYTES : MAX_QUOTA_PAYLOAD_BYTES;
    const kvKey = isSyncRoute ? KV_KEY_SYNC : KV_KEY_QUOTA;

    if (request.method === "PUT" || request.method === "POST") {
      const body = await request.text();
      const byteLength = new TextEncoder().encode(body).byteLength;
      if (byteLength === 0 || byteLength > maxBytes) {
        return jsonResponse(
          { error: byteLength > maxBytes ? "Payload too large" : "Empty payload" },
          byteLength > maxBytes ? 413 : 400
        );
      }

      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }

      const validSchema = isSyncRoute ? isValidSyncPayload(parsed) : isValidQuotaPayload(parsed);
      if (!validSchema) {
        return jsonResponse(
          { error: isSyncRoute ? "Unsupported sync payload schema" : "Unsupported quota payload schema" },
          400
        );
      }

      if (isSyncRoute) {
        await env.KIWI_KV.put(kvKey, JSON.stringify(parsed));
      } else {
        // Hybrid Scheme A + B merge: if both existing KV snapshot and incoming Hook push are readable
        // (plaintext or encrypted with the Worker's known E2E key), merge per-platform by `sampledAt`!
        let toPersist = parsed;
        const vault = await loadVaultWithEnvFallback(env);
        const e2eKey = resolveEffectiveE2EKey(env, vault, authCfg.bootstrapE2EKey);
        const incomingPlain = isEncryptedEnvelope(parsed)
          ? (e2eKey ? await decryptQuotaEnvelope(parsed, e2eKey) : null)
          : parsed;
        if (incomingPlain && Array.isArray(incomingPlain.accounts)) {
          const prevRaw = await env.KIWI_KV.get(KV_KEY_QUOTA);
          if (prevRaw) {
            try {
              const prevObj = JSON.parse(prevRaw);
              const prevPlain = isEncryptedEnvelope(prevObj)
                ? (e2eKey ? await decryptQuotaEnvelope(prevObj, e2eKey) : null)
                : prevObj;
              if (prevPlain && Array.isArray(prevPlain.accounts)) {
                const mergedAccounts = mergePlatformAccounts(prevPlain.accounts, incomingPlain.accounts);
                const mergedRaw = {
                  ...incomingPlain,
                  accounts: mergedAccounts
                };
                toPersist = isEncryptedEnvelope(parsed) && e2eKey
                  ? await encryptQuotaEnvelope(mergedRaw, e2eKey)
                  : (!isEncryptedEnvelope(parsed) ? mergedRaw : parsed);
              }
            } catch {
              // keep incoming `parsed` as-is
            }
          }
        }
        await env.KIWI_KV.put(kvKey, JSON.stringify(toPersist), { expirationTtl: QUOTA_TTL_SECONDS });
      }
      return jsonResponse({ ok: true }, 200);
    }

    if (request.method === "GET") {
      const stored = await env.KIWI_KV.get(kvKey);
      if (!stored) {
        const emptyBody = isSyncRoute ? { empty: true, schemaVersion: 1 } : { accounts: [] };
        return jsonResponse(emptyBody, 200);
      }
      // Self-heal orphaned ciphertexts left over from an earlier key rotation when Worker knows its active E2E key
      try {
        const parsedStored = JSON.parse(stored);
        if (isEncryptedEnvelope(parsedStored)) {
          const vault = isSyncRoute ? null : await loadVaultWithEnvFallback(env);
          const knownKey = isSyncRoute
            ? ((typeof env.KIWI_E2E_KEY === "string" && env.KIWI_E2E_KEY.trim()) || authCfg.bootstrapE2EKey || "")
            : resolveEffectiveE2EKey(env, vault, authCfg.bootstrapE2EKey);
          if (knownKey) {
            const expectedInfo = isSyncRoute ? "KIWI-CROSS-SYNC-E2E-V1" : QUOTA_HKDF_INFO;
            const opened = await decryptQuotaEnvelope(parsedStored, knownKey, expectedInfo);
            if (!opened) {
              await env.KIWI_KV.delete(kvKey);
              if (!isSyncRoute && vault && (
                (vault.codexAccounts || []).length > 0 ||
                (vault.claudeAccounts || []).length > 0 ||
                (vault.antigravityAccounts || []).length > 0 ||
                Boolean(vault.openRouterKey) ||
                Boolean(vault.deepSeekKey)
              )) {
                await runHeadlessQuotaCron(env, { manualTrigger: true });
                const regenerated = await env.KIWI_KV.get(KV_KEY_QUOTA);
                if (regenerated) {
                  return new Response(regenerated, { status: 200, headers: JSON_HEADERS });
                }
              }
              const emptyBody = isSyncRoute ? { empty: true, schemaVersion: 1 } : { accounts: [] };
              return jsonResponse(emptyBody, 200);
            }
          }
        }
      } catch {
        // pass through non-JSON or legacy payloads
      }
      return new Response(stored, { status: 200, headers: JSON_HEADERS });
    }

    return jsonResponse({ error: "Method Not Allowed" }, 405);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runHeadlessQuotaCron(env, { manualTrigger: false }));
  }
};
