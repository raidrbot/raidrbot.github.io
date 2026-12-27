/**
 * RaidR Pro Cloudflare Worker (raidr-api) — Direct PayPal REST API + D1 + Private R2
 *
 * Bindings required (Settings -> Bindings):
 *   - DB         (D1 database: raidr-licenses)
 *   - PRO_BUILDS (R2 bucket:   raidr-pro-builds)
 *
 * Secrets required (Settings -> Variables and Secrets):
 *   - PAYPAL_CLIENT_ID
 *   - PAYPAL_CLIENT_SECRET
 *   - PAYPAL_WEBHOOK_ID       (from PayPal Developer Dashboard -> Webhooks)
 *   - DOWNLOAD_TOKEN_SECRET   (any random 32+ char string)
 *
 * Optional Plaintext Variables:
 *   - PAYPAL_MODE             ("sandbox" or "live", default: "sandbox")
 *   - PAYPAL_AMOUNT           (default: "4.50")
 *   - PAYPAL_CURRENCY         (default: "USD")
 */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...CORS_HEADERS },
  });
}

function getPayPalBase(env) {
  return String(env.PAYPAL_MODE || "sandbox").toLowerCase() === "live"
    ? "https://api-m.paypal.com"
    : "https://api-m.sandbox.paypal.com";
}

async function getPayPalAccessToken(env) {
  const base = getPayPalBase(env);
  const auth = btoa(`${env.PAYPAL_CLIENT_ID}:${env.PAYPAL_CLIENT_SECRET}`);
  const res = await fetch(`${base}/v1/oauth2/token`, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: "grant_type=client_credentials",
  });
  const data = await res.json();
  if (!res.ok || !data.access_token) {
    throw new Error(`PayPal OAuth failed: ${JSON.stringify(data)}`);
  }
  return data.access_token;
}

async function hmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function generateLicenseKey() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const seg = () =>
    Array.from(crypto.getRandomValues(new Uint8Array(4)))
      .map((n) => chars[n % chars.length])
      .join("");
  return `RAIDR-PRO-${seg()}-${seg()}`;
}

async function createDownloadToken(secret, r2Key, ttlSeconds = 300) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const payload = btoa(JSON.stringify({ key: r2Key, exp }));
  const sig = await hmacSha256Hex(secret, payload);
  return `${encodeURIComponent(payload)}.${sig}`;
}

async function verifyDownloadToken(secret, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const payload = decodeURIComponent(parts[0]);
  const expected = await hmacSha256Hex(secret, payload);
  if (expected !== parts[1]) return null;
  const data = JSON.parse(atob(payload));
  if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
  return data.key || null;
}

function isNewerVersion(remote, current) {
  const parse = (v) =>
    String(v || "0")
      .replace(/^v/i, "")
      .split(".")
      .map((p) => parseInt(p.replace(/\D/g, ""), 10) || 0);
  const a = parse(remote);
  const b = parse(current);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] || 0) > (b[i] || 0)) return true;
    if ((a[i] || 0) < (b[i] || 0)) return false;
  }
  return false;
}

async function getLatestManifest(env, channel = "stable") {
  const obj = await env.PRO_BUILDS.get(`releases/${channel}/latest.json`);
  if (!obj) return null;
  return JSON.parse(await obj.text());
}

async function ensureLicenseRow(env, paymentId, email = "") {
  const existing = await env.DB.prepare("SELECT license_key FROM licenses WHERE payment_id = ?")
    .bind(paymentId)
    .first();
  if (existing && existing.license_key) return existing.license_key;

  const licenseKey = generateLicenseKey();
  await env.DB.prepare(
    "INSERT INTO licenses (license_key, email, payment_id, status, channel, created_at) VALUES (?, ?, ?, 'active', 'stable', ?)"
  )
    .bind(licenseKey, email || "", paymentId, new Date().toISOString())
    .run();
  return licenseKey;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    // 1. POST /api/paypal/create-order
    if (url.pathname === "/api/paypal/create-order" && request.method === "POST") {
      try {
        const body = await request.json().catch(() => ({}));
        const customId = String(body.custom_id || body.email || "").trim().slice(0, 127);
        const amount = String(env.PAYPAL_AMOUNT || "4.50");
        const currency = String(env.PAYPAL_CURRENCY || "USD").toUpperCase();
        const token = await getPayPalAccessToken(env);
        const base = getPayPalBase(env);

        const res = await fetch(`${base}/v2/checkout/orders`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            intent: "CAPTURE",
            purchase_units: [
              {
                description: "RaidR Pro (Lifetime)",
                custom_id: customId || undefined,
                amount: { currency_code: currency, value: amount },
              },
            ],
          }),
        });
        const data = await res.json();
        if (!res.ok || !data.id) {
          return json({ error: "PayPal order creation failed", details: data }, res.status);
        }
        return json({ order_id: data.id, amount, currency });
      } catch (err) {
        return json({ error: String(err.message || err) }, 500);
      }
    }

    // 2. POST /api/paypal/capture-order
    if (url.pathname === "/api/paypal/capture-order" && request.method === "POST") {
      try {
        const body = await request.json();
        const orderId = String((body && body.order_id) || "").trim();
        if (!orderId) return json({ verified: false, error: "Missing order_id" }, 400);

        const token = await getPayPalAccessToken(env);
        const base = getPayPalBase(env);
        const res = await fetch(`${base}/v2/checkout/orders/${encodeURIComponent(orderId)}/capture`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
        });
        const data = await res.json();
        if (!res.ok || data.status !== "COMPLETED") {
          return json({ verified: false, error: "Payment capture failed", details: data }, 400);
        }

        const pu = (data.purchase_units && data.purchase_units[0]) || {};
        const capture =
          (pu.payments && pu.payments.captures && pu.payments.captures[0]) || {};
        const paymentId = capture.id || orderId;
        const email = (data.payer && data.payer.email_address) || pu.custom_id || "";

        const licenseKey = await ensureLicenseRow(env, paymentId, email);
        const manifest = await getLatestManifest(env, "stable");
        let downloadUrl = null;
        if (manifest && manifest.file) {
          const dlToken = await createDownloadToken(env.DOWNLOAD_TOKEN_SECRET, manifest.file, 300);
          downloadUrl = `${url.origin}/api/download?token=${dlToken}`;
        }

        return json({
          verified: true,
          payment_id: paymentId,
          email,
          license_key: licenseKey,
          download_url: downloadUrl,
        });
      } catch (err) {
        return json({ verified: false, error: String(err.message || err) }, 500);
      }
    }

    // 3. POST /api/webhooks/paypal (signature-verified webhook handler)
    if (url.pathname === "/api/webhooks/paypal" && request.method === "POST") {
      try {
        const rawBody = await request.text();
        const event = JSON.parse(rawBody);
        const accessToken = await getPayPalAccessToken(env);
        const base = getPayPalBase(env);

        const verifyRes = await fetch(`${base}/v1/notifications/verify-webhook-signature`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            auth_algo: request.headers.get("paypal-auth-algo"),
            cert_url: request.headers.get("paypal-cert-url"),
            transmission_id: request.headers.get("paypal-transmission-id"),
            transmission_sig: request.headers.get("paypal-transmission-sig"),
            transmission_time: request.headers.get("paypal-transmission-time"),
            webhook_id: env.PAYPAL_WEBHOOK_ID,
            webhook_event: event,
          }),
        });
        const verifyData = await verifyRes.json();
        if (!verifyRes.ok || verifyData.verification_status !== "SUCCESS") {
          return json({ ok: false, error: "Invalid PayPal webhook signature" }, 400);
        }

        if (
          event.event_type === "PAYMENT.SALE.COMPLETED" ||
          event.event_type === "PAYMENT.CAPTURE.COMPLETED"
        ) {
          const resource = event.resource || {};
          const paymentId = resource.id || event.id;
          const customId = String(resource.custom_id || resource.custom || "").trim();
          await ensureLicenseRow(env, paymentId, customId);
        }

        return json({ ok: true });
      } catch (err) {
        return json({ ok: false, error: String(err.message || err) }, 500);
      }
    }

    // 4. POST /api/check-update (called by RaidR Pro .exe)
    if (url.pathname === "/api/check-update" && request.method === "POST") {
      const body = await request.json();
      const { license_key, hwid, current_version = "0.0.0" } = body || {};
      if (!license_key || !hwid) {
        return json({ update_available: false, error: "Missing license_key or hwid" }, 400);
      }

      const row = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ?")
        .bind(license_key.trim())
        .first();
      if (!row || row.status !== "active") {
        return json({ update_available: false, error: "Invalid or revoked license key" }, 403);
      }

      const isSharedKey = row.channel === "trial" || row.hwid === "MULTI";
      if (isSharedKey) {
        try {
          await env.DB.prepare(
            "INSERT INTO trial_uses (license_key, hwid, last_seen) VALUES (?, ?, ?) " +
              "ON CONFLICT(license_key, hwid) DO UPDATE SET last_seen = excluded.last_seen"
          )
            .bind(license_key.trim(), hwid, new Date().toISOString())
            .run();
        } catch (_) {}
      } else {
        if (!row.hwid) {
          await env.DB.prepare("UPDATE licenses SET hwid = ? WHERE license_key = ?")
            .bind(hwid, license_key.trim())
            .run();
        } else if (row.hwid !== hwid) {
          return json({ update_available: false, error: "License is bound to another PC" }, 403);
        }
      }

      const channel = row.channel || "stable";
      const manifest = await getLatestManifest(env, channel);
      if (!manifest || !manifest.version) {
        return json({ update_available: false });
      }
      if (!isNewerVersion(manifest.version, current_version)) {
        return json({ update_available: false, version: manifest.version });
      }

      const token = await createDownloadToken(env.DOWNLOAD_TOKEN_SECRET, manifest.file, 300);
      return json({
        update_available: true,
        version: manifest.version,
        sha256: manifest.sha256 || "",
        notes: manifest.notes || "",
        download_url: `${url.origin}/api/download?token=${token}`,
      });
    }

    // 5. POST /api/get-download (returns a 5-min signed R2 link for any active license key)
    if (url.pathname === "/api/get-download" && request.method === "POST") {
      const body = await request.json();
      const licenseKey = String((body && body.license_key) || "").trim();
      if (!licenseKey) return json({ error: "Missing license_key" }, 400);

      const row = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ?")
        .bind(licenseKey)
        .first();
      if (!row || row.status !== "active") {
        return json({ error: "Invalid or revoked license key" }, 403);
      }

      const channel = row.channel || "stable";
      const manifest = await getLatestManifest(env, channel);
      if (!manifest || !manifest.file) {
        return json({ error: "No release file available yet" }, 404);
      }

      const token = await createDownloadToken(env.DOWNLOAD_TOKEN_SECRET, manifest.file, 300);
      return json({
        version: manifest.version || "",
        download_url: `${url.origin}/api/download?token=${token}`,
      });
    }

    // 6. GET /api/download?token=... (streams .exe from private R2)
    if (url.pathname === "/api/download" && request.method === "GET") {
      const token = url.searchParams.get("token");
      const r2Key = await verifyDownloadToken(env.DOWNLOAD_TOKEN_SECRET, token);
      if (!r2Key) {
        return new Response("Invalid or expired download link", { status: 403 });
      }

      const object = await env.PRO_BUILDS.get(r2Key);
      if (!object) {
        return new Response("File not found", { status: 404 });
      }

      const headers = new Headers(CORS_HEADERS);
      object.writeHttpMetadata(headers);
      headers.set("Content-Disposition", 'attachment; filename="RaidR_Pro.exe"');
      return new Response(object.body, { headers });
    }

    return new Response("RaidR API (PayPal) is running.", { status: 200, headers: CORS_HEADERS });
  },
};
