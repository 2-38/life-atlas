import { env } from "cloudflare:workers";
import { runInDurableObject, SELF } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { createSessionToken, verifySessionToken } from "../src/security";

const ORIGIN = "https://life-atlas.test";
const PASSWORD = ["test", "password", "fixture"].join("-");

function requestHeaders(country = "JP", address = "203.0.113.10"): HeadersInit {
  return {
    "x-life-atlas-test-country": country,
    "cf-connecting-ip": address,
  };
}

beforeEach(async () => {
  const gate = env.LOGIN_GATE.getByName("life-atlas-global-password-gate-v1");
  await runInDurableObject(gate, (_instance, state) => {
    state.storage.sql.exec("DELETE FROM login_gate");
  });
});

async function submitPassword(
  password: string,
  address = "203.0.113.10",
  origin = ORIGIN,
): Promise<Response> {
  return SELF.fetch(`${ORIGIN}/login`, {
    method: "POST",
    redirect: "manual",
    headers: {
      ...requestHeaders("JP", address),
      origin,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ password }).toString(),
  });
}

describe("Life Atlas Hono Worker", () => {
  it("blocks every route outside Japan before serving content", async () => {
    const response = await SELF.fetch(`${ORIGIN}/`, {
      headers: requestHeaders("US"),
    });
    expect(response.status).toBe(403);
    expect(await response.text()).toContain("日本国内");
  });

  it("serves the login shell but withholds location data before authentication", async () => {
    const login = await SELF.fetch(`${ORIGIN}/`, {
      headers: { ...requestHeaders(), accept: "text/html" },
    });
    expect(login.status).toBe(200);
    expect(login.headers.get("cache-control")).toContain("no-transform");
    expect(await login.text()).toContain("Life Atlas");

    const data = await SELF.fetch(`${ORIGIN}/data/location-data.json`, {
      headers: requestHeaders(),
    });
    expect(data.status).toBe(401);
    expect(await data.text()).toBe("Unauthorized");
  });

  it("connects login feedback to the password field only after a failed attempt", async () => {
    const login = await SELF.fetch(ORIGIN + "/login", { headers: requestHeaders() });
    expect(await login.text()).not.toContain('aria-describedby="login-feedback"');

    const failed = await submitPassword("incorrect");
    const html = await failed.text();
    expect(failed.status).toBe(401);
    expect(html).toMatch(/<input[^>]+id="password"[^>]+aria-describedby="login-feedback"/);
    expect(html).toMatch(/<div[^>]+id="login-feedback"[^>]+role="alert"/);
  });

  it("rejects cross-origin and oversized login submissions before password verification", async () => {
    const crossOrigin = await submitPassword(PASSWORD, "203.0.113.11", "https://attacker.example");
    expect(crossOrigin.status).toBe(403);

    const body = `password=${"x".repeat(600)}`;
    const oversized = await SELF.fetch(`${ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        ...requestHeaders("JP", "203.0.113.11"),
        origin: ORIGIN,
        "content-type": "application/x-www-form-urlencoded",
      },
      body,
    });
    expect(oversized.status).toBe(413);

    const valid = await submitPassword(PASSWORD, "203.0.113.11");
    expect(valid.status).toBe(303);
  });

  it("turns malformed UTF-8 into 400 without consuming the global gate", async () => {
    const malformed = await SELF.fetch(`${ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        ...requestHeaders("JP", "203.0.113.23"),
        origin: ORIGIN,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new Uint8Array([0xff]),
    });
    expect(malformed.status).toBe(400);

    const valid = await submitPassword(PASSWORD, "203.0.113.24");
    expect(valid.status).toBe(303);
  });

  it("enforces one password verification globally per rolling minute across different IPs", async () => {
    const first = await submitPassword("wrong-password", "203.0.113.20");
    expect(first.status).toBe(401);

    const second = await submitPassword(PASSWORD, "203.0.113.21");
    expect(second.status).toBe(429);
    expect(Number(second.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(Number(second.headers.get("retry-after"))).toBeLessThanOrEqual(60);
  });

  it("issues a hardened host-only session and serves authenticated assets", async () => {
    const login = await submitPassword(PASSWORD, "203.0.113.30");
    expect(login.status).toBe(303);
    expect(login.headers.get("location")).toBe("/");

    const setCookie = login.headers.get("set-cookie");
    expect(setCookie).toContain("__Host-life_atlas_session=");
    expect(setCookie).toContain("HttpOnly");
    expect(setCookie).toContain("Secure");
    expect(setCookie).toContain("SameSite=Strict");
    expect(setCookie).not.toContain("Domain=");
    const cookie = setCookie?.split(";", 1)[0];
    expect(cookie).toBeTruthy();

    const index = await SELF.fetch(`${ORIGIN}/`, {
      headers: { ...requestHeaders("JP", "203.0.113.30"), cookie: cookie! },
    });
    expect(index.status).toBe(200);
    expect(index.headers.get("cache-control")).toContain("no-store");
    expect(index.headers.get("cache-control")).toContain("no-transform");
    expect(await index.text()).toContain('id="real-map"');

    const data = await SELF.fetch(`${ORIGIN}/data/location-data.json`, {
      headers: { ...requestHeaders("JP", "203.0.113.30"), cookie: cookie! },
    });
    expect(data.status).toBe(200);
    expect(data.headers.get("cache-control")).toContain("no-store");
    const payload = (await data.json()) as { summary?: { records?: number } };
    expect(payload.summary?.records).toBeGreaterThan(0);
  });

  it("returns the same location metadata without the payload for HEAD", async () => {
    const login = await submitPassword(PASSWORD);
    const cookie = login.headers.get("set-cookie")!.split(";", 1)[0]!;
    const headers = { ...requestHeaders("JP"), cookie };
    const url = `${ORIGIN}/data/location-data.json`;
    const get = await SELF.fetch(url, { headers });
    const head = await SELF.fetch(url, { headers, method: "HEAD" });
    expect(get.status).toBe(200);
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toBe(get.headers.get("content-type"));
    expect(head.headers.get("cache-control")).toContain("no-store");
    expect((await get.arrayBuffer()).byteLength).toBeGreaterThan(0);
    expect((await head.arrayBuffer()).byteLength).toBe(0);
  });

  it("expires the login cookie on logout and keeps the redirect out of caches", async () => {
    const login = await submitPassword(PASSWORD);
    expect(login.status).toBe(303);
    const cookie = login.headers.get("set-cookie")!.split(";", 1)[0]!;
    const logout = await SELF.fetch(`${ORIGIN}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: { ...requestHeaders(), origin: ORIGIN, cookie },
    });

    expect(logout.status).toBe(303);
    expect(logout.headers.get("location")).toBe("/");
    expect(logout.headers.get("cache-control")).toContain("no-store");
    const deletion = logout.headers.get("set-cookie");
    expect(deletion).toMatch(/^__Host-life_atlas_session=;/);
    const attributes = deletion!.split(";").slice(1).map((part) => part.trim().toLowerCase());
    expect(attributes).toEqual(expect.arrayContaining(["max-age=0", "path=/", "secure"]));
    expect(attributes.some((part) => /^domain\s*=/.test(part))).toBe(false);
  });

  it("keeps the session cookie intact on cross-origin logout", async () => {
    const login = await submitPassword(PASSWORD);
    expect(login.status).toBe(303);
    const cookie = login.headers.get("set-cookie")!.split(";", 1)[0]!;

    const logout = await SELF.fetch(`${ORIGIN}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: { ...requestHeaders(), cookie, origin: "https://other.test" },
    });
    expect(logout.status).toBe(403);
    expect(logout.headers.has("set-cookie")).toBe(false);
    expect(logout.headers.get("cache-control")).toContain("no-store");
  });

  it("rejects a tampered session token", async () => {
    const login = await submitPassword(PASSWORD, "203.0.113.40");
    const cookie = login.headers.get("set-cookie")?.split(";", 1)[0];
    expect(cookie).toBeTruthy();
    const separator = cookie!.indexOf("=");
    const cookieName = cookie!.slice(0, separator);
    const tokenParts = cookie!.slice(separator + 1).split(".");
    const signature = tokenParts[3]!;
    tokenParts[3] = `${signature.startsWith("A") ? "B" : "A"}${signature.slice(1)}`;
    const tampered = `${cookieName}=${tokenParts.join(".")}`;

    const response = await SELF.fetch(`${ORIGIN}/data/location-data.json`, {
      headers: { ...requestHeaders("JP", "203.0.113.40"), cookie: tampered },
    });
    expect(response.status).toBe(401);
  });

  it("returns strict browser security headers", async () => {
    const response = await SELF.fetch(`${ORIGIN}/`, {
      headers: requestHeaders(),
    });
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(response.headers.get("content-security-policy")).toContain("https://*.basemaps.cartocdn.com");
    expect(response.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    expect(response.headers.get("x-robots-tag")).toContain("noindex");
  });

  it("rounds fractional retry delays up without extending a failed attempt's window", async () => {
    const gate = env.LOGIN_GATE.getByName("failed-attempt-retry-rounding");
    const start = 2_000_000;
    const failed = await gate.attempt("wrong-password", start);
    expect(failed.accepted).toBe(true);
    expect(failed.authenticated).toBe(false);
    for (const [elapsed, seconds] of [[1, 60], [999, 60], [1000, 59], [58999, 2], [59000, 1]] as const) {
      const blocked = await gate.attempt(PASSWORD, start + elapsed);
      expect(blocked.accepted).toBe(false);
      expect(blocked.retryAfterSeconds).toBe(seconds);
    }
    expect((await gate.attempt(PASSWORD, start + 60000)).authenticated).toBe(true);
  });

  it("persists the exact rolling window in the singleton Durable Object", async () => {
    const gate = env.LOGIN_GATE.getByName("controlled-time-window-test");
    const first = await gate.attempt(PASSWORD, 1_000_000);
    const withinWindow = await gate.attempt(PASSWORD, 1_059_999);
    const nextWindow = await gate.attempt(PASSWORD, 1_060_000);

    expect(first).toEqual({ accepted: true, authenticated: true, retryAfterSeconds: 0 });
    expect(withinWindow.accepted).toBe(false);
    expect(withinWindow.retryAfterSeconds).toBe(1);
    expect(nextWindow).toEqual({ accepted: true, authenticated: true, retryAfterSeconds: 0 });
  });

  it("rejects non-form login requests and invalid input lengths without consuming the global gate", async () => {
    const clientIp = "203.0.113.50";
    const wrongMedia = await SELF.fetch(`${ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        ...requestHeaders("JP", clientIp),
        origin: ORIGIN,
        "content-type": "application/json",
      },
      body: "{}",
    });
    expect(wrongMedia.status).toBe(415);

    const emptyAttempt = await submitPassword("", clientIp);
    expect(emptyAttempt.status).toBe(400);

    const oversizedAttempt = await submitPassword("x".repeat(129), clientIp);
    expect(oversizedAttempt.status).toBe(400);

    const valid = await submitPassword(PASSWORD, clientIp);
    expect(valid.status).toBe(303);
  });

  it("redirects authenticated GET /login to / and rejects non-GET/HEAD on protected routes", async () => {
    const htmlUnauthorized = await SELF.fetch(`${ORIGIN}/map`, {
      headers: { ...requestHeaders("JP", "203.0.113.51"), accept: "text/html" },
    });
    expect(htmlUnauthorized.status).toBe(401);
    expect(htmlUnauthorized.headers.get("cache-control")).toContain("no-store");
    expect(await htmlUnauthorized.text()).toContain("Life Atlas");

    const login = await submitPassword(PASSWORD, "203.0.113.51");
    expect(login.status).toBe(303);
    const cookie = login.headers.get("set-cookie")!.split(";", 1)[0]!;

    const loginAgain = await SELF.fetch(`${ORIGIN}/login`, {
      redirect: "manual",
      headers: { ...requestHeaders("JP", "203.0.113.51"), cookie },
    });
    expect(loginAgain.status).toBe(303);
    expect(loginAgain.headers.get("location")).toBe("/");

    const postProtected = await SELF.fetch(`${ORIGIN}/data/location-data.json`, {
      method: "POST",
      headers: { ...requestHeaders("JP", "203.0.113.51"), cookie },
    });
    expect(postProtected.status).toBe(405);
    expect(postProtected.headers.get("allow")).toBe("GET, HEAD");
  });

  it("rejects expired, rotated-secret, and malformed session tokens at the exact expiry boundary", async () => {
    const issuedAt = 1_700_000_000_000;
    const token = await createSessionToken(env.SESSION_SECRET, 300, issuedAt);
    const parts = token.split(".");
    expect(parts).toHaveLength(4);

    const signPayload = async (payload: string) => {
      const encoder = new TextEncoder();
      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(env.SESSION_SECRET),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload)));
      let binary = "";
      for (const byte of signature) binary += String.fromCharCode(byte);
      return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/u, "");
    };
    const shortNoncePayload = `${parts[1]}.shortnonce`;
    const signedShortNonce = `v1.${shortNoncePayload}.${await signPayload(shortNoncePayload)}`;

    expect(await verifySessionToken(token, env.SESSION_SECRET, issuedAt + 299_999)).toBe(true);
    expect(await verifySessionToken(token, env.SESSION_SECRET, issuedAt + 300_000)).toBe(false);
    expect(await verifySessionToken(token, `${env.SESSION_SECRET}-rotated`, issuedAt + 1_000)).toBe(false);
    expect(await verifySessionToken(`v2.${parts.slice(1).join(".")}`, env.SESSION_SECRET, issuedAt + 1_000)).toBe(false);
    expect(await verifySessionToken(`${token}=`, env.SESSION_SECRET, issuedAt + 1_000)).toBe(false);
    expect(await verifySessionToken(signedShortNonce, env.SESSION_SECRET, issuedAt + 1_000)).toBe(false);

    const expiredToken = await createSessionToken(env.SESSION_SECRET, 300, Date.now() - 301_000);
    const response = await SELF.fetch(`${ORIGIN}/data/location-data.json`, {
      headers: {
        ...requestHeaders("JP", "203.0.113.52"),
        cookie: `__Host-life_atlas_session=${expiredToken}`,
      },
    });
    expect(response.status).toBe(401);
    expect(response.headers.get("cache-control")).toContain("no-store");
  });

  it("clamps Retry-After to 60 seconds when the clock steps backward inside a gate window", async () => {
    const gate = env.LOGIN_GATE.getByName("backward-clock-skew-test");
    const first = await gate.attempt("wrong-password", 3_000_000);
    expect(first).toEqual({ accepted: true, authenticated: false, retryAfterSeconds: 0 });

    const skewed = await gate.attempt(PASSWORD, 2_990_000);
    expect(skewed).toEqual({ accepted: false, authenticated: false, retryAfterSeconds: 60 });
  });

  it("never caches sensitive HTML or location data via percent-encoded, clean-URL, or multi-slash paths", async () => {
    const login = await submitPassword(PASSWORD, "203.0.113.60");
    expect(login.status).toBe(303);
    const cookie = login.headers.get("set-cookie")!.split(";", 1)[0]!;
    const headers = { ...requestHeaders("JP", "203.0.113.60"), cookie };

    for (const path of [
      "/%64ata/location-data.json",
      "/data/%6cocation-data.json",
      "//data/location-data.json",
      "/%69ndex.html",
      "/index",
      "/nonexistent-route",
    ]) {
      const response = await SELF.fetch(`${ORIGIN}${path}`, { headers, redirect: "manual" });
      expect(
        response.headers.get("cache-control"),
        `Cache-Control for ${path} (status ${response.status})`,
      ).toContain("no-store");
    }

    for (const staticPath of ["/app.js", "/styles.css"]) {
      const response = await SELF.fetch(`${ORIGIN}${staticPath}`, { headers });
      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("private, max-age=3600");
    }
  });

  it("requires an exact form media type on POST /login and preserves cookie attributes on logout", async () => {
    const spoofedType = await SELF.fetch(`${ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        ...requestHeaders("JP", "203.0.113.61"),
        origin: ORIGIN,
        "content-type": "application/x-www-form-urlencoded-extra",
      },
      body: new URLSearchParams({ password: PASSWORD }).toString(),
    });
    expect(spoofedType.status).toBe(415);

    const withCharset = await SELF.fetch(`${ORIGIN}/login`, {
      method: "POST",
      redirect: "manual",
      headers: {
        ...requestHeaders("JP", "203.0.113.61"),
        origin: ORIGIN,
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
      },
      body: new URLSearchParams({ password: PASSWORD }).toString(),
    });
    expect(withCharset.status).toBe(303);
    const cookie = withCharset.headers.get("set-cookie")!.split(";", 1)[0]!;

    const logout = await SELF.fetch(`${ORIGIN}/logout`, {
      method: "POST",
      redirect: "manual",
      headers: { ...requestHeaders("JP", "203.0.113.61"), origin: ORIGIN, cookie },
    });
    expect(logout.status).toBe(303);
    const deletion = logout.headers.get("set-cookie")!;
    const attributes = deletion.split(";").slice(1).map((part) => part.trim().toLowerCase());
    expect(attributes).toEqual(
      expect.arrayContaining(["max-age=0", "path=/", "secure", "httponly", "samesite=strict"]),
    );
  });
});
