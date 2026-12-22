// lockk: short-code encrypted notes with a management UI.
// Content is encrypted in the browser; the share link carries the key in
// its fragment. The server stores ciphertext and a password verifier only.
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" } });
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const randomHex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(x => x.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
async function sha256hex(s) {
  const b = await crypto.subtle.digest("SHA-256", enc.encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(sig)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function newCode() {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return [...buf].map(b => alphabet[b % alphabet.length]).join("");
}
async function getSetting(env, k) {
  const r = await env.DB.prepare("SELECT v FROM settings WHERE k=?").bind(k).first();
  return r ? r.v : null;
}
async function deriveAuthKey(pw, salt) {
  const km = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt ? "lockk-auth-v2:" + salt : "lockk-auth-v1"), iterations: 100000, hash: "SHA-256" }, km, 256);
  return btoa(String.fromCharCode(...new Uint8Array(bits))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function ensureSeed(env) {
  if (await getSetting(env, "verifier")) {
    // Migration: an instance still on the initial password gets a
    // per-instance salt and a fresh initial verifier. An instance whose
    // password was already set keeps the v1 derivation (salt stays null).
    if (!(await getSetting(env, "salt")) && (await getSetting(env, "force_change")) === "1") {
      const salt = randomHex(16);
      await env.DB.batch([
        env.DB.prepare("INSERT INTO settings(k,v) VALUES('salt',?)").bind(salt),
        env.DB.prepare("UPDATE settings SET v=? WHERE k='verifier'").bind(await sha256hex(await deriveAuthKey("123456", salt))),
      ]);
    }
    return;
  }
  const salt = randomHex(16);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO settings(k,v) VALUES('verifier',?)").bind(await sha256hex(await deriveAuthKey("123456", salt))),
    env.DB.prepare("INSERT INTO settings(k,v) VALUES('secret',?)").bind(randomHex(32)),
    env.DB.prepare("INSERT INTO settings(k,v) VALUES('salt',?)").bind(salt),
    env.DB.prepare("INSERT INTO settings(k,v) VALUES('force_change','1')"),
  ]);
}
async function authed(req, env) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const [exp, sig] = t.split(".");
  if (!exp || !sig || Date.now() > +exp) return false;
  const secret = await getSetting(env, "secret");
  return !!secret && timingSafeEqual(sig, await hmacHex(secret, exp));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    await ensureSeed(env);
    if (p === "/api/status") {
      return json({ forceChange: (await getSetting(env, "force_change")) === "1", salt: await getSetting(env, "salt") });
    }
    if (p === "/api/login" && req.method === "POST") {
      const { authKey } = await req.json().catch(() => ({}));
      const verifier = await getSetting(env, "verifier");
      if (!verifier || !authKey || !timingSafeEqual(await sha256hex(authKey), verifier)) return json({ error: "wrong password" }, 401);
      const exp = String(Date.now() + 7 * 864e5);
      const token = exp + "." + await hmacHex(await getSetting(env, "secret"), exp);
      return json({ token, mustChange: (await getSetting(env, "force_change")) === "1" });
    }
    // public read by short code: returns ciphertext only
    const nm = p.match(/^\/api\/n\/([a-z0-9]{6})$/);
    if (nm && req.method === "GET") {
      const row = await env.DB.prepare("SELECT data FROM notes WHERE code=?").bind(nm[1]).first();
      if (!row) return json({ error: "gone" }, 404);
      await env.DB.prepare("UPDATE notes SET views=views+1 WHERE code=?").bind(nm[1]).run();
      return json({ data: row.data });
    }
    if (p === "/api/password" && req.method === "POST") {
      if (!await authed(req, env)) return json({ error: "unauthorized" }, 401);
      const { currentAuthKey, newAuthKey, metas } = await req.json().catch(() => ({}));
      const verifier = await getSetting(env, "verifier");
      if (!currentAuthKey || !timingSafeEqual(await sha256hex(currentAuthKey), verifier || ""))
        return json({ error: "wrong password" }, 401);
      if (!newAuthKey || newAuthKey.length < 32) return json({ error: "bad key" }, 400);
      const list = metas === undefined ? [] : metas;
      if (!Array.isArray(list) || list.length > 500 ||
          list.some(m => !m || !/^[a-z0-9]{6}$/.test(m.code || "") || typeof m.meta !== "string" || m.meta.length > 10000))
        return json({ error: "bad meta" }, 400);
      const secret = randomHex(32);
      await env.DB.batch([
        ...list.map(m => env.DB.prepare("UPDATE notes SET meta=? WHERE code=?").bind(m.meta, m.code)),
        env.DB.prepare("UPDATE settings SET v=? WHERE k='verifier'").bind(await sha256hex(newAuthKey)),
        env.DB.prepare("UPDATE settings SET v='0' WHERE k='force_change'"),
        env.DB.prepare("UPDATE settings SET v=? WHERE k='secret'").bind(secret),
      ]);
      const exp = String(Date.now() + 7 * 864e5);
      return json({ ok: true, token: exp + "." + await hmacHex(secret, exp) });
    }
    if (p.startsWith("/api/notes")) {
      if (!await authed(req, env)) return json({ error: "unauthorized" }, 401);
      if ((await getSetting(env, "force_change")) === "1" && req.method !== "GET")
        return json({ error: "password change required" }, 403);
      if (p === "/api/notes" && req.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT code,meta,views,created FROM notes ORDER BY created DESC LIMIT 500").all();
        return json({ notes: results });
      }
      if (p === "/api/notes" && req.method === "POST") {
        const b = await req.json().catch(() => null);
        if (!b || typeof b.data !== "string" || b.data.length > 150000 || typeof b.meta !== "string" || b.meta.length > 10000)
          return json({ error: "bad note" }, 400);
        for (let i = 0; i < 8; i++) {
          const code = newCode();
          try {
            await env.DB.prepare("INSERT INTO notes(code,data,meta,burn,views,created,expires) VALUES(?,?,?,0,0,?,NULL)")
              .bind(code, b.data, b.meta, Date.now()).run();
            return json({ code });
          } catch (e) { if (i === 7) throw e; }
        }
      }
      const dm = p.match(/^\/api\/notes\/([a-z0-9]{6})$/);
      if (dm && req.method === "DELETE") {
        await env.DB.prepare("DELETE FROM notes WHERE code=?").bind(dm[1]).run();
        return json({ ok: true });
      }
    }
    if (p.startsWith("/api/")) return json({ error: "not found" }, 404);
    return new Response(HTML, { headers: {
      "content-type": "text/html;charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    } });
  }
};
