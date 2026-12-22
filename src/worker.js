// enote: short-code encrypted notes with a management UI.
// Content is encrypted in the browser; the share link carries the key in
// its fragment. The server stores ciphertext and a password verifier only.
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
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
async function authed(req, env) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const [exp, sig] = t.split(".");
  if (!exp || !sig || Date.now() > +exp) return false;
  const secret = await getSetting(env, "secret");
  return secret && sig === await hmacHex(secret, exp);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === "/api/status") {
      return json({ bootstrapped: !!(await getSetting(env, "verifier")) });
    }
    if (p === "/api/bootstrap" && req.method === "POST") {
      if (await getSetting(env, "verifier")) return json({ error: "already set up" }, 409);
      const { authKey } = await req.json().catch(() => ({}));
      if (!authKey || authKey.length < 32) return json({ error: "bad key" }, 400);
      const secret = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, "0")).join("");
      await env.DB.batch([
        env.DB.prepare("INSERT INTO settings(k,v) VALUES('verifier',?)").bind(await sha256hex(authKey)),
        env.DB.prepare("INSERT INTO settings(k,v) VALUES('secret',?)").bind(secret),
      ]);
      return json({ ok: true });
    }
    if (p === "/api/login" && req.method === "POST") {
      const { authKey } = await req.json().catch(() => ({}));
      const verifier = await getSetting(env, "verifier");
      if (!verifier || !authKey || await sha256hex(authKey) !== verifier) return json({ error: "wrong password" }, 401);
      const exp = String(Date.now() + 7 * 864e5);
      const token = exp + "." + await hmacHex(await getSetting(env, "secret"), exp);
      return json({ token });
    }
    // public read by short code: returns ciphertext only
    const nm = p.match(/^\/api\/n\/([a-z0-9]{6})$/);
    if (nm && req.method === "GET") {
      const row = await env.DB.prepare("SELECT data,burn,expires FROM notes WHERE code=?").bind(nm[1]).first();
      if (!row || (row.expires && Date.now() > row.expires)) return json({ error: "gone" }, 404);
      await env.DB.prepare("UPDATE notes SET views=views+1 WHERE code=?").bind(nm[1]).run();
      if (row.burn) await env.DB.prepare("DELETE FROM notes WHERE code=?").bind(nm[1]).run();
      return json({ data: row.data, burn: !!row.burn });
    }
    if (p.startsWith("/api/notes")) {
      if (!await authed(req, env)) return json({ error: "unauthorized" }, 401);
      if (p === "/api/notes" && req.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT code,meta,burn,views,created,expires FROM notes ORDER BY created DESC LIMIT 500").all();
        return json({ notes: results });
      }
      if (p === "/api/notes" && req.method === "POST") {
        const b = await req.json().catch(() => null);
        if (!b || typeof b.data !== "string" || b.data.length > 400000 || typeof b.meta !== "string")
          return json({ error: "bad note" }, 400);
        const expires = b.ttlDays ? Date.now() + Math.min(b.ttlDays, 365) * 864e5 : null;
        for (let i = 0; i < 8; i++) {
          const code = newCode();
          try {
            await env.DB.prepare("INSERT INTO notes(code,data,meta,burn,views,created,expires) VALUES(?,?,?,?,0,?,?)")
              .bind(code, b.data, b.meta, b.burn ? 1 : 0, Date.now(), expires).run();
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
    return new Response(HTML, { headers: { "content-type": "text/html;charset=utf-8" } });
  }
};
