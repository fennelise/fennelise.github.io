// OXYGEN Club VIP — backend Cloudflare Worker
// Secrets requis : SECRET (chaîne aléatoire), VRC_AUTH (cookie auth du compte bot)
// Binding R2 requis : IMAGES

const ORIGIN = "https://fennelise.github.io";
const VIP_URL = ORIGIN + "/VIP/VIP.txt";
const UA = "OxygenClubVIP/1.0 (github.com/fennelise)";
const MAX_BYTES = 4 * 1024 * 1024;
const TYPES = ["image/png", "image/jpeg", "image/webp"];
const enc = new TextEncoder();

const cors = {
  "Access-Control-Allow-Origin": ORIGIN,
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
};
const json = (d, s = 200) =>
  new Response(JSON.stringify(d), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

// ---------- jetons signés (HMAC) ----------
const b64 = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const hkey = (env, use) =>
  crypto.subtle.importKey("raw", enc.encode(env.SECRET), { name: "HMAC", hash: "SHA-256" }, false, [use]);

async function sign(env, obj) {
  const payload = b64(enc.encode(JSON.stringify(obj)));
  const sig = await crypto.subtle.sign("HMAC", await hkey(env, "sign"), enc.encode(payload));
  return payload + "." + b64(sig);
}
async function check(env, token, type) {
  try {
    const [payload, sig] = String(token).split(".");
    const ok = await crypto.subtle.verify("HMAC", await hkey(env, "verify"), unb64(sig), enc.encode(payload));
    if (!ok) return null;
    const obj = JSON.parse(new TextDecoder().decode(unb64(payload)));
    return obj.t === type && obj.exp > Date.now() ? obj : null;
  } catch {
    return null;
  }
}

// ---------- VIP + VRChat ----------
async function getVips() {
  const r = await fetch(VIP_URL, { cf: { cacheTtl: 30 } });
  if (!r.ok) throw new Error("VIP.txt illisible");
  return (await r.text())
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("//"));
}
const findVip = (vips, p) => vips.find((v) => v.toLowerCase() === String(p || "").trim().toLowerCase());

async function vrc(env, path) {
  const r = await fetch("https://api.vrchat.cloud/api/1" + path, {
    headers: { Cookie: "auth=" + env.VRC_AUTH, "User-Agent": UA },
  });
  if (r.status === 401) throw new Error("Compte bot déconnecté : renouvelle le cookie VRC_AUTH");
  if (!r.ok) throw new Error("VRChat a répondu " + r.status);
  return r.json();
}

// Renvoie statut + bio du compte (le code peut être dans l'un ou l'autre)
async function getBio(env, name) {
  const list = await vrc(env, `/users?search=${encodeURIComponent(name)}&n=20`);
  const hit = list.find((u) => u.displayName.toLowerCase() === name.toLowerCase());
  if (!hit) return null;
  let bio = "";
  try {
    bio = (await vrc(env, `/users/${hit.id}`)).bio || "";
  } catch {}
  return (hit.statusDescription || "") + "\n" + bio;
}

// ---------- routes ----------
export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { headers: cors });
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      // 1. demander un code
      if (path === "/challenge" && req.method === "POST") {
        const { pseudo } = await req.json();
        const vip = findVip(await getVips(), pseudo);
        if (!vip) return json({ error: "Ce pseudo n'est pas dans la liste VIP." }, 403);
        const code = "OXY-" + crypto.randomUUID().slice(0, 6).toUpperCase();
        const token = await sign(env, { t: "c", p: vip, code, exp: Date.now() + 10 * 60e3 });
        return json({ code, token, pseudo: vip });
      }

      // 2. vérifier le statut / la bio VRChat
      if (path === "/verify" && req.method === "POST") {
        const { token } = await req.json();
        const c = await check(env, token, "c");
        if (!c) return json({ error: "Code expiré, recommence." }, 400);
        const text = await getBio(env, c.p);
        if (text === null) return json({ error: "Compte VRChat introuvable." }, 404);
        if (!text.includes(c.code))
          return json({ error: "Code absent de ton statut ou de ta bio. Enregistre puis réessaie." }, 403);
        const session = await sign(env, { t: "s", p: c.p, exp: Date.now() + 30 * 60e3 });
        return json({ session, pseudo: c.p });
      }

      // 3. upload (1 image max : remplace l'ancienne)
      if (path === "/upload" && ["POST", "DELETE"].includes(req.method)) {
        const s = await check(env, (req.headers.get("Authorization") || "").replace("Bearer ", ""), "s");
        if (!s) return json({ error: "Session expirée, reconnecte-toi." }, 401);
        if (!findVip(await getVips(), s.p)) return json({ error: "Tu n'es plus VIP." }, 403);
        const key = "vip/" + s.p.toLowerCase();
        if (req.method === "DELETE") {
          await env.IMAGES.delete(key);
          return json({ ok: true });
        }
        const file = (await req.formData()).get("file");
        if (!file || typeof file === "string") return json({ error: "Aucun fichier." }, 400);
        if (!TYPES.includes(file.type)) return json({ error: "Formats acceptés : PNG, JPG, WEBP." }, 400);
        if (file.size > MAX_BYTES) return json({ error: "Image trop lourde (4 Mo max)." }, 400);
        await env.IMAGES.put(key, file.stream(), {
          httpMetadata: { contentType: file.type },
          customMetadata: { pseudo: s.p },
        });
        return json({ ok: true });
      }

      // 4. galerie (seulement les VIP encore dans VIP.txt)
      if (path === "/gallery" && req.method === "GET") {
        const vips = (await getVips()).map((v) => v.toLowerCase());
        const list = await env.IMAGES.list({ prefix: "vip/", include: ["customMetadata"] });
        const items = list.objects
          .filter((o) => vips.includes(o.key.slice(4)))
          .map((o) => ({
            pseudo: o.customMetadata?.pseudo || o.key.slice(4),
            url: `${url.origin}/img/${encodeURIComponent(o.key.slice(4))}?v=${o.uploaded.getTime()}`,
          }));
        return json({ items });
      }

      // 5. servir une image
      if (path.startsWith("/img/") && req.method === "GET") {
        const obj = await env.IMAGES.get("vip/" + decodeURIComponent(path.slice(5)));
        if (!obj) return new Response("Not found", { status: 404, headers: cors });
        return new Response(obj.body, {
          headers: { ...cors, "Content-Type": obj.httpMetadata.contentType, "Cache-Control": "public, max-age=3600" },
        });
      }

      return json({ error: "Introuvable" }, 404);
    } catch (e) {
      return json({ error: e.message || "Erreur serveur" }, 500);
    }
  },
};