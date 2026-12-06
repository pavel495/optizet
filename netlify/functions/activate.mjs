import { getStore } from "@netlify/blobs";
import { VALID } from "./hashes.mjs";
import crypto from "node:crypto";

const SECRET  = "28193c348fa7176e1554e6770cac71f9ac58620c352ccf3b84c055112a3053ea";
const ADMINPW = "optizet-b91ea0f8";

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "x-robots-tag": "noindex" },
  });

const esc = (s) =>
  String(s).replace(/[<>&"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;" }[c]));

export default async (req) => {
  const url = new URL(req.url);
  const store = getStore("optizet-activari");

  // ---- pagina de admin: ?admin=PAROLA ----
  const admin = url.searchParams.get("admin");
  if (admin !== null) {
    if (admin !== ADMINPW) return new Response("forbidden", { status: 403 });
    const reset = url.searchParams.get("reset");
    if (reset) {
      const h = reset.toLowerCase().replace(/[^a-f0-9]/g, "");
      await store.delete(h);
      return json({ status: "reset_ok" });
    }
    let rows = "";
    let i = 1;
    try {
      const { blobs } = await store.list();
      for (const b of blobs) {
        const info = await store.get(b.key, { type: "json" });
        if (!info) continue;
        const r = `?admin=${encodeURIComponent(ADMINPW)}&reset=${b.key}`;
        rows += `<tr><td>${i++}</td><td>${esc(b.key)}</td><td>${esc(info.m)}</td><td>${esc(info.t)}</td><td><a href="${r}" onclick="return confirm('Eliberezi licenta?')">elibereaza</a></td></tr>`;
      }
    } catch (e) {}
    const html =
      `<meta name=robots content=noindex><style>body{font-family:Segoe UI,Arial;background:#0b1404;color:#d7ded2;padding:24px}h1{color:#77c51c}table{border-collapse:collapse}td,th{border:1px solid #24380f;padding:6px 12px;font-size:13px}a{color:#9fd86a}</style>` +
      `<h1>Optizet - activari</h1><p>Total active: <b>${i - 1}</b> din ${VALID.size} licente.</p>` +
      `<table><tr><th>#</th><th>amprenta licenta</th><th>PC (machine id)</th><th>data</th><th>eliberare</th></tr>${rows}</table>`;
    return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
  }

  // ---- activare ----
  let h = "", m = "";
  if (req.method === "POST") {
    const ct = req.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      const body = await req.json().catch(() => ({}));
      h = body.h || ""; m = body.m || "";
    } else {
      const p = new URLSearchParams(await req.text());
      h = p.get("h") || ""; m = p.get("m") || "";
    }
  } else {
    h = url.searchParams.get("h") || ""; m = url.searchParams.get("m") || "";
  }
  h = h.toLowerCase().replace(/[^a-f0-9]/g, "");
  m = m.replace(/[^A-Za-z0-9\-]/g, "");
  if (h.length !== 32 || !m) return json({ status: "bad" });
  if (!VALID.has(h)) return json({ status: "invalid" });

  const existing = await store.get(h, { type: "json" });
  let status;
  if (existing) {
    status = existing.m === m ? "ok" : "used";
  } else {
    await store.setJSON(h, { m, t: new Date().toISOString().slice(0, 19).replace("T", " ") });
    status = "ok";
  }
  if (status === "ok") {
    const token = crypto.createHmac("sha256", SECRET).update(h + "|" + m + "|OK").digest("hex");
    return json({ status: "ok", token });
  }
  return json({ status });
};

export const config = { path: "/activate" };
