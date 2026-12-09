// Sufra Qus server: zero dependencies (Node 18+). Serves the site and the API.
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || __dirname;
const FILE = path.join(DATA_DIR, "data.json");
const SECRET = process.env.SECRET || "change-me-in-production";
const ADMINS = (process.env.ADMIN_PHONES || "").split(",").map(s => s.trim()).filter(Boolean);
const PUB = path.join(__dirname, "public");
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".json": "application/json", ".webmanifest": "application/manifest+json", ".png": "image/png" };

let db = { users: {}, orders: {} };
try { db = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch (e) {}
let saving = false;
const save = () => { if (saving) return; saving = true; setTimeout(() => { saving = false; fs.writeFile(FILE, JSON.stringify(db), () => {}); }, 300); };

const hash = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
const sign = s => crypto.createHmac("sha256", SECRET).update(s).digest("hex");
const makeToken = phone => { const p = phone + "." + (Date.now() + 30 * 864e5); return p + "." + sign(p); };
function authUser(req) {
  const t = (req.headers.authorization || "").replace("Bearer ", "").split(".");
  if (t.length !== 3 || sign(t[0] + "." + t[1]) !== t[2] || +t[1] < Date.now()) return null;
  return db.users[t[0]] || null;
}
const role = u => (ADMINS.includes(u.phone) ? "admin" : "customer");
const pub = u => ({ name: u.name, phone: u.phone, role: role(u) });

const hits = {};
const limited = ip => { const n = Date.now(), a = (hits[ip] = (hits[ip] || []).filter(t => n - t < 60000)); a.push(n); return a.length > 10; };

function send(res, code, obj) { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); }
function body(req) {
  return new Promise(resolve => {
    let b = "", size = 0;
    req.on("data", c => { size += c.length; if (size > 15e6) req.destroy(); else b += c; });
    req.on("end", () => { try { resolve(JSON.parse(b || "{}")); } catch (e) { resolve({}); } });
  });
}

async function api(req, res, url) {
  const ip = req.socket.remoteAddress;
  if (req.method === "POST" && (url === "/api/login" || url === "/api/register")) {
    if (limited(ip)) return send(res, 429, { error: "محاولات كتير، استنى دقيقة" });
    const b = await body(req), phone = String(b.phone || "").trim(), pw = String(b.password || "");
    if (!/^01\d{9}$/.test(phone)) return send(res, 400, { error: "اكتب رقم موبايل صحيح (11 رقم)" });
    if (pw.length < 4) return send(res, 400, { error: "كلمة السر 4 حروف على الأقل" });
    if (url === "/api/register") {
      const name = String(b.name || "").trim().slice(0, 60);
      if (!name) return send(res, 400, { error: "اكتب اسمك" });
      if (db.users[phone]) return send(res, 409, { error: "الرقم ده مسجّل قبل كده، ادخل بيه" });
      const salt = crypto.randomBytes(16).toString("hex");
      db.users[phone] = { name, phone, salt, hash: hash(pw, salt) }; save();
      return send(res, 200, { token: makeToken(phone), user: pub(db.users[phone]) });
    }
    const u = db.users[phone];
    if (!u || hash(pw, u.salt) !== u.hash) return send(res, 401, { error: "الرقم أو كلمة السر غلط" });
    return send(res, 200, { token: makeToken(phone), user: pub(u) });
  }
  const u = authUser(req);
  if (!u) return send(res, 401, { error: "سجّل دخولك" });
  if (req.method === "GET" && url === "/api/me") return send(res, 200, { user: pub(u) });
  if (req.method === "GET" && url === "/api/orders") {
    const all = Object.values(db.orders);
    return send(res, 200, { orders: role(u) === "admin" ? all : all.filter(o => o.customerPhone === u.phone) });
  }
  const m = url.match(/^\/api\/orders\/([^/]+)$/);
  if (req.method === "PUT" && m) {
    const id = decodeURIComponent(m[1]), o = await body(req), old = db.orders[id];
    if (!o || o.id !== id) return send(res, 400, { error: "بيانات غلط" });
    if (role(u) !== "admin") {
      if (old) return send(res, 403, { error: "مش مسموح" });
      o.customerPhone = u.phone;
    }
    db.orders[id] = o; save();
    return send(res, 200, { ok: true });
  }
  send(res, 404, { error: "not found" });
}

http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (url.startsWith("/api/")) return api(req, res, url).catch(() => send(res, 500, { error: "server error" }));
  let f = path.normalize(path.join(PUB, url === "/" ? "index.html" : url));
  if (!f.startsWith(PUB)) { res.writeHead(403); return res.end(); }
  fs.readFile(f, (e, d) => {
    if (e) { res.writeHead(404); return res.end("Not found"); }
    res.writeHead(200, { "Content-Type": MIME[path.extname(f)] || "application/octet-stream", "Cache-Control": f.endsWith("sw.js") ? "no-cache" : "public, max-age=300" });
    res.end(d);
  });
}).listen(PORT, () => console.log("Sufra running on port " + PORT));
