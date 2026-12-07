// السيرفر: يقدّم صفحات الموقع و API. بدون أي مكتبات خارجية.
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { db, UPLOAD_DIR, hashPassword, verifyPassword } = require("./db");

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "127.0.0.1";
const PRODUCTION = process.env.NODE_ENV === "production";
const PUBLIC_DIR = path.join(__dirname, "public");
const SESSION_DAYS = 7;
const MAX_FILE = 5 * 1024 * 1024;
const DOC_TYPES = ["certificate", "passport", "photo", "birth", "aptitude"];
const REQUIRED_DOCS = ["certificate", "passport", "photo", "birth"];
const LEVELS = ["bachelor", "master", "phd"];
const EDITABLE = ["draft", "needs_docs"];
const ADMIN_STATUSES = ["under_review", "needs_docs", "accepted", "rejected"];

class ApiError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const fail = (status, code) => { throw new ApiError(status, code); };

// ---------- أدوات ----------
const sha256 = v => crypto.createHash("sha256").update(v).digest("hex");

function securityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; " +
    "font-src https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
}

function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, tooBig = false;
    req.on("data", c => {
      size += c.length;
      if (size > limit) tooBig = true; else chunks.push(c);
    });
    req.on("end", () => tooBig ? reject(new ApiError(413, "tooBig")) : resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function readJson(req) {
  const raw = await readBody(req, 20000);
  try {
    const data = JSON.parse(raw.toString("utf8") || "{}");
    if (data && typeof data === "object") return data;
  } catch {}
  fail(400, "badRequest");
}

const text = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");

// حد لمحاولات الدخول والتسجيل لكل عنوان IP
const attempts = new Map();
function rateLimit(req, bucket, max) {
  const key = `${bucket}:${req.socket.remoteAddress}`;
  const now = Date.now();
  let entry = attempts.get(key);
  if (!entry || entry.reset < now) entry = { count: 0, reset: now + 15 * 60 * 1000 };
  entry.count++;
  attempts.set(key, entry);
  if (entry.count > max) fail(429, "tooMany");
}

// ---------- الجلسات ----------
function getCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const [k, v] = part.trim().split("=");
    if (k === name) return v;
  }
}

function cookie(value, maxAge) {
  return `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${PRODUCTION ? "; Secure" : ""}`;
}

function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(Date.now());
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .run(sha256(token), userId, Date.now() + SESSION_DAYS * 86400000);
  res.setHeader("Set-Cookie", cookie(token, SESSION_DAYS * 86400));
}

function currentUser(req) {
  const token = getCookie(req, "sid");
  if (!token) return null;
  return db.prepare(`SELECT u.id, u.name, u.email, u.country, u.role FROM sessions s
    JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?`)
    .get(sha256(token), Date.now()) || null;
}

const requireUser = req => currentUser(req) || fail(401, "loginRequired");
function requireRole(req, role) {
  const user = requireUser(req);
  if (user.role !== role) fail(403, "forbidden");
  return user;
}

// ---------- الطلبات ----------
function ownApplication(userId) {
  db.prepare("INSERT OR IGNORE INTO applications (user_id) VALUES (?)").run(userId);
  return db.prepare("SELECT * FROM applications WHERE user_id = ?").get(userId);
}
const documentsOf = id => db.prepare(
  "SELECT id, type, original_name, size, uploaded_at FROM documents WHERE application_id = ? ORDER BY id").all(id);
const touch = id => db.prepare("UPDATE applications SET updated_at = datetime('now') WHERE id = ?").run(id);
const editable = app => EDITABLE.includes(app.status) || fail(409, "locked");

function detectType(buf) {
  if (buf.subarray(0, 5).toString() === "%PDF-") return "application/pdf";
  if (buf.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return "image/jpeg";
  if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return "image/png";
  return null;
}
const removeFile = name => fs.rmSync(path.join(UPLOAD_DIR, name), { force: true });

// ---------- مسارات API ----------
const routes = [];
const route = (method, pattern, handler) => routes.push({ method, pattern, handler });

route("GET", /^\/api\/universities$/, (req, res) =>
  json(res, 200, db.prepare("SELECT id, type, ar, en, de, fee FROM universities ORDER BY id").all()));

route("POST", /^\/api\/register$/, async (req, res) => {
  rateLimit(req, "register", 10);
  const body = await readJson(req);
  const name = text(body.name, 100);
  const email = text(body.email, 200).toLowerCase();
  const country = text(body.country, 60);
  const password = typeof body.password === "string" ? body.password : "";
  if (name.length < 3) fail(400, "badName");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, "badEmail");
  if (password.length < 8 || password.length > 200) fail(400, "badPassword");
  const hash = await hashPassword(password);
  let id;
  try {
    id = db.prepare("INSERT INTO users (name, email, country, password_hash) VALUES (?, ?, ?, ?)")
      .run(name, email, country, hash).lastInsertRowid;
  } catch (e) {
    if (String(e.message).includes("UNIQUE")) fail(409, "emailUsed");
    throw e;
  }
  startSession(res, id);
  json(res, 201, { role: "student" });
});

const dummyHash = hashPassword(crypto.randomBytes(16).toString("hex"));
route("POST", /^\/api\/login$/, async (req, res) => {
  rateLimit(req, "login", 10);
  const body = await readJson(req);
  const user = db.prepare("SELECT * FROM users WHERE email = ?").get(text(body.email, 200).toLowerCase());
  const password = typeof body.password === "string" ? body.password.slice(0, 200) : "";
  const ok = await verifyPassword(password, user ? user.password_hash : await dummyHash);
  if (!user || !ok) fail(401, "wrongLogin");
  startSession(res, user.id);
  json(res, 200, { role: user.role });
});

route("POST", /^\/api\/logout$/, (req, res) => {
  const token = getCookie(req, "sid");
  if (token) db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256(token));
  res.setHeader("Set-Cookie", cookie("", 0));
  json(res, 200, {});
});

route("GET", /^\/api\/me$/, (req, res) => json(res, 200, requireUser(req)));

route("GET", /^\/api\/application$/, (req, res) => {
  const app = ownApplication(requireRole(req, "student").id);
  json(res, 200, { ...app, documents: documentsOf(app.id) });
});

route("PUT", /^\/api\/application$/, async (req, res) => {
  const user = requireRole(req, "student");
  const b = await readJson(req);
  const app = ownApplication(user.id);
  editable(app);
  const level = LEVELS.includes(b.level) ? b.level : "";
  const uni = db.prepare("SELECT id FROM universities WHERE id = ?").get(Number(b.university_id) || 0);
  const grade = b.grade === "" || b.grade == null ? null : Number(b.grade);
  if (grade !== null && !(grade >= 0 && grade <= 100)) fail(400, "badGrade");
  db.prepare(`UPDATE applications SET level = ?, university_id = ?, faculty = ?, certificate = ?,
    grade = ?, passport_number = ? WHERE id = ?`)
    .run(level, uni ? uni.id : null, text(b.faculty, 120), text(b.certificate, 120),
      grade, text(b.passport_number, 30), app.id);
  touch(app.id);
  json(res, 200, {});
});

route("POST", /^\/api\/application\/submit$/, (req, res) => {
  const app = ownApplication(requireRole(req, "student").id);
  editable(app);
  if (!app.level || !app.university_id || !app.faculty || !app.certificate || app.grade === null || !app.passport_number)
    fail(400, "incomplete");
  const have = documentsOf(app.id).map(d => d.type);
  if (!REQUIRED_DOCS.every(t => have.includes(t))) fail(400, "missingDocs");
  db.prepare("UPDATE applications SET status = 'submitted' WHERE id = ?").run(app.id);
  touch(app.id);
  json(res, 200, {});
});

// رفع ملف: جسم الطلب هو الملف نفسه
route("POST", /^\/api\/documents$/, async (req, res, m, url) => {
  const user = requireRole(req, "student");
  const type = url.searchParams.get("type");
  if (!DOC_TYPES.includes(type)) fail(400, "badRequest");
  editable(ownApplication(user.id));
  const data = await readBody(req, MAX_FILE);
  const mime = detectType(data);
  if (!mime) fail(415, "badFile");
  const app = ownApplication(user.id);
  editable(app); // الحالة ممكن تتغير أثناء الرفع
  const original = text(url.searchParams.get("name"), 150) || type;
  const stored = crypto.randomUUID();
  const old = db.prepare("SELECT stored_name FROM documents WHERE application_id = ? AND type = ?").get(app.id, type);
  fs.writeFileSync(path.join(UPLOAD_DIR, stored), data);
  db.prepare(`INSERT INTO documents (application_id, type, original_name, stored_name, mime, size)
    VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (application_id, type) DO UPDATE SET
    original_name = excluded.original_name, stored_name = excluded.stored_name,
    mime = excluded.mime, size = excluded.size, uploaded_at = datetime('now')`)
    .run(app.id, type, original, stored, mime, data.length);
  if (old) removeFile(old.stored_name);
  touch(app.id);
  json(res, 201, {});
});

// الملف لا يفتحه إلا صاحبه أو الأدمن
function findDocument(user, id) {
  const doc = db.prepare(`SELECT d.*, a.user_id, a.status FROM documents d
    JOIN applications a ON a.id = d.application_id WHERE d.id = ?`).get(Number(id));
  if (!doc || (user.role !== "admin" && doc.user_id !== user.id)) fail(404, "notFound");
  return doc;
}

route("GET", /^\/api\/documents\/(\d+)$/, (req, res, m) => {
  const doc = findDocument(requireUser(req), m[1]);
  const data = fs.readFileSync(path.join(UPLOAD_DIR, doc.stored_name));
  res.writeHead(200, {
    "Content-Type": doc.mime,
    "Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(doc.original_name.toWellFormed()).replace(/['()*]/g, "_")}`,
    "Cache-Control": "no-store",
  });
  res.end(data);
});

route("DELETE", /^\/api\/documents\/(\d+)$/, (req, res, m) => {
  const doc = findDocument(requireRole(req, "student"), m[1]);
  editable(doc);
  db.prepare("DELETE FROM documents WHERE id = ?").run(doc.id);
  removeFile(doc.stored_name);
  touch(doc.application_id);
  json(res, 200, {});
});

route("GET", /^\/api\/admin\/applications$/, (req, res) => {
  requireRole(req, "admin");
  const rows = db.prepare(`SELECT a.*, u.name, u.email, u.country, n.ar AS uni_ar, n.en AS uni_en, n.de AS uni_de
    FROM applications a JOIN users u ON u.id = a.user_id
    LEFT JOIN universities n ON n.id = a.university_id
    WHERE a.status != 'draft' ORDER BY a.updated_at DESC`).all();
  json(res, 200, rows.map(r => ({ ...r, documents: documentsOf(r.id) })));
});

route("POST", /^\/api\/admin\/applications\/(\d+)$/, async (req, res, m) => {
  requireRole(req, "admin");
  const b = await readJson(req);
  if (!ADMIN_STATUSES.includes(b.status)) fail(400, "badRequest");
  const result = db.prepare(`UPDATE applications SET status = ?, admin_note = ?, updated_at = datetime('now')
    WHERE id = ? AND status != 'draft'`).run(b.status, text(b.note, 1000), Number(m[1]));
  if (!result.changes) fail(404, "notFound");
  json(res, 200, {});
});

// ---------- الملفات الثابتة ----------
const MIME = { ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8" };

function serveFile(req, res, pathname) {
  const file = path.join(PUBLIC_DIR, pathname === "/" ? "index.html" : pathname);
  const type = MIME[path.extname(file)];
  if (!["GET", "HEAD"].includes(req.method) || !file.startsWith(PUBLIC_DIR + path.sep) || !type ||
      !fs.existsSync(file)) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    return res.end("404");
  }
  res.writeHead(200, { "Content-Type": type });
  res.end(req.method === "HEAD" ? undefined : fs.readFileSync(file));
}

const server = http.createServer(async (req, res) => {
  securityHeaders(res);
  try {
    const url = new URL(req.url, "http://localhost");
    const pathname = decodeURIComponent(url.pathname);
    if (!pathname.startsWith("/api/")) return serveFile(req, res, pathname);
    // حماية CSRF: الطلبات التي تغيّر البيانات تأتي من صفحات الموقع فقط
    if (req.method !== "GET" && req.headers["x-requested-with"] !== "fetch") fail(403, "forbidden");
    for (const r of routes) {
      const match = pathname.match(r.pattern);
      if (match && r.method === req.method) return await r.handler(req, res, match, url);
    }
    fail(404, "notFound");
  } catch (e) {
    if (e instanceof ApiError) return json(res, e.status, { error: e.code });
    if (e instanceof URIError) return json(res, 400, { error: "badRequest" });
    console.error(e);
    if (!res.headersSent) json(res, 500, { error: "server" });
  }
});

server.listen(PORT, HOST, () => console.log(`الموقع شغال على: http://localhost:${PORT}`));
