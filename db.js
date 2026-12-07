// قاعدة البيانات (SQLite المدمجة في Node.js) وتشفير كلمات المرور
const { DatabaseSync } = require("node:sqlite");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, "app.db"));
db.exec(`
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  country TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student','admin')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS universities (
  id INTEGER PRIMARY KEY,
  type TEXT NOT NULL,
  ar TEXT NOT NULL UNIQUE,
  en TEXT NOT NULL,
  de TEXT NOT NULL,
  fee TEXT
);

CREATE TABLE IF NOT EXISTS applications (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  level TEXT NOT NULL DEFAULT '',
  university_id INTEGER REFERENCES universities(id),
  faculty TEXT NOT NULL DEFAULT '',
  certificate TEXT NOT NULL DEFAULT '',
  grade REAL,
  passport_number TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('draft','submitted','under_review','needs_docs','accepted','rejected')),
  admin_note TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY,
  application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  original_name TEXT NOT NULL,
  stored_name TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  uploaded_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (application_id, type)
);
`);

// إدخال قائمة الجامعات أول مرة
if (db.prepare("SELECT COUNT(*) AS n FROM universities").get().n === 0) {
  const list = JSON.parse(fs.readFileSync(path.join(__dirname, "universities.json"), "utf8"));
  const insert = db.prepare("INSERT INTO universities (type, ar, en, de, fee) VALUES (?, ?, ?, ?, ?)");
  db.exec("BEGIN");
  for (const u of list) insert.run(u.type, u.ar, u.en, u.de, u.fee || null);
  db.exec("COMMIT");
}

const scrypt = promisify(crypto.scrypt);

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 64);
  return `${salt.toString("hex")}:${key.toString("hex")}`;
}

async function verifyPassword(password, stored) {
  const [salt, key] = stored.split(":");
  const actual = await scrypt(password, Buffer.from(salt, "hex"), 64);
  return crypto.timingSafeEqual(actual, Buffer.from(key, "hex"));
}

module.exports = { db, UPLOAD_DIR, hashPassword, verifyPassword };
