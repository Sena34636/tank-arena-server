const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data", "tank-arena.sqlite");

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Set JWT_SECRET to a random secret of at least 32 characters.");
  process.exit(1);
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS saves (
    user_id INTEGER PRIMARY KEY,
    save_json TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(cors({
  origin: process.env.ALLOWED_ORIGIN
    ? process.env.ALLOWED_ORIGIN.split(",").map(s => s.trim())
    : true
}));
app.use(express.json({ limit: "256kb" }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false
});
app.use(["/api/register", "/api/login"], authLimiter);

function cleanUsername(value) {
  return typeof value === "string" ? value.trim() : "";
}

function issueToken(user) {
  return jwt.sign(
    { sub: String(user.id), username: user.username },
    JWT_SECRET,
    { expiresIn: "30d", issuer: "tank-arena" }
  );
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Требуется вход в аккаунт." });

  try {
    const payload = jwt.verify(token, JWT_SECRET, { issuer: "tank-arena" });
    req.userId = Number(payload.sub);
    req.username = payload.username;
    next();
  } catch {
    return res.status(401).json({ error: "Сессия истекла. Войдите снова." });
  }
}

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "Tank Arena Account Server" });
});

app.post("/api/register", async (req, res) => {
  const username = cleanUsername(req.body?.username);
  const password = req.body?.password;

  if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    return res.status(400).json({
      error: "Логин: 3–20 символов, только латинские буквы, цифры и _."
    });
  }
  if (typeof password !== "string" || password.length < 8 || password.length > 72) {
    return res.status(400).json({ error: "Пароль должен содержать от 8 до 72 символов." });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare(
      "INSERT INTO users (username, password_hash) VALUES (?, ?)"
    ).run(username, hash);

    const user = { id: Number(result.lastInsertRowid), username };
    const token = issueToken(user);
    return res.status(201).json({ token, user: { username } });
  } catch (err) {
    if (String(err.code).includes("SQLITE_CONSTRAINT")) {
      return res.status(409).json({ error: "Такой логин уже занят." });
    }
    console.error("Register error:", err);
    return res.status(500).json({ error: "Не удалось создать аккаунт." });
  }
});

app.post("/api/login", async (req, res) => {
  const username = cleanUsername(req.body?.username);
  const password = req.body?.password;

  if (!username || typeof password !== "string") {
    return res.status(400).json({ error: "Укажи логин и пароль." });
  }

  const user = db.prepare(
    "SELECT id, username, password_hash FROM users WHERE username = ?"
  ).get(username);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: "Неверный логин или пароль." });
  }

  return res.json({
    token: issueToken(user),
    user: { username: user.username }
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ user: { username: req.username } });
});

app.get("/api/load", requireAuth, (req, res) => {
  const row = db.prepare("SELECT save_json, updated_at FROM saves WHERE user_id = ?")
    .get(req.userId);

  if (!row) return res.json({ save: null, updatedAt: null });

  try {
    return res.json({ save: JSON.parse(row.save_json), updatedAt: row.updated_at });
  } catch {
    return res.status(500).json({ error: "Сохранение повреждено." });
  }
});

app.put("/api/save", requireAuth, (req, res) => {
  const save = req.body?.save;
  if (!save || typeof save !== "object" || Array.isArray(save)) {
    return res.status(400).json({ error: "Некорректные данные сохранения." });
  }

  const serialized = JSON.stringify(save);
  if (Buffer.byteLength(serialized, "utf8") > 200 * 1024) {
    return res.status(413).json({ error: "Сохранение слишком большое." });
  }

  db.prepare(`
    INSERT INTO saves (user_id, save_json, updated_at)
    VALUES (?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET
      save_json = excluded.save_json,
      updated_at = CURRENT_TIMESTAMP
  `).run(req.userId, serialized);

  return res.json({ ok: true });
});

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError) return res.status(400).json({ error: "Некорректный JSON." });
  console.error(err);
  return res.status(500).json({ error: "Внутренняя ошибка сервера." });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Tank Arena account server listening on ${PORT}`);
});
