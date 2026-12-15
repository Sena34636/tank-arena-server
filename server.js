const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");
const http = require("http");
const { WebSocketServer, WebSocket } = require("ws");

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
  CREATE TABLE IF NOT EXISTS presence (
    user_id INTEGER PRIMARY KEY,
    tank_id INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL,
    to_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at INTEGER NOT NULL,
    FOREIGN KEY(from_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(to_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS platoons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    leader_id INTEGER NOT NULL,
    member_id INTEGER NOT NULL,
    leader_tank INTEGER NOT NULL DEFAULT 0,
    member_tank INTEGER NOT NULL DEFAULT 0,
    leader_ready INTEGER NOT NULL DEFAULT 0,
    member_ready INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'waiting',
    created_at INTEGER NOT NULL,
    FOREIGN KEY(leader_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(member_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL,
    to_id INTEGER NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(from_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY(to_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const app = express();
app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdnjs.cloudflare.com"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "blob:"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", "data:"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(cors({
  origin: process.env.ALLOWED_ORIGIN
    ? process.env.ALLOWED_ORIGIN.split(",").map(s => s.trim())
    : true
}));
app.use(express.json({ limit: "256kb" }));

// Serve the game only from the known index.html path; do not expose server files.
app.get("/", (_req, res) => {
  const gameFile = path.join(__dirname, "index.html");
  if (fs.existsSync(gameFile)) return res.sendFile(gameFile);
  return res.status(200).json({
    ok: true,
    service: "Tank Arena Account Server",
    message: "API is running. Upload the modified game as index.html to the repository root."
  });
});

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
    return res.status(400).json({ error: "Логин: 3–20 символов, только латинские буквы, цифры и _." });
  }
  if (typeof password !== "string" || password.length < 8 || password.length > 72) {
    return res.status(400).json({ error: "Пароль должен содержать от 8 до 72 символов." });
  }
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users (username, password_hash) VALUES (?, ?)").run(username, hash);
    const user = { id: Number(result.lastInsertRowid), username };
    return res.status(201).json({ token: issueToken(user), user: { username } });
  } catch (err) {
    if (String(err.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({ error: "Такой логин уже занят." });
    console.error("Register error:", err);
    return res.status(500).json({ error: "Не удалось создать аккаунт." });
  }
});
app.post("/api/login", async (req, res) => {
  const username = cleanUsername(req.body?.username);
  const password = req.body?.password;
  if (!username || typeof password !== "string") return res.status(400).json({ error: "Укажи логин и пароль." });
  const user = db.prepare("SELECT id, username, password_hash FROM users WHERE username = ?").get(username);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: "Неверный логин или пароль." });
  return res.json({ token: issueToken(user), user: { username: user.username } });
});
app.get("/api/me", requireAuth, (req, res) => res.json({ user: { username: req.username } }));
app.get("/api/load", requireAuth, (req, res) => {
  const row = db.prepare("SELECT save_json, updated_at FROM saves WHERE user_id = ?").get(req.userId);
  if (!row) return res.json({ save: null, updatedAt: null });
  try { return res.json({ save: JSON.parse(row.save_json), updatedAt: row.updated_at }); }
  catch { return res.status(500).json({ error: "Сохранение повреждено." }); }
});
app.put("/api/save", requireAuth, (req, res) => {
  const save = req.body?.save;
  if (!save || typeof save !== "object" || Array.isArray(save)) return res.status(400).json({ error: "Некорректные данные сохранения." });
  const serialized = JSON.stringify(save);
  if (Buffer.byteLength(serialized, "utf8") > 200 * 1024) return res.status(413).json({ error: "Сохранение слишком большое." });
  db.prepare(`INSERT INTO saves (user_id, save_json, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(user_id) DO UPDATE SET save_json = excluded.save_json, updated_at = CURRENT_TIMESTAMP`)
    .run(req.userId, serialized);
  return res.json({ ok: true });
});

// Social features: player search, invitations, private chat and two-player platoons.
function activePlatoon(userId) {
  return db.prepare(`SELECT p.*, l.username AS leader_name, m.username AS member_name
    FROM platoons p JOIN users l ON l.id=p.leader_id JOIN users m ON m.id=p.member_id
    WHERE p.status IN ('waiting','started') AND (p.leader_id=? OR p.member_id=?)
    ORDER BY p.id DESC LIMIT 1`).get(userId, userId);
}
app.get('/api/players', requireAuth, (req, res) => {
  const q = cleanUsername(req.query.q || '').slice(0, 20);
  if (q.length < 2) return res.json({ players: [] });
  const players = db.prepare(`SELECT u.username, COALESCE(pr.tank_id,0) AS tankId,
    CASE WHEN pr.last_seen > ? THEN 1 ELSE 0 END AS online
    FROM users u LEFT JOIN presence pr ON pr.user_id=u.id
    WHERE u.id<>? AND u.username LIKE ? COLLATE NOCASE
    ORDER BY online DESC, u.username COLLATE NOCASE LIMIT 12`)
    .all(Date.now()-45000, req.userId, `%${q}%`);
  res.json({ players });
});
app.post('/api/presence', requireAuth, (req,res) => {
  const tankId = Math.max(0, Math.min(500, Number(req.body?.tankId)||0));
  db.prepare(`INSERT INTO presence(user_id,tank_id,last_seen) VALUES(?,?,?)
    ON CONFLICT(user_id) DO UPDATE SET tank_id=excluded.tank_id,last_seen=excluded.last_seen`)
    .run(req.userId,tankId,Date.now());
  res.json({ok:true});
});
app.post('/api/platoon/invite', requireAuth, (req,res) => {
  const username=cleanUsername(req.body?.username);
  const target=db.prepare('SELECT id,username FROM users WHERE username=? COLLATE NOCASE').get(username);
  if(!target) return res.status(404).json({error:'Игрок с таким ником не найден.'});
  if(target.id===req.userId) return res.status(400).json({error:'Нельзя пригласить самого себя.'});
  if(activePlatoon(req.userId)) return res.status(409).json({error:'Сначала выйдите из текущего взвода.'});
  if(activePlatoon(target.id)) return res.status(409).json({error:'Этот игрок уже состоит во взводе.'});
  const pending=db.prepare("SELECT id FROM invites WHERE from_id=? AND to_id=? AND status='pending'").get(req.userId,target.id);
  if(pending) return res.json({ok:true,inviteId:pending.id,message:'Приглашение уже отправлено.'});
  const result=db.prepare("INSERT INTO invites(from_id,to_id,status,created_at) VALUES(?,?,'pending',?)").run(req.userId,target.id,Date.now());
  res.status(201).json({ok:true,inviteId:Number(result.lastInsertRowid),username:target.username});
});
app.get('/api/social/state', requireAuth, (req,res) => {
  const now=Date.now();
  const incoming=db.prepare("SELECT i.id,u.username AS fromName FROM invites i JOIN users u ON u.id=i.from_id WHERE i.to_id=? AND i.status='pending' ORDER BY i.id DESC LIMIT 20").all(req.userId);
  const outgoing=db.prepare("SELECT i.id,u.username AS toName FROM invites i JOIN users u ON u.id=i.to_id WHERE i.from_id=? AND i.status='pending' ORDER BY i.id DESC LIMIT 20").all(req.userId);
  const p=activePlatoon(req.userId);
  let platoon=null;
  if(p){
    const leader=p.leader_id===req.userId;
    const partnerId=leader?p.member_id:p.leader_id;
    const partner=db.prepare('SELECT username FROM users WHERE id=?').get(partnerId);
    const presence=db.prepare('SELECT tank_id,last_seen FROM presence WHERE user_id=?').get(partnerId);
    platoon={id:p.id,leader,partner:partner?.username||'Игрок',partnerOnline:!!presence&&presence.last_seen>now-45000,
      partnerTank:presence?.tank_id??(leader?p.member_tank:p.leader_tank),
      ready:!!(leader?p.member_ready:p.leader_ready),myReady:!!(leader?p.leader_ready:p.member_ready),status:p.status};
  }
  res.json({incoming,outgoing,platoon});
});
app.post('/api/invites/:id/respond', requireAuth, (req,res) => {
  const id=Number(req.params.id), accept=!!req.body?.accept;
  const invite=db.prepare("SELECT * FROM invites WHERE id=? AND to_id=? AND status='pending'").get(id,req.userId);
  if(!invite) return res.status(404).json({error:'Приглашение уже недоступно.'});
  if(!accept){db.prepare("UPDATE invites SET status='rejected' WHERE id=?").run(id);return res.json({ok:true});}
  if(activePlatoon(req.userId)||activePlatoon(invite.from_id)) return res.status(409).json({error:'Один из игроков уже состоит во взводе.'});
  db.prepare("UPDATE invites SET status='accepted' WHERE id=?").run(id);
  const a=db.prepare('SELECT tank_id FROM presence WHERE user_id=?').get(invite.from_id);
  const b=db.prepare('SELECT tank_id FROM presence WHERE user_id=?').get(req.userId);
  const result=db.prepare(`INSERT INTO platoons(leader_id,member_id,leader_tank,member_tank,created_at)
    VALUES(?,?,?,?,?)`).run(invite.from_id,req.userId,a?.tank_id||0,b?.tank_id||0,Date.now());
  res.json({ok:true,platoonId:Number(result.lastInsertRowid)});
});
app.post('/api/platoon/ready', requireAuth, (req,res) => {
  const p=activePlatoon(req.userId); if(!p) return res.status(404).json({error:'Вы не состоите во взводе.'});
  const ready=!!req.body?.ready, leader=p.leader_id===req.userId;
  db.prepare(`UPDATE platoons SET ${leader?'leader_ready':'member_ready'}=? WHERE id=?`).run(ready?1:0,p.id);
  res.json({ok:true});
});
app.post('/api/platoon/start', requireAuth, (req,res) => {
  const p=activePlatoon(req.userId); if(!p) return res.status(404).json({error:'Взвод не найден.'});
  if(p.leader_id!==req.userId) return res.status(403).json({error:'Запустить бой может командир взвода.'});
  if(!p.leader_ready||!p.member_ready) return res.status(409).json({error:'Оба игрока должны нажать «Готов». '});
  db.prepare("UPDATE platoons SET status='started' WHERE id=?").run(p.id);
  res.json({ok:true,status:'started'});
});
app.post('/api/platoon/leave', requireAuth, (req,res) => {
  const p=activePlatoon(req.userId); if(!p) return res.json({ok:true});
  db.prepare("UPDATE platoons SET status='closed' WHERE id=?").run(p.id);
  res.json({ok:true});
});
app.get('/api/chat/:username', requireAuth, (req,res) => {
  const other=db.prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE').get(cleanUsername(req.params.username));
  if(!other) return res.status(404).json({error:'Игрок не найден.'});
  const rows=db.prepare(`SELECT m.id,m.body,m.created_at,u.username AS fromName FROM messages m
    JOIN users u ON u.id=m.from_id WHERE (m.from_id=? AND m.to_id=?) OR (m.from_id=? AND m.to_id=?)
    ORDER BY m.id DESC LIMIT 60`).all(req.userId,other.id,other.id,req.userId).reverse();
  res.json({messages:rows});
});
app.post('/api/chat/:username', requireAuth, (req,res) => {
  const other=db.prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE').get(cleanUsername(req.params.username));
  if(!other) return res.status(404).json({error:'Игрок не найден.'});
  const body=typeof req.body?.body==='string'?req.body.body.trim().slice(0,300):'';
  if(!body) return res.status(400).json({error:'Напишите сообщение.'});
  const result=db.prepare('INSERT INTO messages(from_id,to_id,body,created_at) VALUES(?,?,?,?)').run(req.userId,other.id,body,Date.now());
  res.status(201).json({ok:true,id:Number(result.lastInsertRowid)});
});

app.use((err, _req, res, _next) => {
  if (err instanceof SyntaxError) return res.status(400).json({ error: "Некорректный JSON." });
  console.error(err);
  return res.status(500).json({ error: "Внутренняя ошибка сервера." });
});
// Realtime two-player platoon battle relay. The game client connects with
// wss://HOST/ws?token=JWT and sends {type:"state", state:{x,y,z,rotation,turret}}.
const httpServer = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
const battlePeers = new Map(); // platoonId -> Map(userId -> WebSocket)

function sendWs(ws, payload) {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(payload));
}
function broadcastBattle(platoonId, senderId, payload) {
  const peers = battlePeers.get(platoonId);
  if (!peers) return;
  for (const [uid, peer] of peers) if (uid !== senderId) sendWs(peer, payload);
}

httpServer.on("upgrade", (req, socket, head) => {
  let url;
  try { url = new URL(req.url, `http://${req.headers.host}`); }
  catch { socket.destroy(); return; }
  if (url.pathname !== "/ws") { socket.destroy(); return; }
  const token = url.searchParams.get("token") || "";
  let payload;
  try { payload = jwt.verify(token, JWT_SECRET, { issuer: "tank-arena" }); }
  catch { socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n"); socket.destroy(); return; }
  const userId = Number(payload.sub);
  const platoon = activePlatoon(userId);
  if (!platoon || platoon.status !== "started") {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n"); socket.destroy(); return;
  }
  wss.handleUpgrade(req, socket, head, ws => {
    ws.userId = userId;
    ws.platoonId = platoon.id;
    wss.emit("connection", ws);
  });
});

wss.on("connection", ws => {
  const roomId = ws.platoonId;
  if (!battlePeers.has(roomId)) battlePeers.set(roomId, new Map());
  const peers = battlePeers.get(roomId);
  const old = peers.get(ws.userId);
  if (old && old !== ws) old.close(4001, "Reconnected");
  peers.set(ws.userId, ws);
  sendWs(ws, { type: "battle:joined", platoonId: roomId, players: [...peers.keys()] });
  broadcastBattle(roomId, ws.userId, { type: "player:online", userId: ws.userId });

  let lastStateAt = 0;
  ws.on("message", raw => {
    let message;
    try { message = JSON.parse(raw.toString()); } catch { return; }
    if (!message || typeof message.type !== "string") return;
    const now = Date.now();
    if (message.type === "state") {
      if (!message.state || typeof message.state !== "object" || now - lastStateAt < 50) return;
      lastStateAt = now; // max 20 state updates/sec
      const state = {};
      for (const key of ["x", "y", "z", "rotation", "turret"]) {
        const value = Number(message.state[key]);
        if (!Number.isFinite(value) || Math.abs(value) > 100000) return;
        state[key] = value;
      }
      broadcastBattle(roomId, ws.userId, { type: "player:state", userId: ws.userId, state, at: now });
      return;
    }
    // Discrete battle events are relayed only inside the authenticated two-player platoon.
    if (message.type === "shot") {
      const p = message.projectile || {};
      const shot = {};
      for (const key of ["x","y","z","vx","vy","vz"]) {
        const v = Number(p[key]);
        if (!Number.isFinite(v) || Math.abs(v) > 100000) return;
        shot[key] = v;
      }
      const ammo = Math.max(0, Math.min(2, Number(p.ammo) || 0));
      broadcastBattle(roomId, ws.userId, { type: "player:shot", userId: ws.userId, projectile: { ...shot, ammo }, at: now });
      return;
    }
    if (message.type === "damage") {
      const amount = Math.max(0, Math.min(5000, Math.round(Number(message.amount) || 0)));
      if (!amount) return;
      const status = {
        slow: !!message.status?.slow,
        track: !!message.status?.track,
        fire: !!message.status?.fire
      };
      broadcastBattle(roomId, ws.userId, { type: "player:damage", userId: ws.userId, amount, status, at: now });
    }
    if (message.type === "world") {
      // Only the platoon leader is allowed to publish the shared AI/match snapshot.
      const platoon = activePlatoon(ws.userId);
      if (!platoon || platoon.id !== roomId || platoon.leader_id !== ws.userId) return;
      if (!Array.isArray(message.tanks) || message.tanks.length > 20) return;
      const tanks = [];
      for (const t of message.tanks) {
        if (!t || typeof t !== "object") return;
        const item = {};
        for (const key of ["x","z","h","ty","v","hp","max","slow","trk","fire","cd","pop"]) {
          const v = Number(t[key]);
          if (!Number.isFinite(v) || Math.abs(v) > 100000) return;
          item[key] = v;
        }
        tanks.push(item);
      }
      const cap = Array.isArray(message.cap) && message.cap.length === 2
        ? message.cap.map(v => Math.max(0, Math.min(100, Number(v) || 0))) : [0,0];
      const world = {
        tanks,
        time: Math.max(0, Math.min(300, Number(message.time) || 0)),
        cap,
        owner: Array.isArray(message.owner) ? message.owner.slice(0, 8).map(v => Math.max(-1, Math.min(1, Number(v) || 0))) : [],
        mapId: Math.max(0, Math.min(5, Number(message.mapId) || 0)),
        at: now
      };
      broadcastBattle(roomId, ws.userId, { type: "battle:world", userId: ws.userId, world });
      return;
    }
    if (message.type === "match:end") {
      const platoon = activePlatoon(ws.userId);
      if (!platoon || platoon.id !== roomId || platoon.leader_id !== ws.userId) return;
      const result = Math.max(0, Math.min(2, Math.round(Number(message.result) || 0)));
      broadcastBattle(roomId, ws.userId, { type: "battle:end", result, at: now });
      return;
    }
  });
  ws.on("close", () => {
    const current = battlePeers.get(roomId);
    if (current?.get(ws.userId) === ws) current.delete(ws.userId);
    broadcastBattle(roomId, ws.userId, { type: "player:offline", userId: ws.userId });
    if (current && current.size === 0) battlePeers.delete(roomId);
  });
});

httpServer.listen(PORT, "0.0.0.0", () => console.log(`Tank Arena account server listening on ${PORT}`));
