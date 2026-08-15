/* =======================================================================
   萌宠课堂 · 机构同步服务器 (Node, 无第三方依赖)
   - 静态托管前端（与 index.html 同目录）
   - 账号体系：注册/登录(session)
   - 角色：校长(owner) / 教务(manager) / 老师(teacher) / 助教(assistant) / 前台(reception)
   - 多校区隔离：每个班级归属一个校区，用户仅能访问其可见校区下的班级
   - 家长分享：生成只读的安全 token 链接
   运行： node server.js   （默认端口 8743，可用 PORT 环境变量覆盖）
   ======================================================================= */
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const ROOT = __dirname;
const PORT = process.env.PORT || 8743;
// Railway 等平台可用 DATA_FILE 指向持久卷（如 /data/server-data.json），避免重启丢数据
const DATA_FILE = process.env.DATA_FILE || path.join(ROOT, "server-data.json");

/* ---------------- 数据存储 ---------------- */
let data = { users: {}, campuses: {}, classes: {}, shares: {}, sessions: {} };
function resetData() { data = { users: {}, campuses: {}, classes: {}, shares: {}, sessions: {} }; }
try {
  if (fs.existsSync(DATA_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
    if (parsed && parsed.users) data = parsed;                 // 新账号体系格式
    else if (parsed && parsed.db) { resetData(); console.warn("检测到旧版同步数据，已忽略并重置为新账号体系结构。"); } // 旧格式不兼容，重置
  }
} catch (e) { console.warn("读取数据失败，使用空结构", e); }
function persist() { try { fs.writeFileSync(DATA_FILE, JSON.stringify(data)); } catch (e) { console.warn("写入失败", e); } }

/* ---------------- 工具 ---------------- */
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".png": "image/png", ".svg": "image/svg+xml" };
const ROLES = ["owner", "manager", "teacher", "assistant", "reception"];
const ROLE_CN = { owner: "校长", manager: "教务", teacher: "老师", assistant: "助教", reception: "前台" };
function sendJSON(res, code, obj) { res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" }); res.end(JSON.stringify(obj)); }
function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => { try { resolve(body ? JSON.parse(body) : {}); } catch (e) { reject(new Error("JSON 解析失败")); } });
  });
}
function newId(p) { return p + Math.random().toString(36).slice(2, 10); }
function hashPwd(pwd, salt) { return crypto.scryptSync(String(pwd), salt, 32).toString("hex"); }
function makeSession(user) {
  const u = data.users[user];
  const token = crypto.randomBytes(24).toString("hex");
  data.sessions[token] = { user, role: u.role, campusIds: u.campusIds || [], exp: Date.now() + 30 * 86400000 };
  persist();
  return token;
}
function getSession(req, url) {
  const auth = req.headers["authorization"] || "";
  let token = auth.startsWith("Bearer ") ? auth.slice(7) : url.searchParams.get("token") || "";
  const s = data.sessions[token];
  if (!s) return null;
  if (s.exp < Date.now()) { delete data.sessions[token]; persist(); return null; }
  return s;
}
// 用户可见的校区 id 集合：owner 仅看自己名下的校区；其他角色看被分配的校区
function visibleCampuses(role, user, campusIds) { return role === "owner" ? Object.keys(data.campuses).filter((id) => data.campuses[id].owner === user) : (campusIds || []); }
function canSeeClass(session, classCampusId) {
  if (!session) return false;
  const vis = visibleCampuses(session.role, session.user, session.campusIds);
  return vis.includes(classCampusId);
}
// 危险动作权限：owner 专属
function isOwnerOnly(action) { return ["createCampus", "deleteCampus", "deleteClass", "deleteUser", "resetServer"].includes(action); }
function roleCan(session, action) {
  if (!session) return false;
  if (isOwnerOnly(action)) return session.role === "owner";
  // manager 拥有除 ownerOnly 外的全部；teacher/assistant/reception 可保存班级数据（前端做细化门控）
  return true;
}

function serveStatic(req, res) {
  // SPA 回退：所有非 /api 请求统一返回 index.html，避免暴露 server.js / server-data.json 等源码与数据
  const filePath = path.join(ROOT, "index.html");
  fs.readFile(filePath, (err, buf) => {
    if (err) { res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }); return res.end("404 Not Found"); }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(buf);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const p = url.pathname;

  /* ---------- CORS（允许前端跨域调用；同源时同样安全） ---------- */
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }

  /* ---------- 注册：第一个用户成为校长，并建默认校区 ---------- */
  if (p === "/api/signup" && req.method === "POST") {
    readBody(req).then((o) => {
      const user = (o.user || "").trim(), pwd = o.pwd || "", org = (o.org || "").trim() || "我的机构";
      if (user.length < 2) return sendJSON(res, 400, { error: "用户名至少 2 个字符" });
      if (String(pwd).length < 4) return sendJSON(res, 400, { error: "密码至少 4 位" });
      if (data.users[user]) return sendJSON(res, 409, { error: "用户名已存在" });
      const salt = crypto.randomBytes(8).toString("hex");
      const campusId = newId("cp_");
      data.users[user] = { pwd: hashPwd(pwd, salt), salt, role: "owner", campusIds: [], createdAt: fmtNow() };
      data.campuses[campusId] = { id: campusId, name: org, owner: user };
      const token = makeSession(user);
      console.log(`[signup] 新机构「${org}」由 ${user}(校长) 创建`);
      return sendJSON(res, 200, { token, user, role: "owner", campusIds: [], campuses: [{ id: campusId, name: org }] });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }

  /* ---------- 登录 ---------- */
  if (p === "/api/login" && req.method === "POST") {
    readBody(req).then((o) => {
      const user = (o.user || "").trim(), pwd = o.pwd || "";
    const u = data.users[user];
    if (!u || u.pwd !== hashPwd(pwd, u.salt)) return sendJSON(res, 401, { error: "用户名或密码错误" });
    const token = makeSession(user);
    const campuses = visibleCampuses(u.role, u.user, u.campusIds).map((id) => data.campuses[id]).filter(Boolean).map((c) => ({ id: c.id, name: c.name }));
    return sendJSON(res, 200, { token, user, role: u.role, campusIds: u.campusIds || [], campuses });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }

  /* ---------- 当前用户 ---------- */
  if (p === "/api/me" && req.method === "GET") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    const u = data.users[s.user];
    const campuses = visibleCampuses(s.role, s.user, s.campusIds).map((id) => data.campuses[id]).filter(Boolean).map((c) => ({ id: c.id, name: c.name }));
    return sendJSON(res, 200, { user: s.user, role: s.role, roleCn: ROLE_CN[s.role], campusIds: s.campusIds, campuses });
  }

  /* ---------- 校区管理（owner） ---------- */
  if (p === "/api/campuses" && req.method === "GET") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    const campuses = visibleCampuses(s.role, s.user, s.campusIds).map((id) => data.campuses[id]).filter(Boolean).map((c) => ({ id: c.id, name: c.name, owner: c.owner }));
    return sendJSON(res, 200, { campuses });
  }
  if (p === "/api/campus" && req.method === "POST") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    if (!roleCan(s, "createCampus")) return sendJSON(res, 403, { error: "仅校长可新建校区" });
    readBody(req).then((o) => {
      const name = (o.name || "").trim(); if (!name) return sendJSON(res, 400, { error: "校区名必填" });
      const id = newId("cp_"); data.campuses[id] = { id, name, owner: s.user }; persist();
      console.log(`[campus] 新建校区「${name}」 by ${s.user}`);
      return sendJSON(res, 200, { id, name });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }
  let m = p.match(/^\/api\/campus\/([\w-]+)$/);
  if (m && req.method === "DELETE") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    if (!roleCan(s, "deleteCampus")) return sendJSON(res, 403, { error: "仅校长可删除校区" });
    const id = m[1]; const cp = data.campuses[id];
    if (!cp) return sendJSON(res, 404, { error: "校区不存在" });
    const used = Object.values(data.classes).some((cl) => cl.campusId === id);
    if (used) return sendJSON(res, 409, { error: "该校区下还有班级，请先删除班级" });
    delete data.campuses[id]; persist();
    return sendJSON(res, 200, { ok: true });
  }

  /* ---------- 成员管理（owner 邀请子账号） ---------- */
  if (p === "/api/member" && req.method === "POST") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    if (s.role !== "owner") return sendJSON(res, 403, { error: "仅校长可添加成员" });
    readBody(req).then((o) => {
      const user = (o.user || "").trim(), pwd = o.pwd || "", role = o.role || "", campusIds = Array.isArray(o.campusIds) ? o.campusIds : [];
      if (user.length < 2) return sendJSON(res, 400, { error: "用户名至少 2 个字符" });
      if (String(pwd).length < 4) return sendJSON(res, 400, { error: "密码至少 4 位" });
      if (!ROLES.includes(role) || role === "owner") return sendJSON(res, 400, { error: "角色非法" });
      if (data.users[user]) return sendJSON(res, 409, { error: "用户名已存在" });
      const myCp = visibleCampuses("owner", s.user, []);
      if (!campusIds.length || !campusIds.every((id) => myCp.includes(id))) return sendJSON(res, 403, { error: "只能分配给本校区的成员" });
      const salt = crypto.randomBytes(8).toString("hex");
      data.users[user] = { pwd: hashPwd(pwd, salt), salt, role, campusIds, createdAt: fmtNow() };
      persist();
      console.log(`[member] ${s.user} 添加成员 ${user}(${role})`);
      return sendJSON(res, 200, { ok: true });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }

  /* ---------- 班级列表 / 详情 / 保存 ---------- */
  if (p === "/api/classes" && req.method === "GET") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    const vis = visibleCampuses(s.role, s.user, s.campusIds);
    const list = Object.values(data.classes).filter((cl) => vis.length === 0 || vis.includes(cl.campusId))
      .map((cl) => ({ id: cl.id, name: cl.name, campusId: cl.campusId }));
    return sendJSON(res, 200, { classes: list });
  }
  m = p.match(/^\/api\/class\/([\w-]+)$/);
  if (m) {
    const id = m[1];
    if (req.method === "GET") {
      const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
      const cl = data.classes[id]; if (!cl) return sendJSON(res, 404, { error: "班级不存在" });
      if (!canSeeClass(s, cl.campusId)) return sendJSON(res, 403, { error: "无权访问该班级" });
      return sendJSON(res, 200, { class: cl });
    }
    if (req.method === "PUT") {
      const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
      readBody(req).then((o) => {
        const cl = o.class; if (!cl || !cl.id) return sendJSON(res, 400, { error: "班级数据缺失" });
        const existing = data.classes[id];
        // 可见性：新建需校区可见；修改需原班级校区可见
        if (existing && !canSeeClass(s, existing.campusId)) return sendJSON(res, 403, { error: "无权访问该班级" });
        if (!existing && !canSeeClass(s, cl.campusId)) return sendJSON(res, 403, { error: "无权在该校区建班级" });
        if (!roleCan(s, "deleteClass") && existing && false) { /* 占位：保留扩展 */ }
        cl.id = id; data.classes[id] = cl; persist();
        console.log(`[class] 保存 ${cl.name} (campus=${cl.campusId}) by ${s.user}`);
        return sendJSON(res, 200, { ok: true });
      }).catch((e) => sendJSON(res, 400, { error: e.message }));
      return;
    }
    if (req.method === "DELETE") {
      const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
      if (!roleCan(s, "deleteClass")) return sendJSON(res, 403, { error: "仅校长/教务可删除班级" });
      const cl = data.classes[id]; if (!cl) return sendJSON(res, 404, { error: "班级不存在" });
      if (!canSeeClass(s, cl.campusId)) return sendJSON(res, 403, { error: "无权访问该班级" });
      delete data.classes[id]; persist();
      return sendJSON(res, 200, { ok: true });
    }
  }
  // 新建班级（POST /api/class）：前端给定 campusId
  if (p === "/api/class" && req.method === "POST") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    readBody(req).then((o) => {
      const name = (o.name || "").trim(); const campusId = o.campusId;
      if (!name) return sendJSON(res, 400, { error: "班级名必填" });
      if (!canSeeClass(s, campusId)) return sendJSON(res, 403, { error: "无权在该校区建班级" });
      const id = newId("cl_"); const cl = { id, name, campusId, teacher: { name: o.teacher || "老师" }, pin: "",
        pets: [], students: [], duties: [], checkins: [], rewards: [], redemptions: [], notices: [], leads: [] };
      data.classes[id] = cl; persist();
      return sendJSON(res, 200, { id, name, campusId });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }

  /* ---------- 家长分享 ---------- */
  if (p === "/api/share" && req.method === "POST") {
    const s = getSession(req, url); if (!s) return sendJSON(res, 401, { error: "未登录" });
    readBody(req).then((o) => {
      const cl = data.classes[o.classId]; if (!cl) return sendJSON(res, 400, { error: "班级不存在" });
      if (!canSeeClass(s, cl.campusId)) return sendJSON(res, 403, { error: "无权访问该班级" });
      const st = cl.students.find((x) => x.id === o.studentId); if (!st) return sendJSON(res, 400, { error: "学员不存在" });
      const token = crypto.randomBytes(16).toString("hex");
      data.shares[token] = { classId: o.classId, studentId: o.studentId, createdAt: fmtNow() }; persist();
      return sendJSON(res, 200, { shareToken: token });
    }).catch((e) => sendJSON(res, 400, { error: e.message }));
    return;
  }
  m = p.match(/^\/api\/share\/([\w]+)$/);
  if (m && req.method === "GET") {
    const sh = data.shares[m[1]]; if (!sh) return sendJSON(res, 404, { error: "分享链接无效" });
    const cl = data.classes[sh.classId]; const st = cl && cl.students.find((x) => x.id === sh.studentId);
    if (!cl || !st) return sendJSON(res, 404, { error: "数据不存在" });
    const usedTotal = Number(st.usedTotal) || 0, pkgTotal = Number(st.pkgTotal) || 0;
    const recent = (cl.checkins || []).filter((c) => c.studentId === st.id).slice(-8).reverse();
    const petCare = {};
    (cl.checkins || []).filter((c) => c.studentId === st.id).forEach((c) => { const pet = cl.pets.find((p) => p.id === c.petId); if (pet) petCare[pet.name] = (petCare[pet.name] || 0) + 1; });
    return sendJSON(res, 200, { className: cl.name, student: {
      name: st.name, emoji: st.emoji || "🧒", parentName: st.parentName || "", points: st.points || 0,
      type: st.type || "", pkgTotal, usedTotal, remain: Math.max(0, pkgTotal - usedTotal),
      expireDate: st.expireDate || "", recentCheckins: recent, petCare } });
  }

  if (p === "/api/ping") return sendJSON(res, 200, { ok: true });
  serveStatic(req, res);
});

function fmtNow() { const d = new Date(); const p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; }

server.listen(PORT, "0.0.0.0", () => {
  console.log(`✅ 萌宠课堂机构服务器已启动： http://0.0.0.0:${PORT}`);
  console.log(`   局域网内其他设备可用 http://<本机IP>:${PORT} 访问（登录账号后多设备同步）`);
  console.log(`   已注册机构/用户数：${Object.keys(data.users).length}`);
});
