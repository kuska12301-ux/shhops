import { createServer } from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import { randomUUID, randomBytes, scrypt as scryptCb, timingSafeEqual, createHmac } from 'node:crypto';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const scrypt = promisify(scryptCb);
const root = resolve(fileURLToPath(new URL('.', import.meta.url)));
const dataDir = resolve(process.env.DSP_DATA_DIR || process.env.DATA_DIR || resolve(root, 'data'));
const databasePath = resolve(dataDir, 'local-db.json');
const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.png': 'image/png' };
const sessions = new Map();
const rate = new Map();
const categories = ['Товары', 'Услуги', 'Недвижимость', 'Транспорт', 'Работа', 'Другое'];
const sample = [
  { id: 'demo-airpods', title: 'AirPods Pro 2', description: 'Наушники в отличном состоянии, полный комплект.', price: 24999, category: 'Товары', type: 'Товар', city: 'Москва', image: 'https://images.unsplash.com/photo-1603351154351-5e2d0600bb77?auto=format&fit=crop&w=760&q=85', sellerName: 'TechMaster', sellerId: 'demo-tech', views: 128, createdAt: '2026-11-25T09:20:00.000Z', demo: true },
  { id: 'demo-pc', title: 'Игровой ПК · RTX 4060', description: 'Сборка для игр и работы. Можно проверить при встрече.', price: 69900, category: 'Товары', type: 'Товар', city: 'Казань', image: 'https://images.unsplash.com/photo-1587202372775-e229f172b9d7?auto=format&fit=crop&w=760&q=85', sellerName: 'GameShop', sellerId: 'demo-game', views: 86, createdAt: '2026-11-24T16:40:00.000Z', demo: true },
  { id: 'demo-flat', title: 'Сдам квартиру · центр', description: 'Светлая квартира рядом с метро. Детали при знакомстве.', price: 45000, category: 'Недвижимость', type: 'Услуга', city: 'Санкт-Петербург', image: 'https://images.unsplash.com/photo-1600210492486-724fe5c67fb0?auto=format&fit=crop&w=760&q=85', sellerName: 'Артём House', sellerId: 'demo-home', views: 213, createdAt: '2026-11-23T12:00:00.000Z', demo: true },
  { id: 'demo-mac', title: 'MacBook Air M2 · 2022', description: 'Бережно использовался для учёбы. Возможна встреча.', price: 89900, category: 'Товары', type: 'Товар', city: 'Москва', image: 'https://images.unsplash.com/photo-1517336714731-489689fd1ca8?auto=format&fit=crop&w=760&q=85', sellerName: 'DesignPro', sellerId: 'demo-design', views: 64, createdAt: '2026-11-26T07:50:00.000Z', demo: true }
];
await mkdir(dataDir, { recursive: true });
try {
  const config = await readFile(resolve(root, '.env'), 'utf8');
  for (const line of config.split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (match && !process.env[match[1]]) process.env[match[1]] = match[2];
  }
} catch {}
let db;
try { db = JSON.parse(await readFile(databasePath, 'utf8')); }
catch { db = { users: [], listings: sample, messages: [] }; await saveDb(); }
db.audit ||= [];
db.messages ||= [];
async function saveDb() { await writeFile(databasePath, JSON.stringify(db, null, 2), { mode: 0o600 }); }
function send(res, status, value, headers = {}) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers }); res.end(JSON.stringify(value)); }
async function body(req) {
  let raw = ''; for await (const chunk of req) { raw += chunk; if (raw.length > 5_500_000) throw new Error('Слишком большой запрос'); }
  try { return JSON.parse(raw || '{}'); } catch { throw new Error('Проверьте заполненные поля'); }
}
function sessionUser(req) { const sid = req.headers.cookie?.match(/(?:^|;\s*)dsp_session=([\w-]+)/)?.[1]; return sid ? db.users.find(user => sessions.get(sid) === user.id) : undefined; }
function publicUser(user) { return user && { id: user.id, name: user.name, createdAt: user.createdAt, role: user.role || 'user', photoUrl: user.photoUrl || '', authProvider: user.telegramId ? 'telegram' : 'local' }; }
function verifyTelegramInitData(initData, token) {
  if (typeof initData !== 'string' || initData.length > 8192 || !token) return null;
  const params = new URLSearchParams(initData); const hash = params.get('hash'); const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);
  if (!hash || !Number.isSafeInteger(authDate) || now - authDate > 86400 || authDate > now + 60) return null;
  params.delete('hash'); params.delete('signature');
  const check = [...params.entries()].sort(([a],[b]) => a.localeCompare(b)).map(([k,v]) => `${k}=${v}`).join('\n');
  const secret = createHmac('sha256', 'WebAppData').update(token).digest(); const expected = createHmac('sha256', secret).update(check).digest();
  let supplied; try { supplied = Buffer.from(hash, 'hex'); } catch { return null; }
  if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return null;
  try { const tgUser = JSON.parse(params.get('user') || 'null'); return tgUser && Number.isSafeInteger(tgUser.id) ? tgUser : null; } catch { return null; }
}
function safeListing(listing) { const { ...result } = listing; return result; }
function limited(req, bucket, max, windowMs) {
  const key = `${bucket}:${req.socket.remoteAddress || 'local'}`; const now = Date.now(); const seen = (rate.get(key) || []).filter(time => now - time < windowMs);
  if (seen.length >= max) return true; seen.push(now); rate.set(key, seen); return false;
}
function clean(value, max) { return typeof value === 'string' ? value.trim().slice(0, max) : ''; }
function validImage(image) { return typeof image === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(image) && image.length < 3_800_000; }
function cookie(sid, age) { const secure = process.env.DOMAIN ? '; Secure' : ''; return `dsp_session=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${secure}`; }
function isAdmin(user) { return user?.role === 'admin'; }
function audit(actor, action, targetId, note = '') { db.audit.push({ id: randomUUID(), actorId: actor.id, actorName: actor.name, action, targetId, note, createdAt: new Date().toISOString() }); }

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      const user = sessionUser(req);
      if (req.method === 'GET' && url.pathname === '/api/listings') {
        const category = url.searchParams.get('category'); const search = (url.searchParams.get('q') || '').toLowerCase();
        let listings = db.listings.filter(item => item.demo || item.status === 'active');
        if (category && category !== 'Все') listings = listings.filter(item => item.category === category);
        if (search) listings = listings.filter(item => `${item.title} ${item.description} ${item.category} ${item.city}`.toLowerCase().includes(search));
        return send(res, 200, { listings: listings.map(safeListing), categories, total: db.listings.filter(item => item.demo || item.status === 'active').length, users: db.users.length });
      }
      if (req.method === 'GET' && url.pathname === '/api/session') {
        const setupAvailable = Boolean(process.env.DSP_ADMIN_NAME && process.env.DSP_ADMIN_SETUP_KEY && !db.users.some(item => isAdmin(item)));
        const canBootstrapAdmin = Boolean(setupAvailable && user && user.name.toLowerCase() === process.env.DSP_ADMIN_NAME.toLowerCase());
        return send(res, 200, { user: publicUser(user), canBootstrapAdmin });
      }
      if (req.method === 'POST' && url.pathname === '/api/auth/telegram') {
        const token = process.env.TELEGRAM_BOT_TOKEN || ''; if (!token) return send(res, 503, { error: 'Вход через Telegram включится после добавления токена бота в .env.' });
        const data = await body(req); const tgUser = verifyTelegramInitData(data.initData, token);
        if (!tgUser) return send(res, 401, { error: 'Не удалось проверить вход Telegram. Откройте приложение из бота и попробуйте ещё раз.' });
        const telegramId = String(tgUser.id); let account = db.users.find(item => item.telegramId === telegramId);
        let safePhoto = ''; try { const photo = new URL(tgUser.photo_url); if (photo.protocol === 'https:' && photo.hostname === 't.me') safePhoto = photo.href.slice(0, 1000); } catch {}
        const tgName = clean([tgUser.first_name, tgUser.last_name].filter(Boolean).join(' ') || tgUser.username || `Участник ${telegramId.slice(-4)}`, 28);
        if (!account) { account = { id: randomUUID(), name: tgName, telegramId, photoUrl: safePhoto, role: 'user', createdAt: new Date().toISOString() }; db.users.push(account); }
        else { account.name = tgName; account.photoUrl = safePhoto || account.photoUrl || ''; }
        await saveDb(); const sid = randomUUID(); sessions.set(sid, account.id); return send(res, 200, { user: publicUser(account) }, { 'Set-Cookie': cookie(sid, 60 * 60 * 24 * 14) });
      }
      if (req.method === 'POST' && url.pathname === '/api/admin/bootstrap') {
        if (!user) return send(res, 401, { error: 'Сначала войдите под аккаунтом администратора.' });
        const expectedName = process.env.DSP_ADMIN_NAME || ''; const expectedKey = process.env.DSP_ADMIN_SETUP_KEY || '';
        if (!expectedName || !expectedKey) return send(res, 503, { error: 'Первичный доступ администратора не настроен на сервере.' });
        if (db.users.some(item => isAdmin(item))) return send(res, 409, { error: 'Администратор уже настроен.' });
        if (user.name.toLowerCase() !== expectedName.toLowerCase()) return send(res, 403, { error: 'Этот аккаунт не указан для первичной настройки администратора.' });
        const data = await body(req); const supplied = Buffer.from(String(data.key || '')); const expected = Buffer.from(expectedKey);
        if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return send(res, 403, { error: 'Ключ настройки не подходит.' });
        user.role = 'admin'; audit(user, 'admin.bootstrap', user.id, 'Первичная серверная настройка администратора'); await saveDb();
        return send(res, 200, { user: publicUser(user) });
      }
      if (req.method === 'GET' && url.pathname === '/api/my/listings') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        return send(res, 200, { listings: db.listings.filter(item => item.sellerId === user.id).map(safeListing) });
      }
      if (req.method === 'GET' && url.pathname === '/api/admin/pending') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        return send(res, 200, { listings: db.listings.filter(item => item.status === 'pending').map(safeListing), stats: { users: db.users.length, published: db.listings.filter(item => item.status === 'active').length, pending: db.listings.filter(item => item.status === 'pending').length, rejected: db.listings.filter(item => item.status === 'rejected').length } });
      }
      if (req.method === 'GET' && url.pathname === '/api/admin/audit') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        return send(res, 200, { entries: db.audit.slice(-100).reverse() });
      }
      if (req.method === 'GET' && url.pathname === '/api/admin/promos') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        return send(res, 200, { promos: db.promos || [] });
      }
      if (req.method === 'POST' && url.pathname === '/api/admin/promos') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        const data = await body(req); const code = clean(data.code, 24).toUpperCase().replace(/\s+/g, ''); const amount = Number(data.amount); const maxActivations = Number(data.maxActivations);
        if (!/^[A-Z0-9_-]{4,24}$/.test(code) || !Number.isFinite(amount) || amount < 1 || amount > 1000 || !Number.isInteger(maxActivations) || maxActivations < 1 || maxActivations > 10000) return send(res, 400, { error: 'Укажите код, сумму от $1 до $1000 и лимит от 1 до 10 000 активаций.' });
        db.promos ||= []; if (db.promos.some(item => item.code === code)) return send(res, 409, { error: 'Такой промокод уже есть.' });
        const promo = { id: randomUUID(), code, amount: Math.round(amount * 100) / 100, maxActivations, activations: 0, active: true, createdBy: user.id, createdAt: new Date().toISOString() };
        db.promos.unshift(promo); audit(user, 'promo.create', promo.id, `${code} · $${promo.amount} · ${maxActivations} активаций`); await saveDb(); return send(res, 201, { promo });
      }
      const promoMatch = url.pathname.match(/^\/api\/admin\/promos\/([\w-]+)$/);
      if (promoMatch && req.method === 'PATCH') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        const promo = (db.promos || []).find(item => item.id === promoMatch[1]); if (!promo) return send(res, 404, { error: 'Промокод не найден.' });
        promo.active = false; audit(user, 'promo.disable', promo.id, promo.code); await saveDb(); return send(res, 200, { promo });
      }
      if (req.method === 'GET' && url.pathname === '/api/my/promos') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        return send(res, 200, { redemptions: (db.promoRedemptions || []).filter(item => item.userId === user.id) });
      }
      if (req.method === 'POST' && url.pathname === '/api/my/promos') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        if (limited(req, `promo:${user.id}`, 8, 60_000)) return send(res, 429, { error: 'Подождите немного перед следующей попыткой.' });
        const data = await body(req); const code = clean(data.code, 24).toUpperCase().replace(/\s+/g, ''); const promo = (db.promos || []).find(item => item.code === code);
        if (!promo || !promo.active) return send(res, 404, { error: 'Промокод не найден или отключён.' });
        db.promoRedemptions ||= []; if (db.promoRedemptions.some(item => item.promoId === promo.id && item.userId === user.id)) return send(res, 409, { error: 'Вы уже активировали этот код.' });
        if (promo.activations >= promo.maxActivations) return send(res, 409, { error: 'Лимит активаций этого промокода исчерпан.' });
        const redemption = { id: randomUUID(), promoId: promo.id, userId: user.id, code: promo.code, amount: promo.amount, activatedAt: new Date().toISOString() }; db.promoRedemptions.push(redemption); promo.activations++;
        audit(user, 'promo.redeem', promo.id, `${promo.code} · $${promo.amount}`); await saveDb(); return send(res, 201, { redemption });
      }
      const moderationMatch = url.pathname.match(/^\/api\/admin\/listings\/([\w-]+)$/);
      if (moderationMatch && req.method === 'PATCH') {
        if (!isAdmin(user)) return send(res, 403, { error: 'Доступ только для администратора.' });
        const data = await body(req); const item = db.listings.find(listing => listing.id === moderationMatch[1]);
        if (!item || item.demo) return send(res, 404, { error: 'Объявление не найдено.' });
        if (!['active', 'rejected', 'pending'].includes(data.status)) return send(res, 400, { error: 'Недопустимый статус.' });
        const previous = item.status; item.status = data.status; audit(user, `listing.${data.status}`, item.id, `${previous || 'unknown'} → ${item.status}`); await saveDb();
        return send(res, 200, { listing: safeListing(item) });
      }
      if (req.method === 'POST' && ['/api/auth/register', '/api/auth/login'].includes(url.pathname)) {
        if (limited(req, 'auth', 8, 60_000)) return send(res, 429, { error: 'Слишком много попыток. Подождите минуту.' });
        const data = await body(req); const name = clean(data.name, 28); const password = typeof data.password === 'string' ? data.password : '';
        if (url.pathname.endsWith('register')) {
          if (name.length < 2 || password.length < 8 || password.length > 128) return send(res, 400, { error: 'Укажите имя (от 2 символов) и пароль не короче 8 символов.' });
          if (db.users.some(item => item.name.toLowerCase() === name.toLowerCase())) return send(res, 409, { error: 'Это имя уже занято. Попробуйте другое.' });
          const salt = randomBytes(16).toString('hex'); const hash = (await scrypt(password, salt, 64)).toString('hex');
          const created = { id: randomUUID(), name, salt, hash, role: 'user', createdAt: new Date().toISOString() }; db.users.push(created); await saveDb();
          const sid = randomUUID(); sessions.set(sid, created.id); return send(res, 201, { user: publicUser(created) }, { 'Set-Cookie': cookie(sid, 60 * 60 * 24 * 14) });
        }
        const found = db.users.find(item => item.name.toLowerCase() === name.toLowerCase());
        if (!found) return send(res, 401, { error: 'Не удалось войти. Проверьте имя и пароль.' });
        const supplied = await scrypt(password, found.salt, 64); const expected = Buffer.from(found.hash, 'hex');
        if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) return send(res, 401, { error: 'Не удалось войти. Проверьте имя и пароль.' });
        const sid = randomUUID(); sessions.set(sid, found.id); return send(res, 200, { user: publicUser(found) }, { 'Set-Cookie': cookie(sid, 60 * 60 * 24 * 14) });
      }
      if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
        const sid = req.headers.cookie?.match(/(?:^|;\s*)dsp_session=([\w-]+)/)?.[1]; if (sid) sessions.delete(sid);
        return send(res, 200, { ok: true }, { 'Set-Cookie': cookie('', 0) });
      }
      if (req.method === 'POST' && url.pathname === '/api/listings') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        if (limited(req, `post:${user.id}`, 4, 60 * 60_000)) return send(res, 429, { error: 'Можно опубликовать не больше четырёх объявлений в час.' });
        const data = await body(req); const title = clean(data.title, 90); const description = clean(data.description, 1600); const category = clean(data.category, 30); const city = clean(data.city, 50); const price = Number(data.price); const image = data.image || '';
        if (title.length < 4 || description.length < 8 || !categories.includes(category) || !Number.isFinite(price) || price < 0 || price > 1_000_000_000) return send(res, 400, { error: 'Проверьте название, описание, категорию и цену.' });
        if (image && !validImage(image)) return send(res, 400, { error: 'Поддерживаются JPG, PNG и WebP до 2.8 МБ.' });
        const listing = { id: randomUUID(), title, description, category, city, price: Math.round(price), image, type: data.type === 'Услуга' ? 'Услуга' : 'Товар', sellerName: user.name, sellerId: user.id, views: 0, createdAt: new Date().toISOString(), status: 'pending' };
        db.listings.unshift(listing); await saveDb(); return send(res, 201, { listing });
      }
      const itemMatch = url.pathname.match(/^\/api\/listings\/([\w-]+)$/);
      if (itemMatch && req.method === 'PATCH') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        const listing = db.listings.find(item => item.id === itemMatch[1]); if (!listing || listing.sellerId !== user.id) return send(res, 404, { error: 'Объявление не найдено.' });
        const data = await body(req); const title = clean(data.title, 90); const description = clean(data.description, 1600); const category = clean(data.category, 30); const price = Number(data.price);
        if (title.length < 4 || description.length < 8 || !categories.includes(category) || !Number.isFinite(price) || price < 0 || price > 1_000_000_000 || (data.image && !validImage(data.image))) return send(res, 400, { error: 'Проверьте поля объявления и изображение.' });
        Object.assign(listing, { title, description, category, city: clean(data.city, 50), price: Math.round(price), image: data.image || '', type: data.type === 'Услуга' ? 'Услуга' : 'Товар', status: 'pending' }); await saveDb(); return send(res, 200, { listing });
      }
      if (itemMatch && req.method === 'DELETE') {
        if (!user) return send(res, 401, { error: 'Сначала войдите в аккаунт.' });
        const index = db.listings.findIndex(item => item.id === itemMatch[1] && item.sellerId === user.id); if (index < 0) return send(res, 404, { error: 'Объявление не найдено.' });
        db.listings.splice(index, 1); await saveDb(); return send(res, 200, { ok: true });
      }
      if (req.method === 'GET' && url.pathname === '/api/chats') {
        if (!user) return send(res, 401, { error: 'Войдите в аккаунт, чтобы открыть сообщения.' });
        const relevant = db.messages.filter(message => message.fromId === user.id || message.toId === user.id);
        const partnerIds = new Set(relevant.map(message => message.fromId === user.id ? message.toId : message.fromId));
        return send(res, 200, { chats: [...partnerIds].map(partnerId => { const last = relevant.filter(message => message.fromId === partnerId || message.toId === partnerId).at(-1); const partner = db.users.find(item => item.id === partnerId); return { id: partnerId, name: partner?.name || 'Участник DSP', lastMessage: last?.text || '', time: last?.createdAt }; }).sort((a,b) => (b.time || '').localeCompare(a.time || '')) });
      }
      const chatMatch = url.pathname.match(/^\/api\/chats\/([\w-]+)$/);
      if (chatMatch && req.method === 'GET') {
        if (!user) return send(res, 401, { error: 'Войдите в аккаунт, чтобы открыть сообщения.' });
        const messages = db.messages.filter(message => (message.fromId === user.id && message.toId === chatMatch[1]) || (message.fromId === chatMatch[1] && message.toId === user.id));
        return send(res, 200, { messages });
      }
      if (chatMatch && req.method === 'POST') {
        if (!user) return send(res, 401, { error: 'Войдите в аккаунт, чтобы написать продавцу.' });
        if (limited(req, `message:${user.id}`, 30, 60_000)) return send(res, 429, { error: 'Подождите немного перед отправкой следующего сообщения.' });
        const to = db.users.find(item => item.id === chatMatch[1]); if (!to || to.id === user.id) return send(res, 404, { error: 'Собеседник не найден.' });
        const data = await body(req); const text = clean(data.text, 1500); if (text.length < 1) return send(res, 400, { error: 'Напишите сообщение.' });
        const message = { id: randomUUID(), fromId: user.id, toId: to.id, text, createdAt: new Date().toISOString() }; db.messages.push(message); await saveDb(); return send(res, 201, { message });
      }
      return send(res, 404, { error: 'Не найдено.' });
    }
    const pathname = decodeURIComponent(url.pathname); const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
    if (!['index.html', 'styles.css', 'app.js', 'assets/mascot.png'].includes(relative)) return res.writeHead(404).end('Not found');
    const file = resolve(root, relative);
    if (file !== root && !file.startsWith(root + sep)) return res.writeHead(403).end('Forbidden');
    try { const content = await readFile(file); res.writeHead(200, { 'Content-Type': mime[extname(file)] ?? 'application/octet-stream', 'Cache-Control': 'no-store' }); res.end(content); }
    catch { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }).end('Not found'); }
  } catch (error) { if (!res.headersSent) send(res, 500, { error: 'Не получилось сохранить данные. Попробуйте ещё раз.' }); else res.end(); console.error(error); }
});

const port = Number(process.env.PORT || 8000);
const host = process.env.HOST || '127.0.0.1';
server.listen(port, host, () => console.log(`DSP is running at http://${host}:${port}`));
