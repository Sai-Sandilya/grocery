import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import morgan from 'morgan';
import Database from 'better-sqlite3';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import Joi from 'joi';
import { v4 as uuidv4 } from 'uuid';

const app = express();
const PORT = process.env.PORT || 8080;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const FRONTEND_ORIGINS = (process.env.FRONTEND_ORIGINS || process.env.FRONTEND_ORIGIN || '*')
  .split(',')
  .map(v => v.trim())
  .filter(v => v.length > 0);

// Database
const db = new Database('grocercy.db');
db.pragma('journal_mode = WAL');

// Create tables
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sku TEXT UNIQUE,
  name TEXT NOT NULL,
  description TEXT,
  price_cents INTEGER NOT NULL,
  mrp_cents INTEGER,
  image_url TEXT,
  in_stock INTEGER NOT NULL DEFAULT 1,
  stock_qty INTEGER NOT NULL DEFAULT 100,
  category TEXT,
  discount_percent INTEGER DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  status TEXT NOT NULL,
  timeline_json TEXT,
  total_cents INTEGER NOT NULL,
  shipping_cents INTEGER NOT NULL,
  tax_cents INTEGER NOT NULL,
  platform_fee_cents INTEGER NOT NULL,
  address_json TEXT NOT NULL,
  delivery_json TEXT NOT NULL,
  payment_method TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id TEXT NOT NULL,
  product_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  price_cents INTEGER NOT NULL,
  quantity INTEGER NOT NULL,
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (product_id) REFERENCES products(id)
);

CREATE TABLE IF NOT EXISTS tracking_locations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id TEXT NOT NULL,
  lat REAL NOT NULL,
  lng REAL NOT NULL,
  timestamp TEXT NOT NULL
);
`);

// Ensure 'status' column exists on users table for older DBs
try {
  const cols = db.prepare("PRAGMA table_info('users')").all();
  const hasStatus = cols.some(c => c.name === 'status');
  if (!hasStatus) {
    db.exec("ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'");
  }
} catch {}

// Ensure timeline_json exists on orders for older DBs
try {
  const cols = db.prepare("PRAGMA table_info('orders')").all();
  const hasTimeline = cols.some(c => c.name === 'timeline_json');
  if (!hasTimeline) {
    db.exec("ALTER TABLE orders ADD COLUMN timeline_json TEXT");
  }
} catch {}

// Seed sample products if empty
const productCount = db.prepare('SELECT COUNT(*) as c FROM products').get().c;
if (productCount === 0) {
  const insert = db.prepare(`INSERT INTO products (sku, name, description, price_cents, mrp_cents, image_url, in_stock, stock_qty, category, discount_percent, created_at)
    VALUES (@sku, @name, @description, @price_cents, @mrp_cents, @image_url, @in_stock, @stock_qty, @category, @discount_percent, @created_at)`);
  const now = new Date().toISOString();
  const samples = [
    { sku: 'MASALA-001', name: 'Turmeric Powder', description: 'Pure turmeric', price_cents: 4999, mrp_cents: 5999, image_url: '', in_stock: 1, stock_qty: 500, category: 'Spices', discount_percent: 10, created_at: now },
    { sku: 'MASALA-002', name: 'Red Chilli Powder', description: 'Kashmiri', price_cents: 3999, mrp_cents: 4999, image_url: '', in_stock: 1, stock_qty: 400, category: 'Spices', discount_percent: 15, created_at: now },
  ];
  const tx = db.transaction((rows) => { rows.forEach(r => insert.run(r)); });
  tx(samples);
}

// Middleware
app.use(helmet());
app.use(morgan('dev'));
app.use(express.json());
app.use(cookieParser());
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    if (FRONTEND_ORIGINS.includes('*')) return cb(null, true);
    if (FRONTEND_ORIGINS.includes(origin)) return cb(null, true);
    return cb(new Error('Not allowed by CORS'));
  },
  credentials: true
}));

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 500 });
app.use(limiter);

// Auth helpers
function generateToken(user) {
  return jwt.sign({ uid: user.id, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
}

function authRequired(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function adminRequired(req, res, next) {
  if (!ADMIN_TOKEN) return res.status(500).json({ error: 'Admin not configured' });
  const header = req.headers['x-admin-token'];
  if (header && header === ADMIN_TOKEN) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

// Seller guard built on top of authRequired
function sellerRequired(req, res, next) {
  authRequired(req, res, () => {
    const user = db.prepare('SELECT id, role, status FROM users WHERE id = ?').get(req.user.uid);
    if (!user || user.role !== 'business') return res.status(403).json({ error: 'Seller only' });
    if (user.status !== 'active') return res.status(403).json({ error: 'Seller account pending approval' });
    next();
  });
}

// Schemas
const registerSchema = Joi.object({
  name: Joi.string().min(2).max(100).required(),
  email: Joi.string().email().required(),
  phone: Joi.string().min(7).max(20).allow(''),
  password: Joi.string().min(6).max(128).required()
});

const loginSchema = Joi.object({
  email: Joi.string().email().required(),
  password: Joi.string().min(6).max(128).required()
});

const addressSchema = Joi.object({
  fullName: Joi.string().required(),
  phone: Joi.string().required(),
  address: Joi.string().required(),
  landmark: Joi.string().allow('')
});

// Product validation for seller endpoints
const productSchema = Joi.object({
  name: Joi.string().min(2).max(200).required(),
  description: Joi.string().allow(''),
  price_cents: Joi.number().integer().min(0).required(),
  mrp_cents: Joi.number().integer().min(0).allow(null),
  image_url: Joi.string().uri().allow(''),
  stock_qty: Joi.number().integer().min(0).default(0),
  category: Joi.string().allow(''),
  discount_percent: Joi.number().integer().min(0).max(90).default(0),
  unit_label: Joi.string().max(50).allow('')
});

// Routes
app.get('/', (req, res) => res.send('Grocercy API is running. Try GET /api/health'));
app.get('/api/health', (req, res) => res.json({ ok: true }));

app.post('/api/auth/register', (req, res) => {
  const { error, value } = registerSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const { name, email, phone, password } = value;
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) return res.status(409).json({ error: 'Email already registered' });
  const password_hash = bcrypt.hashSync(password, 10);
  const result = db.prepare('INSERT INTO users (name, email, phone, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .run(name, email, phone, password_hash, 'customer', new Date().toISOString());
  const user = db.prepare('SELECT id, name, email, phone, role FROM users WHERE id = ?').get(result.lastInsertRowid);
  const token = generateToken(user);
  return res.status(201).json({ user, token });
});

app.post('/api/auth/login', (req, res) => {
  const { error, value } = loginSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const { email, password } = value;
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  if (user.role === 'business' && user.status !== 'active') {
    return res.status(403).json({ error: 'Seller account pending approval' });
  }
  const token = generateToken(user);
  return res.json({ user: { id: user.id, name: user.name, email: user.email, phone: user.phone, role: user.role }, token });
});

// Seller specific endpoints
const sellerRegisterSchema = Joi.object({
  name: Joi.string().min(2).max(120).required(),
  email: Joi.string().email().required(),
  phone: Joi.string().min(7).max(20).required(),
  address: Joi.string().min(5).max(500).required(),
  password: Joi.string().min(6).max(128).required()
});

app.post('/api/seller/register', (req, res) => {
  const { error, value } = sellerRegisterSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const { name, email, phone, address, password } = value;
  const exists = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (exists) return res.status(409).json({ error: 'Email already registered' });
  const password_hash = bcrypt.hashSync(password, 10);
  db.prepare('INSERT INTO users (name, email, phone, password_hash, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(name, email, phone, password_hash, 'business', 'pending', new Date().toISOString());
  return res.status(201).json({ message: 'Seller registration submitted. Your account is pending approval.' });
});

app.post('/api/seller/login', (req, res) => {
  const { error, value } = loginSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const { email, password } = value;
  const user = db.prepare('SELECT * FROM users WHERE email = ? AND role = ?').get(email, 'business');
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = bcrypt.compareSync(password, user.password_hash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  if (user.status !== 'active') return res.status(403).json({ error: 'Seller account pending approval' });
  const token = generateToken(user);
  return res.json({ user: { id: user.id, name: user.name, email: user.email, phone: user.phone, role: user.role }, token });
});

// Admin endpoints
app.get('/api/admin/sellers', adminRequired, (req, res) => {
  const status = (req.query.status || 'pending').toString();
  const rows = db.prepare('SELECT id, name, email, phone, role, status, created_at FROM users WHERE role = ? AND status = ? ORDER BY created_at DESC').all('business', status);
  return res.json({ sellers: rows });
});

app.post('/api/admin/sellers/:id/approve', adminRequired, (req, res) => {
  const info = db.prepare('UPDATE users SET status = ? WHERE id = ? AND role = ?').run('active', req.params.id, 'business');
  if (info.changes === 0) return res.status(404).json({ error: 'Seller not found' });
  return res.json({ ok: true });
});

// Ensure products table has seller_id for ownership
try {
  const cols = db.prepare("PRAGMA table_info('products')").all();
  const hasSellerId = cols.some(c => c.name === 'seller_id');
  if (!hasSellerId) {
    db.exec('ALTER TABLE products ADD COLUMN seller_id INTEGER');
  }
  const hasUnitLabel = cols.some(c => c.name === 'unit_label');
  if (!hasUnitLabel) {
    db.exec("ALTER TABLE products ADD COLUMN unit_label TEXT");
  }
} catch {}

// Seller APIs
app.get('/api/seller/me', sellerRequired, (req, res) => {
  const user = db.prepare('SELECT id, name, email, phone, role, status FROM users WHERE id = ?').get(req.user.uid);
  res.json({ user });
});

app.get('/api/seller/products', sellerRequired, (req, res) => {
  const rows = db.prepare('SELECT * FROM products WHERE seller_id = ? ORDER BY id DESC').all(req.user.uid);
  res.json({ products: rows });
});

app.post('/api/seller/products', sellerRequired, (req, res) => {
  const { error, value } = productSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const now = new Date().toISOString();
  const sku = `SELL-${req.user.uid}-${Math.floor(Math.random()*1e6)}`;
  db.prepare(`INSERT INTO products (seller_id, sku, name, description, price_cents, mrp_cents, image_url, in_stock, stock_qty, category, discount_percent, unit_label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(req.user.uid, sku, value.name, value.description || '', value.price_cents, value.mrp_cents || null, value.image_url || '', value.stock_qty > 0 ? 1 : 0, value.stock_qty || 0, value.category || '', value.discount_percent || 0, value.unit_label || '', now);
  res.status(201).json({ ok: true });
});

app.put('/api/seller/products/:id', sellerRequired, (req, res) => {
  const { error, value } = productSchema.validate(req.body);
  if (error) return res.status(400).json({ error: error.message });
  const info = db.prepare(`UPDATE products SET name=?, description=?, price_cents=?, mrp_cents=?, image_url=?, in_stock=?, stock_qty=?, category=?, discount_percent=?, unit_label=? WHERE id=? AND seller_id=?`)
    .run(value.name, value.description || '', value.price_cents, value.mrp_cents || null, value.image_url || '', value.stock_qty > 0 ? 1 : 0, value.stock_qty || 0, value.category || '', value.discount_percent || 0, value.unit_label || '', req.params.id, req.user.uid);
  if (info.changes === 0) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: true });
});

app.delete('/api/seller/products/:id', sellerRequired, (req, res) => {
  const info = db.prepare('DELETE FROM products WHERE id = ? AND seller_id = ?').run(req.params.id, req.user.uid);
  if (info.changes === 0) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: true });
});

app.get('/api/seller/orders', sellerRequired, (req, res) => {
  const items = db.prepare(`
    SELECT oi.order_id, oi.product_id, oi.name, oi.price_cents, oi.quantity
    FROM order_items oi
    JOIN products p ON p.id = oi.product_id
    WHERE p.seller_id = ?
    ORDER BY oi.order_id DESC
  `).all(req.user.uid);
  const ordersMap = new Map();
  for (const it of items) {
    if (!ordersMap.has(it.order_id)) ordersMap.set(it.order_id, []);
    ordersMap.get(it.order_id).push(it);
  }
  const result = [];
  for (const [orderId, its] of ordersMap.entries()) {
    const order = db.prepare('SELECT id, status, created_at FROM orders WHERE id = ?').get(orderId);
    if (!order) continue;
    const subtotal_cents = its.reduce((s, i) => s + i.price_cents * i.quantity, 0);
    result.push({ id: order.id, status: order.status, created_at: order.created_at, items: its, subtotal_cents });
  }
  res.json({ orders: result });
});

// Products
app.get('/api/products', (req, res) => {
  const rows = db.prepare('SELECT id, sku, name, description, price_cents, mrp_cents, image_url, in_stock, stock_qty, category, discount_percent, unit_label FROM products ORDER BY id DESC').all();
  res.json({ products: rows });
});

// Orders
app.post('/api/orders', authRequired, (req, res) => {
  const { items, address, deliveryOptions, paymentMethod } = req.body;
  const { error } = addressSchema.validate(address || {});
  if (error) return res.status(400).json({ error: error.message });
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'Items required' });
  if (!paymentMethod) return res.status(400).json({ error: 'Payment method required' });

  // Validate products and stock
  let subtotal = 0;
  const productIds = items.map(i => i.id);
  const stmt = db.prepare('SELECT id, name, price_cents, stock_qty, in_stock FROM products WHERE id = ?');
  const orderItems = [];
  for (const { id, quantity } of items) {
    const p = stmt.get(id);
    if (!p || !p.in_stock) return res.status(400).json({ error: `Product ${id} unavailable` });
    if (p.stock_qty < quantity) return res.status(400).json({ error: `Insufficient stock for product ${id}` });
    subtotal += p.price_cents * quantity;
    orderItems.push({ product_id: p.id, name: p.name, price_cents: p.price_cents, quantity });
  }

  const shipping_cents = 4000; // ₹40.00
  const platform_fee_cents = Math.round(subtotal * 0.05);
  const tax_cents = Math.round(subtotal * 0.18);
  const total_cents = subtotal + shipping_cents + platform_fee_cents + tax_cents;

  const orderId = 'FC' + Math.floor(10000 + Math.random() * 90000);
  const now = new Date().toISOString();
  const tx = db.transaction(() => {
    const timeline = JSON.stringify({ placed_at: now });
    db.prepare('INSERT INTO orders (id, user_id, status, timeline_json, total_cents, shipping_cents, tax_cents, platform_fee_cents, address_json, delivery_json, payment_method, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(orderId, req.user.uid, 'pending', timeline, total_cents, shipping_cents, tax_cents, platform_fee_cents, JSON.stringify(address), JSON.stringify(deliveryOptions || {}), paymentMethod, now);
    const insertItem = db.prepare('INSERT INTO order_items (order_id, product_id, name, price_cents, quantity) VALUES (?, ?, ?, ?, ?)');
    for (const it of orderItems) {
      insertItem.run(orderId, it.product_id, it.name, it.price_cents, it.quantity);
      db.prepare('UPDATE products SET stock_qty = stock_qty - ? WHERE id = ?').run(it.quantity, it.product_id);
    }
  });
  try {
    tx();
  } catch (e) {
    return res.status(500).json({ error: 'Failed to place order' });
  }
  res.status(201).json({ orderId, total_cents });
});

app.get('/api/orders', authRequired, (req, res) => {
  const rows = db.prepare('SELECT id, status, total_cents, created_at FROM orders WHERE user_id = ? ORDER BY created_at DESC').all(req.user.uid);
  // Attach items for convenience in client order history
  const getItems = db.prepare('SELECT name, price_cents, quantity FROM order_items WHERE order_id = ?');
  const orders = rows.map(o => ({ ...o, items: getItems.all(o.id) }));
  res.json({ orders });
});

app.get('/api/orders/:id', authRequired, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.user.uid);
  if (!order) return res.status(404).json({ error: 'Not found' });
  const items = db.prepare('SELECT product_id, name, price_cents, quantity FROM order_items WHERE order_id = ?').all(req.params.id);
  res.json({ order, items });
});

// Seller updates order status
app.post('/api/seller/orders/:id/status', sellerRequired, (req, res) => {
  const orderId = req.params.id;
  const { status } = req.body || {};
  const valid = ['processing','out_for_delivery','delivered'];
  if (!valid.includes(status)) return res.status(400).json({ error: 'Invalid status' });
  const ord = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId);
  if (!ord) return res.status(404).json({ error: 'Not found' });
  // Update status and timeline
  let timeline = {};
  try { timeline = JSON.parse(ord.timeline_json || '{}'); } catch {}
  const now = new Date().toISOString();
  if (status === 'processing') timeline.confirmed_at = now;
  if (status === 'out_for_delivery') timeline.out_for_delivery_at = now;
  if (status === 'delivered') timeline.delivered_at = now;
  db.prepare('UPDATE orders SET status = ?, timeline_json = ? WHERE id = ?').run(status, JSON.stringify(timeline), orderId);
  // Seed tracking for out_for_delivery
  if (status === 'out_for_delivery') {
    const exists = db.prepare('SELECT id FROM tracking_locations WHERE order_id = ? LIMIT 1').get(orderId);
    if (!exists) {
      // starting somewhere around New Delhi
      const lat = 28.6139 + (Math.random() - 0.5) * 0.02;
      const lng = 77.2090 + (Math.random() - 0.5) * 0.02;
      db.prepare('INSERT INTO tracking_locations (order_id, lat, lng, timestamp) VALUES (?, ?, ?, ?)')
        .run(orderId, lat, lng, now);
    }
  }
  res.json({ ok: true, status, timeline });
});

// Tracking API for customers
app.get('/api/orders/:id/tracking', authRequired, (req, res) => {
  const ord = db.prepare('SELECT id FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.user.uid);
  if (!ord) return res.status(404).json({ error: 'Not found' });
  const rows = db.prepare('SELECT lat, lng, timestamp FROM tracking_locations WHERE order_id = ? ORDER BY id ASC').all(req.params.id);
  res.json({ points: rows });
});

// Simple simulator that moves orders marked out_for_delivery
setInterval(() => {
  try {
    const outOrders = db.prepare("SELECT id FROM orders WHERE status = 'out_for_delivery'").all();
    const getLast = db.prepare('SELECT lat, lng FROM tracking_locations WHERE order_id = ? ORDER BY id DESC LIMIT 1');
    const insertPt = db.prepare('INSERT INTO tracking_locations (order_id, lat, lng, timestamp) VALUES (?, ?, ?, ?)');
    const now = new Date().toISOString();
    for (const o of outOrders) {
      const last = getLast.get(o.id);
      if (!last) continue; // seeded when status set
      // move slightly toward some arbitrary direction
      const dLat = (Math.random() - 0.3) * 0.003;
      const dLng = (Math.random() - 0.3) * 0.003;
      const lat = last.lat + dLat;
      const lng = last.lng + dLng;
      insertPt.run(o.id, lat, lng, now);
    }
  } catch (e) {
    // ignore simulation errors
  }
}, 60000); // every minute

// Pincode lookup (India)
app.get('/api/pincode/:pin', async (req, res) => {
  const pin = (req.params.pin || '').trim();
  if (!/^\d{6}$/.test(pin)) return res.status(400).json({ error: 'Invalid pincode' });
  try {
    const upstream = await fetch(`https://api.postalpincode.in/pincode/${pin}`);
    const json = await upstream.json();
    const entry = json && json[0];
    if (!entry || entry.Status !== 'Success' || !Array.isArray(entry.PostOffice) || entry.PostOffice.length === 0) {
      return res.status(404).json({ error: 'Pincode not found' });
    }
    const po = entry.PostOffice[0];
    return res.json({
      pincode: pin,
      city: po.District,
      state: po.State,
      region: po.Region,
      circle: po.Circle,
      name: po.Name,
      country: 'India'
    });
  } catch (e) {
    return res.status(502).json({ error: 'Lookup failed' });
  }
});

// Start server
app.listen(PORT, () => {
  console.log(`API listening on http://localhost:${PORT}`);
});


