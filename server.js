require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const http = require('http');
const cors = require('cors');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const { Server } = require('socket.io');
const { Pool } = require('pg');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const { z } = require('zod');

const PORT = Number(process.env.PORT || 3000);
const PROD = process.env.NODE_ENV === 'production';
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error('Set JWT_SECRET to a random value of at least 32 characters.');
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : (PROD ? { rejectUnauthorized: false } : undefined),
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});
const razorpayReady = !!(process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET);
const razorpay = razorpayReady ? new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET }) : null;
const app = express();
app.disable('x-powered-by');
if (PROD) app.set('trust proxy', 1);
const server = http.createServer(app);
const origins = (process.env.FRONTEND_URL || '').split(',').map(x => x.trim()).filter(Boolean);
const corsOptions = {
  origin(origin, cb) {
    if (!origin || origins.includes(origin)) return cb(null, true);
    return cb(new Error('CORS origin not allowed'));
  },
  credentials: true
};
app.use(cors(corsOptions));
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cookieParser());
app.use('/api/razorpay/webhook', express.raw({ type: 'application/json' }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 300, standardHeaders: true, legacyHeaders: false }));
app.use('/api/auth/', rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false }));
const io = new Server(server, { cors: corsOptions });

const cookieOptions = {
  httpOnly: true, secure: PROD, sameSite: PROD ? 'none' : 'lax',
  maxAge: 7 * 24 * 60 * 60 * 1000, path: '/'
};
function makeToken(user) {
  return jwt.sign({ id: user.id, name: user.name, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
}
async function auth(req, res, next) {
  try {
    const token = req.cookies.auction_token || req.headers.authorization?.replace(/^Bearer /, '');
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    const decoded = jwt.verify(token, JWT_SECRET);
    const current = await pool.query('SELECT id,name,email,role,is_suspended FROM users WHERE id=$1', [decoded.id]);
    if (!current.rowCount) return res.status(401).json({ error: 'Account not found' });
    if (current.rows[0].is_suspended) return res.status(403).json({ error: 'Your account has been suspended. Contact support.' });
    req.user = { id: current.rows[0].id, name: current.rows[0].name, email: current.rows[0].email, role: current.rows[0].role };
    next();
  } catch (e) { if (e.name === 'JsonWebTokenError' || e.name === 'TokenExpiredError') return res.status(401).json({ error: 'Invalid or expired session' }); next(e); }
}
function optionalAuth(req, res, next) {
  try {
    const token = req.cookies.auction_token || req.headers.authorization?.replace(/^Bearer /, '');
    req.user = token ? jwt.verify(token, JWT_SECRET) : null;
  } catch { req.user = null; }
  next();
}
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
// Admin authorization is checked against PostgreSQL on every admin request; JWT role claims alone are never trusted.
const adminAuth = [auth, asyncRoute(async (req, res, next) => {
  const r = await pool.query('SELECT role,is_suspended FROM users WHERE id=$1', [req.user.id]);
  if (!r.rowCount || r.rows[0].is_suspended) return res.status(403).json({ error: 'Account is unavailable' });
  if (r.rows[0].role !== 'admin') return res.status(403).json({ error: 'Administrator access required' });
  next();
})];
async function writeAdminAudit(adminId, action, targetType, targetId, details={}) {
  await pool.query('INSERT INTO admin_audit_log(admin_user_id,action,target_type,target_id,details) VALUES($1,$2,$3,$4,$5)', [adminId,action,targetType,String(targetId ?? ''),JSON.stringify(details)]);
}

const moneyToPaise = amount => Math.round(Number(amount) * 100);
const paymentStatusEnabled = () => process.env.PAYMENTS_ENABLED === 'true' && razorpayReady;

async function refreshStatuses() {
  await pool.query(`UPDATE auctions SET status='ended' WHERE status IN ('live','upcoming') AND end_at <= NOW()`);
  await pool.query(`UPDATE auctions SET status='live' WHERE status='upcoming' AND start_at <= NOW() AND end_at > NOW()`);
}
app.get('/api/health', asyncRoute(async (req, res) => {
  await pool.query('SELECT 1');
  res.json({ ok: true, service: 'AUCTION API', database: 'connected', payments: paymentStatusEnabled() ? 'configured' : 'test-setup-required' });
}));

app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const p = z.object({ name:z.string().trim().min(2).max(80), email:z.string().email().max(254), password:z.string().min(8).max(128), phone:z.string().max(30).optional() }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:p.error.issues[0].message });
  const hash = await bcrypt.hash(p.data.password, 12);
  try {
    const q = await pool.query('INSERT INTO users(name,email,password_hash,phone) VALUES($1,$2,$3,$4) RETURNING id,name,email,role', [p.data.name, p.data.email.toLowerCase(), hash, p.data.phone || null]);
    res.cookie('auction_token', makeToken(q.rows[0]), cookieOptions).status(201).json({ user:q.rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error:'Email is already registered' });
    throw e;
  }
}));
app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const p = z.object({ email:z.string().email(), password:z.string().min(1) }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error:'Valid email and password are required' });
  const q = await pool.query('SELECT id,name,email,role,password_hash,is_suspended FROM users WHERE email=$1', [p.data.email.toLowerCase()]);
  const user = q.rows[0];
  if (!user || !(await bcrypt.compare(p.data.password, user.password_hash))) return res.status(401).json({ error:'Invalid email or password' });
  if (user.is_suspended) return res.status(403).json({ error:'Your account has been suspended. Contact support.' });
  const safe = { id:user.id, name:user.name, email:user.email, role:user.role };
  res.cookie('auction_token', makeToken(safe), cookieOptions).json({ user:safe });
}));
app.post('/api/auth/logout', (req,res) => res.clearCookie('auction_token', cookieOptions).json({ ok:true }));
app.get('/api/auth/me', auth, (req,res) => res.json({ user:req.user }));
app.get('/api/profile',auth,asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT id,name,email,phone,city,state,country,address,created_at FROM users WHERE id=$1',[req.user.id]);
  res.json(r.rows[0]||{});
}));
app.patch('/api/profile',auth,asyncRoute(async(req,res)=>{
  const p=z.object({name:z.string().trim().min(2).max(80),phone:z.string().max(30).optional(),city:z.string().max(100).optional(),state:z.string().max(100).optional(),country:z.string().max(100).optional(),address:z.string().max(1000).optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:p.error.issues[0].message});
  const d=p.data;
  const r=await pool.query('UPDATE users SET name=$1,phone=$2,city=$3,state=$4,country=$5,address=$6 WHERE id=$7 RETURNING id,name,email,phone,city,state,country,address,created_at',[d.name,d.phone||null,d.city||null,d.state||null,d.country||'India',d.address||null,req.user.id]);
  res.json({user:r.rows[0]});
}));

app.get('/api/categories', asyncRoute(async(req,res)=>{ const r=await pool.query('SELECT name FROM auction_categories WHERE is_active=TRUE ORDER BY name'); res.json(r.rows.map(x=>x.name)); }));
app.get('/api/auctions', optionalAuth, asyncRoute(async (req,res) => {
  await refreshStatuses();
  const { q, category, status, sort='newest' } = req.query;
  const args=[]; let where="WHERE a.status <> 'cancelled'";
  if(q){args.push(`%${q}%`); where+=` AND (a.name ILIKE $${args.length} OR a.category ILIKE $${args.length} OR a.description ILIKE $${args.length})`;}
  if(category){args.push(category);where+=` AND a.category=$${args.length}`;}
  if(status){args.push(status);where+=` AND a.status=$${args.length}`;}
  const order = sort==='price'?'a.current_price ASC':sort==='highest'?'a.current_price DESC':sort==='ending'?'a.end_at ASC':'a.created_at DESC';
  const r=await pool.query(`SELECT a.*,u.name AS seller,(SELECT COUNT(*)::int FROM bids b WHERE b.auction_id=a.id) AS bids,CASE WHEN $${args.length+1}::bigint IS NULL THEN false ELSE EXISTS(SELECT 1 FROM watchlist w WHERE w.auction_id=a.id AND w.user_id=$${args.length+1}) END AS watched FROM auctions a JOIN users u ON u.id=a.seller_id ${where} ORDER BY ${order}`, [...args, req.user?.id || null]);
  res.json(r.rows);
}));
app.get('/api/auctions/:id', optionalAuth, asyncRoute(async (req,res) => {
  await refreshStatuses();
  const a=await pool.query(`SELECT a.*,u.name AS seller FROM auctions a JOIN users u ON u.id=a.seller_id WHERE a.id=$1`,[req.params.id]);
  if(!a.rowCount || (a.rows[0].status==='cancelled' && Number(a.rows[0].seller_id)!==Number(req.user?.id)))return res.status(404).json({error:'Auction not found'});
  const bids=await pool.query(`SELECT b.id,b.amount,b.created_at,u.name FROM bids b JOIN users u ON u.id=b.user_id WHERE b.auction_id=$1 ORDER BY b.amount DESC,b.id DESC LIMIT 50`,[req.params.id]);
  res.json({...a.rows[0],bids:bids.rows});
}));
app.post('/api/auctions', auth, asyncRoute(async (req,res) => {
  const p=z.object({name:z.string().trim().min(3).max(160),category:z.string().min(2).max(80),description:z.string().min(5).max(10000),condition:z.string().optional(),brand:z.string().optional(),startPrice:z.coerce.number().positive(),increment:z.coerce.number().positive(),startAt:z.string().datetime(),endAt:z.string().datetime(),location:z.string().optional(),shipping:z.string().optional(),image:z.string().optional()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:p.error.issues[0].message});
  const categoryOk=await pool.query('SELECT 1 FROM auction_categories WHERE name=$1 AND is_active=TRUE',[p.data.category]);
  if(!categoryOk.rowCount)return res.status(400).json({error:'Please choose an active auction category.'});
  const start=new Date(p.data.startAt), end=new Date(p.data.endAt);
  if(end<=start || end<=new Date())return res.status(400).json({error:'Auction end must be in the future and after its start.'});
  const status=start<=new Date()?'live':'upcoming';
  const r=await pool.query(`INSERT INTO auctions(name,category,description,condition,brand,start_price,current_price,bid_increment,status,start_at,end_at,image,location,shipping,seller_id) VALUES($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
    [p.data.name,p.data.category,p.data.description,p.data.condition||'',p.data.brand||'',p.data.startPrice,p.data.increment,status,start.toISOString(),end.toISOString(),p.data.image||'',p.data.location||'',p.data.shipping||'',req.user.id]);
  res.status(201).json({id:r.rows[0].id});
}));
// Sellers may cancel their own live/upcoming auction only when no bids exist.
// The auction and its history are retained; cancellation is a status change, not deletion.
app.post('/api/auctions/:id/cancel', auth, asyncRoute(async (req,res) => {
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const ar=await client.query('SELECT * FROM auctions WHERE id=$1 FOR UPDATE',[req.params.id]);
    const auction=ar.rows[0];
    if(!auction){await client.query('ROLLBACK');return res.status(404).json({error:'Auction not found'});}
    if(Number(auction.seller_id)!==Number(req.user.id)){await client.query('ROLLBACK');return res.status(403).json({error:'You can cancel only your own auctions'});}
    if(!['live','upcoming'].includes(auction.status) || new Date(auction.end_at)<=new Date()){
      await client.query('ROLLBACK');return res.status(409).json({error:'Only live or upcoming auctions can be cancelled before their end time'});
    }
    const bids=await client.query('SELECT COUNT(*)::int AS count FROM bids WHERE auction_id=$1',[auction.id]);
    if(bids.rows[0].count>0){await client.query('ROLLBACK');return res.status(409).json({error:'This auction already has bids and cannot be cancelled. Please contact support for assistance.'});}
    await client.query("UPDATE auctions SET status='cancelled' WHERE id=$1",[auction.id]);
    await client.query(`INSERT INTO notifications(user_id,text)
      SELECT user_id,$2 FROM watchlist WHERE auction_id=$1 ON CONFLICT DO NOTHING`,
      [auction.id,`Auction “${auction.name}” was cancelled by the seller.`]);
    await client.query('COMMIT');
    io.to(`auction:${auction.id}`).emit('auction:cancelled',{auctionId:auction.id});
    res.json({ok:true,status:'cancelled'});
  } catch(e){await client.query('ROLLBACK');throw e;} finally {client.release();}
}));

app.post('/api/auctions/:id/bids', auth, asyncRoute(async (req,res) => {
  const amount=Number(req.body.amount);
  if(!Number.isFinite(amount)||amount<=0)return res.status(400).json({error:'Invalid bid amount'});
  const client=await pool.connect();
  let bid;
  try {
    await client.query('BEGIN');
    const ar=await client.query('SELECT * FROM auctions WHERE id=$1 FOR UPDATE',[req.params.id]);
    const a=ar.rows[0];
    if(!a){await client.query('ROLLBACK');return res.status(404).json({error:'Auction not found'});}
    const now=new Date();
    if(Number(a.seller_id)===Number(req.user.id)){await client.query('ROLLBACK');return res.status(403).json({error:'Sellers cannot bid on their own auction'});}
    if(a.status!=='live'||now<new Date(a.start_at)||now>=new Date(a.end_at)){await client.query('ROLLBACK');return res.status(400).json({error:'Auction is not live'});}
    const min=Number(a.current_price)+Number(a.bid_increment);
    if(amount<min){await client.query('ROLLBACK');return res.status(400).json({error:`Minimum bid is ₹${min.toLocaleString('en-IN')}`});}
    const br=await client.query('INSERT INTO bids(auction_id,user_id,amount) VALUES($1,$2,$3) RETURNING id,amount,created_at',[a.id,req.user.id,amount]);
    await client.query('UPDATE auctions SET current_price=$1 WHERE id=$2',[amount,a.id]);
    await client.query('INSERT INTO notifications(user_id,text) VALUES($1,$2)',[req.user.id,`Your bid of ₹${amount.toLocaleString('en-IN')} was placed.`]);
    bid=br.rows[0];
    await client.query('COMMIT');
  } catch(e){await client.query('ROLLBACK');throw e;} finally {client.release();}
  io.to(`auction:${req.params.id}`).emit('bid:update',bid);
  res.status(201).json(bid);
}));
app.post('/api/watchlist/:id',auth,asyncRoute(async(req,res)=>{
  const exists=await pool.query('SELECT 1 FROM watchlist WHERE user_id=$1 AND auction_id=$2',[req.user.id,req.params.id]);
  if(exists.rowCount){await pool.query('DELETE FROM watchlist WHERE user_id=$1 AND auction_id=$2',[req.user.id,req.params.id]);return res.json({watched:false});}
  try{await pool.query('INSERT INTO watchlist(user_id,auction_id) VALUES($1,$2)',[req.user.id,req.params.id]);}catch(e){if(e.code==='23503')return res.status(404).json({error:'Auction not found'});throw e;}
  res.json({watched:true});
}));
app.get('/api/watchlist',auth,asyncRoute(async(req,res)=>{const r=await pool.query('SELECT a.* FROM auctions a JOIN watchlist w ON w.auction_id=a.id WHERE w.user_id=$1 ORDER BY w.created_at DESC',[req.user.id]);res.json(r.rows);}));
app.get('/api/my-bids',auth,asyncRoute(async(req,res)=>{const r=await pool.query(`SELECT b.*,a.name,a.status AS auction_status,a.end_at,a.id AS auction_id,CASE WHEN a.status='ended' AND b.user_id=(SELECT user_id FROM bids bx WHERE bx.auction_id=a.id ORDER BY bx.amount DESC,bx.id DESC LIMIT 1) THEN 'won' WHEN a.status='ended' THEN 'ended' WHEN a.status='live' AND b.user_id=(SELECT user_id FROM bids bx WHERE bx.auction_id=a.id ORDER BY bx.amount DESC,bx.id DESC LIMIT 1) THEN 'winning' WHEN a.status='live' THEN 'outbid' ELSE a.status END AS status FROM bids b JOIN auctions a ON a.id=b.auction_id WHERE b.user_id=$1 ORDER BY b.id DESC`,[req.user.id]);res.json(r.rows);}));
app.get('/api/my-auctions',auth,asyncRoute(async(req,res)=>{const r=await pool.query(`SELECT a.*,COUNT(b.id)::int AS bids FROM auctions a LEFT JOIN bids b ON b.auction_id=a.id WHERE a.seller_id=$1 GROUP BY a.id ORDER BY a.id DESC`,[req.user.id]);res.json(r.rows);}));
app.get('/api/notifications',auth,asyncRoute(async(req,res)=>{const r=await pool.query('SELECT * FROM notifications WHERE user_id=$1 ORDER BY id DESC LIMIT 100',[req.user.id]);res.json(r.rows);}));
app.patch('/api/notifications/read',auth,asyncRoute(async(req,res)=>{await pool.query('UPDATE notifications SET read_at=NOW() WHERE user_id=$1 AND read_at IS NULL',[req.user.id]);res.json({ok:true});}));
app.post('/api/contact',asyncRoute(async(req,res)=>{
  const p=z.object({name:z.string().trim().min(2).max(100),email:z.string().email().max(254),phone:z.string().max(30).optional(),subject:z.string().trim().min(2).max(160),message:z.string().trim().min(5).max(10000)}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Please complete all contact fields with valid details'});
  const d=p.data;
  // Keep a database copy for support follow-up even if SMTP is temporarily unavailable.
  await pool.query('INSERT INTO messages(name,email,subject,message) VALUES($1,$2,$3,$4)',[d.name,d.email,d.subject,d.message]);
  const host=process.env.SMTP_HOST, user=process.env.SMTP_USER, pass=process.env.SMTP_PASS;
  const to=process.env.SUPPORT_EMAIL || 'laddu83352007@gmail.com';
  if(!host||!user||!pass)return res.status(503).json({error:'Your message was saved, but email delivery is not configured yet. Please try again later.'});
  const port=Number(process.env.SMTP_PORT||465);
  const transporter=nodemailer.createTransport({host,port,secure:String(process.env.SMTP_SECURE||port===465)==='true',auth:{user,pass}});
  try {
    await transporter.sendMail({
      from:`AUCTION Support <${user}>`,to,
      replyTo:d.email,
      subject:`AUCTION Contact: ${d.subject.replace(/[\r\n]+/g,' ')}`,
      text:`New message from the AUCTION contact form\n\nName: ${d.name}\nEmail: ${d.email}\nPhone: ${d.phone||'Not provided'}\nSubject: ${d.subject}\n\nMessage:\n${d.message}`
    });
  } catch(err) {
    console.error('Contact email delivery failed:',err.message);
    return res.status(502).json({error:'Your message was saved, but email delivery failed. Please try again later.'});
  }
  res.status(201).json({ok:true,message:'Your message has been sent to support.'});
}));

// Razorpay: server creates the order; browser never receives the key secret.
app.post('/api/orders',auth,asyncRoute(async(req,res)=>{
  if(!paymentStatusEnabled())return res.status(503).json({error:'Payments are not enabled. Configure Razorpay test keys and PAYMENTS_ENABLED=true first.'});
  const auctionId=Number(req.body.auctionId);
  const ar=await pool.query('SELECT * FROM auctions WHERE id=$1',[auctionId]);
  const auction=ar.rows[0];
  if(!auction)return res.status(404).json({error:'Auction not found'});
  await refreshStatuses();
  const win=await pool.query('SELECT user_id,amount FROM bids WHERE auction_id=$1 ORDER BY amount DESC,id DESC LIMIT 1',[auctionId]);
  if(new Date(auction.end_at)>new Date() || !win.rowCount)return res.status(400).json({error:'Auction has not ended with a winning bid'});
  if(Number(win.rows[0].user_id)!==Number(req.user.id))return res.status(403).json({error:'Only the winning bidder can checkout'});
  const existing=await pool.query('SELECT * FROM orders WHERE auction_id=$1',[auctionId]);
  let localOrder=existing.rows[0];
  if(localOrder && Number(localOrder.buyer_id)!==Number(req.user.id))return res.status(409).json({error:'An order already exists for this auction.'});
  if(localOrder && localOrder.status==='paid')return res.status(409).json({error:'This auction has already been paid.'});
  if(!localOrder){
    const ins=await pool.query(`INSERT INTO orders(auction_id,buyer_id,amount,status) VALUES($1,$2,$3,'pending') RETURNING *`,[auctionId,win.rows[0].amount]);
    localOrder=ins.rows[0];
  } else if(localOrder.status==='failed') {
    const upd=await pool.query("UPDATE orders SET status='pending',amount=$1,razorpay_order_id=NULL,razorpay_payment_id=NULL,payment_reference=NULL WHERE id=$2 RETURNING *",[win.rows[0].amount,localOrder.id]);
    localOrder=upd.rows[0];
  }
  if(localOrder.razorpay_order_id){
    return res.json({id:localOrder.id,amount:moneyToPaise(localOrder.amount),currency:'INR',razorpayOrderId:localOrder.razorpay_order_id,keyId:process.env.RAZORPAY_KEY_ID});
  }
  const rp=await razorpay.orders.create({amount:moneyToPaise(localOrder.amount),currency:'INR',receipt:`auction_${localOrder.id}`,notes:{local_order_id:String(localOrder.id),auction_id:String(auctionId),buyer_id:String(req.user.id)}});
  await pool.query('UPDATE orders SET razorpay_order_id=$1 WHERE id=$2',[rp.id,localOrder.id]);
  res.status(201).json({id:localOrder.id,amount:rp.amount,currency:rp.currency,razorpayOrderId:rp.id,keyId:process.env.RAZORPAY_KEY_ID});
}));
app.post('/api/orders/verify',auth,asyncRoute(async(req,res)=>{
  const p=z.object({orderId:z.coerce.number().int().positive(),razorpay_order_id:z.string(),razorpay_payment_id:z.string(),razorpay_signature:z.string()}).safeParse(req.body);
  if(!p.success)return res.status(400).json({error:'Invalid payment verification payload'});
  const q=await pool.query('SELECT * FROM orders WHERE id=$1 AND buyer_id=$2',[p.data.orderId,req.user.id]);
  const order=q.rows[0];
  if(!order||order.razorpay_order_id!==p.data.razorpay_order_id)return res.status(404).json({error:'Order not found'});
  const digest=crypto.createHmac('sha256',process.env.RAZORPAY_KEY_SECRET).update(`${order.razorpay_order_id}|${p.data.razorpay_payment_id}`).digest('hex');
  const a=Buffer.from(digest), b=Buffer.from(p.data.razorpay_signature);
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(400).json({error:'Payment signature verification failed'});
  const pay=await razorpay.payments.fetch(p.data.razorpay_payment_id);
  if(pay.order_id!==order.razorpay_order_id||pay.status!=='captured'||pay.amount!==moneyToPaise(order.amount))return res.status(400).json({error:'Payment is not captured for the expected amount'});
  await pool.query("UPDATE orders SET status='paid',payment_reference=$1,razorpay_payment_id=$2,paid_at=NOW() WHERE id=$3 AND buyer_id=$4",[p.data.razorpay_payment_id,p.data.razorpay_payment_id,order.id,req.user.id]);
  res.json({ok:true,status:'paid',orderId:order.id});
}));
app.get('/api/orders/:id',auth,asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT id,auction_id,amount,status,created_at,paid_at FROM orders WHERE id=$1 AND buyer_id=$2',[req.params.id,req.user.id]);
  if(!r.rowCount)return res.status(404).json({error:'Order not found'});
  res.json(r.rows[0]);
}));
// Admin portal API: all routes require a live admin role in PostgreSQL.
app.get('/api/admin/overview', adminAuth, asyncRoute(async(req,res)=>{
  const [users,auctions,bids,orders,messages,unreadMessages]=await Promise.all([
    pool.query('SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE created_at >= NOW()-INTERVAL \'30 days\')::int AS new_30d, COUNT(*) FILTER (WHERE is_suspended)::int AS suspended FROM users'),
    pool.query("SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status='live')::int AS live, COUNT(*) FILTER (WHERE status='upcoming')::int AS upcoming, COUNT(*) FILTER (WHERE status='ended')::int AS ended, COUNT(*) FILTER (WHERE status='cancelled')::int AS cancelled FROM auctions"),
    pool.query('SELECT COUNT(*)::int AS total FROM bids'),
    pool.query("SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE status='paid')::int AS paid, COALESCE(SUM(amount) FILTER (WHERE status='paid'),0)::numeric(14,2) AS paid_total FROM orders"),
    pool.query('SELECT COUNT(*)::int AS total FROM messages'),
    pool.query("SELECT COUNT(*)::int AS unread FROM messages WHERE COALESCE(is_read,FALSE)=FALSE").catch(()=>({rows:[{unread:0}]}))
  ]);
  res.json({users:users.rows[0],auctions:auctions.rows[0],bids:bids.rows[0],orders:orders.rows[0],messages:messages.rows[0],unreadMessages:unreadMessages.rows[0].unread});
}));
app.get('/api/admin/users', adminAuth, asyncRoute(async(req,res)=>{
  const q=String(req.query.q||'').trim().slice(0,100);
  const r=await pool.query(`SELECT u.id,u.name,u.email,u.phone,u.role,u.is_suspended,u.created_at,COUNT(DISTINCT a.id)::int AS auctions,COUNT(DISTINCT b.id)::int AS bids FROM users u LEFT JOIN auctions a ON a.seller_id=u.id LEFT JOIN bids b ON b.user_id=u.id WHERE ($1='' OR u.name ILIKE '%'||$1||'%' OR u.email ILIKE '%'||$1||'%') GROUP BY u.id ORDER BY u.created_at DESC LIMIT 200`,[q]);
  res.json(r.rows);
}));
app.patch('/api/admin/users/:id/suspension', adminAuth, asyncRoute(async(req,res)=>{
  const p=z.object({suspended:z.boolean()}).safeParse(req.body); if(!p.success)return res.status(400).json({error:'Invalid suspension setting'});
  if(String(req.params.id)===String(req.user.id))return res.status(400).json({error:'You cannot suspend your own admin account'});
  const r=await pool.query("UPDATE users SET is_suspended=$1 WHERE id=$2 AND role <> 'admin' RETURNING id,name,email,is_suspended",[p.data.suspended,req.params.id]);
  if(!r.rowCount){const exists=await pool.query('SELECT role FROM users WHERE id=$1',[req.params.id]);if(exists.rowCount&&exists.rows[0].role==='admin')return res.status(403).json({error:'Admin accounts cannot be suspended from this panel'});return res.status(404).json({error:'User not found'});}
  await writeAdminAudit(req.user.id,p.data.suspended?'user.suspend':'user.reactivate','user',req.params.id);
  res.json({user:r.rows[0]});
}));
app.get('/api/admin/auctions', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query(`SELECT a.id,a.name,a.category,a.status,a.current_price,a.start_price,a.start_at,a.end_at,a.created_at,u.name AS seller,u.email AS seller_email,COUNT(b.id)::int AS bids FROM auctions a JOIN users u ON u.id=a.seller_id LEFT JOIN bids b ON b.auction_id=a.id GROUP BY a.id,u.name,u.email ORDER BY a.created_at DESC LIMIT 300`);
  res.json(r.rows);
}));
app.post('/api/admin/auctions/:id/cancel', adminAuth, asyncRoute(async(req,res)=>{
  const client=await pool.connect(); try {
    await client.query('BEGIN');
    const a=await client.query('SELECT id,name,status FROM auctions WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!a.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Auction not found'});}
    if(a.rows[0].status==='cancelled'){await client.query('ROLLBACK');return res.status(409).json({error:'Auction is already cancelled'});}
    const paid=await client.query("SELECT 1 FROM orders WHERE auction_id=$1 AND status='paid'",[req.params.id]);
    if(paid.rowCount){await client.query('ROLLBACK');return res.status(409).json({error:'This auction has a completed payment and cannot be cancelled here.'});}
    await client.query("UPDATE auctions SET status='cancelled' WHERE id=$1",[req.params.id]);
    await client.query('INSERT INTO notifications(user_id,text) SELECT DISTINCT user_id,$2 FROM bids WHERE auction_id=$1 ON CONFLICT DO NOTHING',[req.params.id,`Auction “${a.rows[0].name}” was cancelled by marketplace administration.`]).catch(()=>{});
    await client.query('COMMIT');
    await writeAdminAudit(req.user.id,'auction.cancel','auction',req.params.id,{name:a.rows[0].name,previousStatus:a.rows[0].status});
    io.to(`auction:${req.params.id}`).emit('auction:cancelled',{auctionId:req.params.id});
    res.json({ok:true});
  } catch(e){await client.query('ROLLBACK').catch(()=>{});throw e;} finally{client.release();}
}));
app.get('/api/admin/bids', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT b.id,b.amount,b.created_at,a.id AS auction_id,a.name AS auction,u.id AS bidder_id,u.name AS bidder,u.email AS bidder_email FROM bids b JOIN auctions a ON a.id=b.auction_id JOIN users u ON u.id=b.user_id ORDER BY b.created_at DESC LIMIT 300'); res.json(r.rows);
}));
app.get('/api/admin/orders', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT o.id,o.auction_id,a.name AS auction,o.buyer_id,u.name AS buyer,u.email AS buyer_email,o.amount,o.status,o.created_at,o.paid_at FROM orders o JOIN auctions a ON a.id=o.auction_id JOIN users u ON u.id=o.buyer_id ORDER BY o.created_at DESC LIMIT 300'); res.json(r.rows);
}));
app.get('/api/admin/messages', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT id,name,email,subject,message,is_read,created_at FROM messages ORDER BY created_at DESC LIMIT 200'); res.json(r.rows);
}));
app.patch('/api/admin/messages/:id/read', adminAuth, asyncRoute(async(req,res)=>{ const r=await pool.query('UPDATE messages SET is_read=TRUE WHERE id=$1 RETURNING id,is_read',[req.params.id]); if(!r.rowCount)return res.status(404).json({error:'Message not found'}); await writeAdminAudit(req.user.id,'message.mark_read','message',req.params.id); res.json(r.rows[0]); }));
app.get('/api/admin/categories', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT id,name,is_active,created_at FROM auction_categories ORDER BY name'); res.json(r.rows);
}));
app.post('/api/admin/categories', adminAuth, asyncRoute(async(req,res)=>{
  const p=z.object({name:z.string().trim().min(2).max(80)}).safeParse(req.body); if(!p.success)return res.status(400).json({error:'Category name must be 2–80 characters'});
  try {const r=await pool.query('INSERT INTO auction_categories(name) VALUES($1) RETURNING *',[p.data.name]); await writeAdminAudit(req.user.id,'category.create','category',r.rows[0].id,{name:p.data.name}); res.status(201).json(r.rows[0]);}
  catch(e){if(e.code==='23505')return res.status(409).json({error:'Category already exists'});throw e;}
}));
app.patch('/api/admin/categories/:id', adminAuth, asyncRoute(async(req,res)=>{
  const p=z.object({active:z.boolean()}).safeParse(req.body); if(!p.success)return res.status(400).json({error:'Invalid category setting'});
  const r=await pool.query('UPDATE auction_categories SET is_active=$1 WHERE id=$2 RETURNING *',[p.data.active,req.params.id]); if(!r.rowCount)return res.status(404).json({error:'Category not found'});
  await writeAdminAudit(req.user.id,p.data.active?'category.activate':'category.deactivate','category',req.params.id,{name:r.rows[0].name}); res.json(r.rows[0]);
}));
app.get('/api/admin/audit', adminAuth, asyncRoute(async(req,res)=>{
  const r=await pool.query('SELECT l.id,l.action,l.target_type,l.target_id,l.details,l.created_at,u.name AS admin FROM admin_audit_log l LEFT JOIN users u ON u.id=l.admin_user_id ORDER BY l.created_at DESC LIMIT 200'); res.json(r.rows);
}));

app.post('/api/razorpay/webhook',asyncRoute(async(req,res)=>{
  const secret=process.env.RAZORPAY_WEBHOOK_SECRET;
  if(!secret)return res.status(503).json({error:'Webhook secret is not configured'});
  const signature=req.headers['x-razorpay-signature'];
  const expected=crypto.createHmac('sha256',secret).update(req.body).digest('hex');
  const a=Buffer.from(expected),b=Buffer.from(String(signature||''));
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(400).json({error:'Invalid webhook signature'});
  const event=JSON.parse(req.body.toString('utf8'));
  if(event.event==='payment.captured'||event.event==='order.paid'){
    const payment=event.payload?.payment?.entity;
    const orderId=payment?.order_id;
    if(orderId)await pool.query("UPDATE orders SET status='paid',payment_reference=$1,razorpay_payment_id=$1,paid_at=COALESCE(paid_at,NOW()) WHERE razorpay_order_id=$2",[payment.id,orderId]);
  } else if(event.event==='payment.failed'){
    const payment=event.payload?.payment?.entity;
    if(payment?.order_id)await pool.query("UPDATE orders SET status='failed' WHERE razorpay_order_id=$1 AND status<>'paid'",[payment.order_id]);
  }
  res.json({received:true});
}));

// Uploads deliberately require durable object storage; Render's ephemeral disk is not used.
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:8},fileFilter:(req,file,cb)=>cb(null,/^image\/(jpeg|png|webp)$/.test(file.mimetype))});
app.post('/api/upload',auth,upload.array('images',8),asyncRoute(async(req,res)=>{
  if(!process.env.CLOUDINARY_CLOUD_NAME||!process.env.CLOUDINARY_API_KEY||!process.env.CLOUDINARY_API_SECRET)return res.status(503).json({error:'Image storage is not configured yet. Configure Cloudinary before uploading.'});
  const cloudinary=require('cloudinary').v2;
  cloudinary.config({cloud_name:process.env.CLOUDINARY_CLOUD_NAME,api_key:process.env.CLOUDINARY_API_KEY,api_secret:process.env.CLOUDINARY_API_SECRET});
  if(!req.files?.length)return res.status(400).json({error:'Select valid JPG, PNG or WEBP images.'});
  const files=await Promise.all(req.files.map(file=>new Promise((resolve,reject)=>{
    const stream=cloudinary.uploader.upload_stream({folder:'auction-marketplace'},(err,result)=>err?reject(err):resolve(result.secure_url));
    stream.end(file.buffer);
  })));
  res.status(201).json({files});
}));
app.get('/',(req,res)=>res.json({ok:true,service:'AUCTION API'}));
app.use((req,res)=>res.status(404).json({error:'API endpoint not found'}));
app.use((err,req,res,next)=>{
  console.error(err);
  if(err instanceof multer.MulterError)return res.status(400).json({error:err.message});
  res.status(500).json({error:PROD?'Internal server error':err.message});
});
io.on('connection',socket=>socket.on('auction:join',id=>socket.join(`auction:${id}`)));
async function start(){
  await pool.query(fs.readFileSync(path.join(__dirname,'schema.sql'),'utf8'));
  server.listen(PORT,()=>console.log(`AUCTION API listening on ${PORT}`));
}
start().catch(err=>{console.error('Startup failed:',err);process.exit(1);});
async function shutdown(){await new Promise(resolve=>server.close(resolve));await pool.end();process.exit(0);}
process.on('SIGTERM',shutdown);process.on('SIGINT',shutdown);
