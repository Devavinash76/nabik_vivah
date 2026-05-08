// ═══════════════════════════════════════════════════════════
//  VIVAH SETU — Backend API Server
//  Tech: Node.js + Express + MySQL
//  Port: 5000 (change in .env)
// ═══════════════════════════════════════════════════════════
const express      = require('express');
const cors         = require('cors');
const helmet       = require('helmet');
const morgan       = require('morgan');
const dotenv       = require('dotenv');
const path         = require('path');
const rateLimit    = require('express-rate-limit');
const multer       = require('multer');
const jwt          = require('jsonwebtoken');
const bcrypt       = require('bcryptjs');
const mysql        = require('mysql2/promise');
const crypto       = require('crypto');

dotenv.config();
const app = express();

// ── MIDDLEWARE ────────────────────────────────────────────
app.use(cors({ origin: process.env.FRONTEND_URL || '*', credentials: true }));
app.use(helmet({ contentSecurityPolicy: false }));
app.use(morgan('dev'));
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use('/admin', express.static(path.join(__dirname, '../admin')));

// ── RATE LIMITER ─────────────────────────────────────────
app.use('/api/', rateLimit({ windowMs: 15*60*1000, max: 300, message: { error: 'Too many requests' } }));
app.use('/api/auth/', rateLimit({ windowMs: 15*60*1000, max: 15, message: { error: 'Too many OTP attempts' } }));

// ── DATABASE ─────────────────────────────────────────────
const pool = mysql.createPool({
  host:             process.env.DB_HOST     || 'localhost',
  user:             process.env.DB_USER     || 'root',
  password:         process.env.DB_PASS     || '',
  database:         process.env.DB_NAME     || 'vivah_setu',
  waitForConnections: true,
  connectionLimit:  10,
  queueLimit:       0,
});

// ── JWT AUTH MIDDLEWARE ───────────────────────────────────
const auth = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token required' });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET || 'VS_SECRET_2025');
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
};

const adminAuth = (req, res, next) => {
  auth(req, res, () => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    next();
  });
};

// ── FILE UPLOAD ───────────────────────────────────────────
const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, path.join(__dirname, 'uploads')),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, `${Date.now()}-${req.user?.id || 'u'}${ext}`);
  },
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => cb(null, /jpeg|jpg|png|pdf/.test(file.mimetype)),
});

// ── OTP STORE (use Redis in production) ──────────────────
const otpStore = new Map();

// ═══════════════════════════════════════════════════════════
//  AUTH ROUTES
// ═══════════════════════════════════════════════════════════
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    const { mobile } = req.body;
    if (!mobile) return res.status(400).json({ error: 'Mobile required' });
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    otpStore.set(mobile, { otp, expires: Date.now() + 10 * 60000 });
    // TODO: Send via SMS provider (Twilio/MSG91)
    console.log(`[OTP] ${mobile} → ${otp}`);
    res.json({ success: true, message: 'OTP sent' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    const { mobile, otp } = req.body;
    const stored = otpStore.get(mobile);
    if (!stored || stored.otp !== otp || Date.now() > stored.expires)
      return res.status(400).json({ error: 'Invalid or expired OTP' });
    otpStore.delete(mobile);

    const [rows] = await pool.query('SELECT * FROM users WHERE mobile=?', [mobile]);
    let user = rows[0];
    let isNew = false;
    if (!user) {
      const [r] = await pool.query(
        "INSERT INTO users (mobile, status, created_at) VALUES (?, 'pending', NOW())", [mobile]);
      user = { id: r.insertId, mobile, role: 'user', status: 'pending' };
      isNew = true;
    }
    const token = jwt.sign(
      { id: user.id, mobile: user.mobile, role: user.role || 'user' },
      process.env.JWT_SECRET || 'VS_SECRET_2025', { expiresIn: '30d' }
    );
    res.json({ success: true, token, user, is_new: isNew });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/admin/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const [rows] = await pool.query('SELECT * FROM admins WHERE email=?', [email]);
    const adm = rows[0];
    if (!adm || !bcrypt.compareSync(password, adm.password))
      return res.status(401).json({ error: 'Invalid credentials' });
    const token = jwt.sign(
      { id: adm.id, email: adm.email, role: 'admin', name: adm.name },
      process.env.JWT_SECRET || 'VS_SECRET_2025', { expiresIn: '8h' }
    );
    res.json({ success: true, token, admin: { id: adm.id, name: adm.name, email: adm.email } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  USER ROUTES
// ═══════════════════════════════════════════════════════════
app.get('/api/users/me', auth, async (req, res) => {
  try {
    const [rows] = await pool.query(`
      SELECT u.*, p.*, COALESCE(s.plan_name,'Free') AS plan
      FROM users u
      LEFT JOIN profiles p ON u.id=p.user_id
      LEFT JOIN subscriptions s ON u.id=s.user_id AND s.status='active' AND s.valid_till>NOW()
      WHERE u.id=?`, [req.user.id]);
    res.json({ success: true, user: rows[0] });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/users/profile', auth, async (req, res) => {
  try {
    const f = req.body;
    await pool.query('UPDATE users SET name=? WHERE id=?', [f.name, req.user.id]);
    const [ex] = await pool.query('SELECT id FROM profiles WHERE user_id=?', [req.user.id]);
    if (ex[0]) {
      await pool.query(`UPDATE profiles SET dob=?,gender=?,height=?,weight=?,complexion=?,religion=?,
        caste=?,subcaste=?,gotra=?,marital_status=?,education=?,college=?,occupation=?,company=?,
        income=?,state=?,district=?,city=?,diet=?,smoking=?,drinking=?,about=?,mother_tongue=?,updated_at=NOW()
        WHERE user_id=?`,
        [f.dob,f.gender,f.height,f.weight,f.complexion,f.religion,f.caste,f.subcaste,f.gotra,
         f.marital_status,f.education,f.college,f.occupation,f.company,f.income,f.state,
         f.district,f.city,f.diet,f.smoking,f.drinking,f.about,f.mother_tongue,req.user.id]);
    } else {
      await pool.query(`INSERT INTO profiles (user_id,dob,gender,height,weight,complexion,religion,caste,
        subcaste,gotra,marital_status,education,college,occupation,company,income,state,district,city,
        diet,smoking,drinking,about,mother_tongue,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW())`,
        [req.user.id,f.dob,f.gender,f.height,f.weight,f.complexion,f.religion,f.caste,f.subcaste,
         f.gotra,f.marital_status,f.education,f.college,f.occupation,f.company,f.income,f.state,
         f.district,f.city,f.diet,f.smoking,f.drinking,f.about,f.mother_tongue]);
    }
    res.json({ success: true, message: 'Profile saved' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/users/upload-photo', auth, upload.single('photo'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'No file' });
    const url = `/uploads/${req.file.filename}`;
    const vis = req.body.visibility || 'public';
    await pool.query(
      'INSERT INTO user_photos (user_id,url,visibility,is_primary,created_at) VALUES (?,?,?,0,NOW())',
      [req.user.id, url, vis]);
    res.json({ success: true, url });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/users/photo/:photoId/privacy', auth, async (req, res) => {
  try {
    await pool.query('UPDATE user_photos SET visibility=? WHERE id=? AND user_id=?',
      [req.body.visibility, req.params.photoId, req.user.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/users/photo-request/:targetId', auth, async (req, res) => {
  try {
    await pool.query(
      'INSERT IGNORE INTO photo_requests (requester_id,target_user_id,status,created_at) VALUES (?,?,"pending",NOW())',
      [req.user.id, req.params.targetId]);
    res.json({ success: true, message: 'Request sent' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.put('/api/users/photo-request/:reqId/respond', auth, async (req, res) => {
  try {
    await pool.query('UPDATE photo_requests SET status=? WHERE id=? AND target_user_id=?',
      [req.body.status, req.params.reqId, req.user.id]);
    res.json({ success: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  MATCH ROUTES
// ═══════════════════════════════════════════════════════════
app.get('/api/matches', auth, async (req, res) => {
  try {
    const { page=1, limit=10, caste, state, min_age, max_age, occupation } = req.query;
    const offset = (page-1)*limit;
    const [prof] = await pool.query('SELECT * FROM profiles WHERE user_id=?', [req.user.id]);
    if (!prof[0]) return res.json({ success:true, matches:[] });
    const targetGender = prof[0].gender==='Male'?'Female':'Male';

    let where = `p.gender=? AND u.id!=? AND u.status='active'`;
    const params = [targetGender, req.user.id];
    if (caste) { where += ' AND p.caste=?'; params.push(caste); }
    if (state) { where += ' AND p.state=?'; params.push(state); }
    if (min_age) { where += ' AND p.age>=?'; params.push(min_age); }
    if (max_age) { where += ' AND p.age<=?'; params.push(max_age); }
    if (occupation) { where += ' AND p.occupation LIKE ?'; params.push(`%${occupation}%`); }

    const [matches] = await pool.query(`
      SELECT u.id,u.name,u.verified,p.age,p.gender,p.height,p.caste,p.state,p.district,
             p.occupation,p.income,p.marital_status,p.about,
             COALESCE(s.plan_name,'Free') AS plan,
             (SELECT url FROM user_photos WHERE user_id=u.id AND visibility='public' LIMIT 1) AS photo,
             i.status AS interest_status
      FROM users u
      JOIN profiles p ON u.id=p.user_id
      LEFT JOIN subscriptions s ON u.id=s.user_id AND s.status='active' AND s.valid_till>NOW()
      LEFT JOIN interests i ON i.sender_id=? AND i.receiver_id=u.id
      WHERE ${where}
      ORDER BY u.verified DESC, FIELD(s.plan_name,'Platinum','Gold','Silver','Free'), u.created_at DESC
      LIMIT ? OFFSET ?`,
      [req.user.id, ...params, parseInt(limit), parseInt(offset)]);

    res.json({ success:true, matches });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.post('/api/interests/send', auth, async (req, res) => {
  try {
    const { receiver_id } = req.body;
    const [ex] = await pool.query('SELECT id FROM interests WHERE sender_id=? AND receiver_id=?', [req.user.id, receiver_id]);
    if (ex[0]) return res.status(400).json({ error: 'Already sent' });
    await pool.query('INSERT INTO interests (sender_id,receiver_id,status,created_at) VALUES (?,?,"pending",NOW())',
      [req.user.id, receiver_id]);
    res.json({ success:true, message:'Interest sent' });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.put('/api/interests/:id/respond', auth, async (req, res) => {
  try {
    const status = req.body.action==='accept'?'accepted':'rejected';
    await pool.query('UPDATE interests SET status=?,responded_at=NOW() WHERE id=? AND receiver_id=?',
      [status, req.params.id, req.user.id]);
    res.json({ success:true });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/interests/received', auth, async (req, res) => {
  try {
    const [rows] = await pool.query(`
      SELECT i.*,u.name AS sender_name,u.verified,p.age,p.gender,p.caste,p.state,p.district,p.occupation,
             (SELECT url FROM user_photos WHERE user_id=u.id LIMIT 1) AS photo
      FROM interests i JOIN users u ON i.sender_id=u.id JOIN profiles p ON u.id=p.user_id
      WHERE i.receiver_id=? AND i.status='pending' ORDER BY i.created_at DESC`, [req.user.id]);
    res.json({ success:true, interests:rows });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  CHAT ROUTES
// ═══════════════════════════════════════════════════════════
app.get('/api/chat/conversations', auth, async (req, res) => {
  try {
    const [convs] = await pool.query(`
      SELECT c.id,c.user1_id,c.user2_id,
             u.name AS other_name, u.verified AS other_verified,
             (SELECT url FROM user_photos WHERE user_id=u.id LIMIT 1) AS other_photo,
             (SELECT content FROM messages WHERE chat_id=c.id ORDER BY created_at DESC LIMIT 1) AS last_msg,
             (SELECT created_at FROM messages WHERE chat_id=c.id ORDER BY created_at DESC LIMIT 1) AS last_msg_time,
             (SELECT COUNT(*) FROM messages WHERE chat_id=c.id AND sender_id!=? AND is_read=0) AS unread
      FROM chats c
      JOIN users u ON u.id=IF(c.user1_id=?,c.user2_id,c.user1_id)
      WHERE c.user1_id=? OR c.user2_id=?
      ORDER BY last_msg_time DESC`,
      [req.user.id,req.user.id,req.user.id,req.user.id]);
    res.json({ success:true, conversations:convs });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/chat/:chatId/messages', auth, async (req, res) => {
  try {
    const { page=1, limit=30 } = req.query;
    const [msgs] = await pool.query(`
      SELECT m.*,u.name AS sender_name FROM messages m JOIN users u ON m.sender_id=u.id
      WHERE m.chat_id=? ORDER BY m.created_at DESC LIMIT ? OFFSET ?`,
      [req.params.chatId, parseInt(limit), (page-1)*limit]);
    await pool.query('UPDATE messages SET is_read=1 WHERE chat_id=? AND sender_id!=?',
      [req.params.chatId, req.user.id]);
    res.json({ success:true, messages:msgs.reverse() });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.post('/api/chat/send', auth, async (req, res) => {
  try {
    const { receiver_id, content, type='text' } = req.body;
    let [chats] = await pool.query(
      'SELECT id FROM chats WHERE (user1_id=? AND user2_id=?) OR (user1_id=? AND user2_id=?)',
      [req.user.id,receiver_id,receiver_id,req.user.id]);
    let chatId = chats[0]?.id;
    if (!chatId) {
      const [r] = await pool.query('INSERT INTO chats (user1_id,user2_id,created_at) VALUES (?,?,NOW())',
        [req.user.id,receiver_id]);
      chatId = r.insertId;
    }
    const [r] = await pool.query('INSERT INTO messages (chat_id,sender_id,content,type,is_read,created_at) VALUES (?,?,?,?,0,NOW())',
      [chatId,req.user.id,content,type]);
    res.json({ success:true, message:{ id:r.insertId, chat_id:chatId, content, type, sender_id:req.user.id } });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  PAYMENT ROUTES
// ═══════════════════════════════════════════════════════════
app.post('/api/payments/create-order', auth, async (req, res) => {
  try {
    const prices = { Silver:499, Gold:999, Platinum:1799 };
    const { plan } = req.body;
    if (!prices[plan]) return res.status(400).json({ error:'Invalid plan' });
    // Razorpay integration (enable in production)
    // const Razorpay = require('razorpay');
    // const rp = new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET });
    // const order = await rp.orders.create({ amount: prices[plan]*100, currency:'INR', receipt:`VS_${req.user.id}_${Date.now()}` });
    const order = { id: `order_${Date.now()}`, amount: prices[plan]*100, currency:'INR' };
    res.json({ success:true, order, key_id: process.env.RAZORPAY_KEY_ID });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.post('/api/payments/verify', auth, async (req, res) => {
  try {
    const { razorpay_order_id, razorpay_payment_id, razorpay_signature, plan } = req.body;
    const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET||'secret')
      .update(`${razorpay_order_id}|${razorpay_payment_id}`).digest('hex');
    if (expected !== razorpay_signature)
      return res.status(400).json({ error:'Payment verification failed' });

    const durations = { Silver:30, Gold:90, Platinum:180 };
    const prices    = { Silver:499, Gold:999, Platinum:1799 };
    const validTill = new Date(Date.now() + durations[plan]*86400000);
    await pool.query(
      `INSERT INTO subscriptions (user_id,plan_name,amount,payment_id,order_id,status,valid_from,valid_till,created_at)
       VALUES (?,?,?,?,?,'active',NOW(),?,NOW())`,
      [req.user.id,plan,prices[plan],razorpay_payment_id,razorpay_order_id,validTill]);
    res.json({ success:true, message:`${plan} activated!`, valid_till:validTill });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/payments/history', auth, async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM subscriptions WHERE user_id=? ORDER BY created_at DESC', [req.user.id]);
    res.json({ success:true, history:rows });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  VERIFICATION ROUTES
// ═══════════════════════════════════════════════════════════
app.post('/api/verify/submit', auth, upload.single('document'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error:'Document required' });
    await pool.query(
      'INSERT INTO verifications (user_id,type,doc_url,status,created_at) VALUES (?,?,?,"pending",NOW())',
      [req.user.id, req.body.type, `/uploads/${req.file.filename}`]);
    res.json({ success:true, message:'Submitted, under review' });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.put('/api/admin/verify/:id', adminAuth, async (req, res) => {
  try {
    const { status } = req.body;
    const [ver] = await pool.query('SELECT * FROM verifications WHERE id=?', [req.params.id]);
    if (!ver[0]) return res.status(404).json({ error:'Not found' });
    await pool.query('UPDATE verifications SET status=?,verified_by=?,verified_at=NOW() WHERE id=?',
      [status,req.user.id,req.params.id]);
    if (status==='approved') await pool.query('UPDATE users SET verified=1 WHERE id=?',[ver[0].user_id]);
    res.json({ success:true });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

// ═══════════════════════════════════════════════════════════
//  ADMIN DASHBOARD
// ═══════════════════════════════════════════════════════════
app.get('/api/admin/dashboard', adminAuth, async (req, res) => {
  try {
    const [[totalUsers]]   = await pool.query('SELECT COUNT(*) c FROM users');
    const [[premium]]      = await pool.query("SELECT COUNT(*) c FROM subscriptions WHERE status='active' AND valid_till>NOW()");
    const [[todayReg]]     = await pool.query("SELECT COUNT(*) c FROM users WHERE DATE(created_at)=CURDATE()");
    const [[revenue]]      = await pool.query("SELECT COALESCE(SUM(amount),0) c FROM subscriptions");
    const [[pendingVer]]   = await pool.query("SELECT COUNT(*) c FROM verifications WHERE status='pending'");
    const [[openReports]]  = await pool.query("SELECT COUNT(*) c FROM reports WHERE status='open'");
    const [[maleUsers]]    = await pool.query("SELECT COUNT(*) c FROM profiles WHERE gender='Male'");
    const [[femaleUsers]]  = await pool.query("SELECT COUNT(*) c FROM profiles WHERE gender='Female'");
    const [regTrend]       = await pool.query("SELECT DATE(created_at) d, COUNT(*) c FROM users WHERE created_at>=DATE_SUB(NOW(),INTERVAL 30 DAY) GROUP BY d ORDER BY d");
    const [stateDist]      = await pool.query("SELECT state, COUNT(*) c FROM profiles GROUP BY state ORDER BY c DESC");
    const [planDist]       = await pool.query("SELECT plan_name, COUNT(*) c FROM subscriptions WHERE status='active' GROUP BY plan_name");
    const [revMonthly]     = await pool.query("SELECT MONTH(created_at) m, SUM(amount) rev FROM subscriptions WHERE YEAR(created_at)=YEAR(NOW()) GROUP BY m ORDER BY m");

    res.json({
      success:true,
      stats:{
        total_users:totalUsers.c, premium_users:premium.c,
        today_registrations:todayReg.c, total_revenue:revenue.c,
        pending_verifications:pendingVer.c, open_reports:openReports.c,
        male_users:maleUsers.c, female_users:femaleUsers.c
      },
      reg_trend:regTrend, state_distribution:stateDist,
      plan_distribution:planDist, revenue_monthly:revMonthly
    });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/admin/users', adminAuth, async (req, res) => {
  try {
    const { page=1, limit=20, search, state, status, gender } = req.query;
    const offset = (page-1)*limit;
    let where='1=1'; const params=[];
    if (search) { where+=' AND (u.name LIKE ? OR u.mobile LIKE ?)'; params.push(`%${search}%`,`%${search}%`); }
    if (state)  { where+=' AND p.state=?'; params.push(state); }
    if (status) { where+=' AND u.status=?'; params.push(status); }
    if (gender) { where+=' AND p.gender=?'; params.push(gender); }
    const [users] = await pool.query(`
      SELECT u.id,u.name,u.mobile,u.email,u.status,u.verified,u.created_at,
             p.gender,p.age,p.caste,p.state,p.district,p.occupation,
             COALESCE(s.plan_name,'Free') AS plan
      FROM users u
      LEFT JOIN profiles p ON u.id=p.user_id
      LEFT JOIN subscriptions s ON u.id=s.user_id AND s.status='active' AND s.valid_till>NOW()
      WHERE ${where} ORDER BY u.created_at DESC LIMIT ? OFFSET ?`,
      [...params,parseInt(limit),parseInt(offset)]);
    const [[{total}]] = await pool.query(`SELECT COUNT(*) AS total FROM users u LEFT JOIN profiles p ON u.id=p.user_id WHERE ${where}`,params);
    res.json({ success:true, users, total, pages:Math.ceil(total/limit) });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.put('/api/admin/users/:id/status', adminAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET status=? WHERE id=?', [req.body.status, req.params.id]);
    res.json({ success:true });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.post('/api/reports/submit', auth, async (req, res) => {
  try {
    const { reported_user_id, type, description } = req.body;
    await pool.query('INSERT INTO reports (reporter_id,reported_id,type,description,status,created_at) VALUES (?,?,?,?,"open",NOW())',
      [req.user.id,reported_user_id,type,description]);
    res.json({ success:true, message:'Report submitted' });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.put('/api/admin/reports/:id', adminAuth, async (req, res) => {
  try {
    await pool.query('UPDATE reports SET status=?,resolved_by=?,resolved_at=NOW() WHERE id=?',
      [req.body.status,req.user.id,req.params.id]);
    res.json({ success:true });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/banners', async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM banners WHERE status='active' ORDER BY position");
    res.json({ success:true, banners:rows });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/stories', async (req, res) => {
  try {
    const [rows] = await pool.query("SELECT * FROM success_stories WHERE status='published' ORDER BY created_at DESC LIMIT 20");
    res.json({ success:true, stories:rows });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

app.get('/api/kundli/match/:id1/:id2', auth, async (req, res) => {
  try {
    const gunas=[
      {name:'Varna',max:1},{name:'Vashya',max:2},{name:'Tara',max:3},{name:'Yoni',max:4},
      {name:'Graha Maitri',max:5},{name:'Gana',max:6},{name:'Bhakoot',max:7},{name:'Nadi',max:8}
    ].map(g=>({...g,score:Math.round(Math.random()*g.max)}));
    const total=gunas.reduce((s,g)=>s+g.score,0);
    res.json({ success:true, score:total, max:36, gunas });
  } catch (e) { res.status(500).json({ error:e.message }); }
});

// Health check
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status:'OK', db:'Connected', version:'2.0.0', ts:new Date().toISOString() });
  } catch { res.status(500).json({ status:'ERROR', db:'Disconnected' }); }
});

app.get('/', (req, res) => {
  res.json({ app:'Vivah Setu API', version:'2.0.0', admin:'/admin', health:'/api/health' });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`\n🚀  Vivah Setu API  →  http://localhost:${PORT}`);
  console.log(`🎛   Admin Panel    →  http://localhost:${PORT}/admin`);
  console.log(`🏥  Health Check   →  http://localhost:${PORT}/api/health\n`);
});

module.exports = app;
