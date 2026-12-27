import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { MongoClient, GridFSBucket, ObjectId } from 'mongodb';
import { Readable } from 'node:stream';
import { createHash, randomBytes } from 'node:crypto';
import { createHash, randomBytes } from 'node:crypto';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

for (const key of ['MONGODB_URI', 'JWT_SECRET', 'ADMIN_PASSWORD_HASH']) {
  if (!process.env[key]) throw new Error('Missing environment variable: ' + key);
}
if (process.env.JWT_SECRET.length < 32) throw new Error('JWT_SECRET must contain at least 32 characters.');
if (!/^\$2[aby]\$\d{2}\$/.test(process.env.ADMIN_PASSWORD_HASH)) throw new Error('ADMIN_PASSWORD_HASH must be a valid bcrypt hash.');

const app = express();
const PORT = Number(process.env.PORT || 8080);
const DB = process.env.DB_NAME || 'vidya_avidya';
const configuredMax = Number(process.env.MAX_FILE_MB || 15);
const MAX_MB = Number.isFinite(configuredMax) ? Math.max(1, Math.min(Math.floor(configuredMax), 20)) : 15;
const MAX_BYTES = MAX_MB * 1024 * 1024;
const CATS = new Set(['philosophy', 'psychology', 'neuroscience', 'general']);
const MIME_BY_EXT = {
  pdf: 'application/pdf',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
};
const TYPES = new Set(Object.values(MIME_BY_EXT));
const appOrigin = (process.env.APP_ORIGIN || 'https://vidya-avidya.onrender.com').replace(/\/+$/, '');
const origins = new Set([appOrigin, ...(process.env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim().replace(/\/+$/, '')).filter(Boolean)]);
const PUBLIC_DIR = fileURLToPath(new URL('../public/', import.meta.url));
const asyncRoute = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const noStore = (_req, res, next) => { res.set('Cache-Control', 'no-store'); next(); };

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  contentSecurityPolicy: { directives: {
    defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"],
    styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:', 'blob:'],
    frameSrc: ["'self'", 'blob:'], fontSrc: ["'self'", 'data:'],
    objectSrc: ["'none'"], baseUri: ["'self'"], frameAncestors: ["'self'"]
  }}
}));
app.use(cors({
  origin(origin, callback) {
    if (!origin || origins.has(origin.replace(/\/+$/, ''))) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '32kb' }));
app.use('/api', noStore, rateLimit({ windowMs: 900000, limit: 300, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use(express.static(PUBLIC_DIR, { maxAge: '1h', etag: true }));
app.get('/', (_req, res) => res.sendFile(PUBLIC_DIR + '/index.html'));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1, fields: 5, fieldSize: 4096 },
  fileFilter(_req, file, callback) {
    if (TYPES.has(file.mimetype)) return callback(null, true);
    return callback(new Error('Allowed formats: PDF, JPG, PNG, WEBP and DOCX.'));
  }
});

const client = new MongoClient(process.env.MONGODB_URI, {
  serverSelectionTimeoutMS: 10000,
  connectTimeoutMS: 10000,
  maxPoolSize: 10
});
await client.connect();
const db = client.db(DB);
const users = db.collection('users');
const authTokens = db.collection('auth_tokens');
const downloads = db.collection('downloads');
const authTokens = db.collection('auth_tokens');
const downloads = db.collection('downloads');
const bucket = new GridFSBucket(db, { bucketName: 'documents' });
const files = db.collection('documents.files');
await Promise.all([
  files.createIndex({ 'metadata.status': 1, 'metadata.category': 1, uploadDate: -1 }),
  users.createIndex({ email: 1 }, { unique: true }),
  authTokens.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
  downloads.createIndex({ memberId: 1, downloadedAt: -1 }),
  authTokens.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
  downloads.createIndex({ memberId: 1, downloadedAt: -1 })
]);

const validId = id => ObjectId.isValid(id) && String(new ObjectId(id)) === id;
function readToken(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(header);
  if (!match) throw new Error('Missing token');
  return jwt.verify(match[1], process.env.JWT_SECRET, { algorithms: ['HS256'] });
}
function member(req, res, next) {
  try {
    const payload = readToken(req);
    if (payload.role !== 'user' || !validId(payload.sub)) throw new Error('Invalid member token');
    req.memberId = payload.sub;
    return next();
  } catch {
    return res.status(401).json({ error: 'Please sign in to continue.' });
  }
}
function admin(req, res, next) {
  try {
    const payload = readToken(req);
    if (payload.role !== 'admin' || payload.sub !== 'admin') throw new Error('Invalid administrator token');
    return next();
  } catch {
    return res.status(401).json({ error: 'Administrator sign-in required.' });
  }
}
const signMember = id => jwt.sign({ role: 'user' }, process.env.JWT_SECRET, { subject: id, expiresIn: '7d', algorithm: 'HS256' });
const hashToken = value => createHash('sha256').update(value).digest('hex');
const sendEmail = async (to, subject, html) => {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) return false;
  const response = await fetch('https://api.resend.com/emails', { method:'POST', headers:{Authorization:'Bearer '+process.env.RESEND_API_KEY,'Content-Type':'application/json'}, body:JSON.stringify({from:process.env.EMAIL_FROM,to,subject,html}) });
  if (!response.ok) { console.error('Email provider rejected a message:', response.status); throw new Error('Email delivery is temporarily unavailable.'); }
  return true;
};
const hashToken = value => createHash('sha256').update(value).digest('hex');
const sendEmail = async (to, subject, html) => {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) return false;
  const response = await fetch('https://api.resend.com/emails', { method:'POST', headers:{Authorization:'Bearer '+process.env.RESEND_API_KEY,'Content-Type':'application/json'}, body:JSON.stringify({from:process.env.EMAIL_FROM,to,subject,html}) });
  if (!response.ok) { console.error('Email provider rejected a message:', response.status); throw new Error('Email delivery is temporarily unavailable.'); }
  return true;
};
const signAdmin = () => jwt.sign({ role: 'admin' }, process.env.JWT_SECRET, { subject: 'admin', expiresIn: '8h', algorithm: 'HS256' });

app.get('/api/health', asyncRoute(async (_req, res) => {
  await db.command({ ping: 1 });
  res.json({ ok: true, service: 'vidya-avidya-api', database: 'connected' });
}));

const authLimit = rateLimit({ windowMs: 900000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false });
app.post('/api/auth/register', authLimit, asyncRoute(async (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 80);
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (name.length < 2 || !/^\S+@\S+\.\S+$/.test(email) || password.length < 10 || password.length > 128) {
    return res.status(400).json({ error: 'Enter your name, a valid email, and a password between 10 and 128 characters.' });
  }
  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const verificationRequired = Boolean(process.env.RESEND_API_KEY && process.env.EMAIL_FROM);
    const result = await users.insertOne({ name, email, passwordHash, createdAt: new Date(), role: 'user', isVerified: !verificationRequired });
    if (verificationRequired) {
      const raw = randomBytes(32).toString('hex');
      await authTokens.insertOne({ tokenHash: hashToken(raw), userId: result.insertedId, type: 'verify', expiresAt: new Date(Date.now()+24*60*60*1000) });
      const link = appOrigin + '/verify.html?token=' + raw;
      await sendEmail(email, 'Verify your Vidya-Avidya account', '<p>Confirm your email address to activate your account.</p><p><a href="'+link+'">Verify email address</a></p><p>This link expires in 24 hours.</p>');
      return res.status(201).json({ verificationRequired:true, message:'Account created. Check your email for the verification link.' });
    }
    return res.status(201).json({ token: signMember(result.insertedId.toString()), user: { name, email }, verificationRequired:false });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: 'An account with this email already exists.' });
    throw error;
  }
}));
app.post('/api/auth/login', authLimit, asyncRoute(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const user = await users.findOne({ email });
  if (!user || !await bcrypt.compare(password, user.passwordHash)) return res.status(401).json({ error: 'Incorrect email or password.' });
  if (user.isVerified === false) return res.status(403).json({ error: 'Please verify your email before signing in.' });
  res.json({ token: signMember(user._id.toString()), user: { name: user.name, email: user.email } });
}));
app.get('/api/auth/me', member, asyncRoute(async (req, res) => {
  const user = await users.findOne({ _id: new ObjectId(req.memberId) }, { projection: { name: 1, email: 1 } });
  if (!user) return res.status(401).json({ error: 'Account not found.' });
  res.json({ user: { name: user.name, email: user.email } });
}));

app.post('/api/auth/verify', authLimit, asyncRoute(async (req,res) => {
  const raw=String(req.body?.token||''); if(!/^[a-f0-9]{64}$/.test(raw)) return res.status(400).json({error:'Invalid or expired verification link.'});
  const record=await authTokens.findOneAndDelete({tokenHash:hashToken(raw),type:'verify',expiresAt:{$gt:new Date()}});
  if(!record) return res.status(400).json({error:'This verification link is invalid or has expired.'});
  await users.updateOne({_id:record.userId},{$set:{isVerified:true,verifiedAt:new Date()}});
  const user=await users.findOne({_id:record.userId}); res.json({token:signMember(user._id.toString()),user:{name:user.name,email:user.email}});
}));
app.post('/api/auth/forgot-password', authLimit, asyncRoute(async(req,res)=>{
  const email=String(req.body?.email||'').trim().toLowerCase(), user=await users.findOne({email});
  if(user && process.env.RESEND_API_KEY && process.env.EMAIL_FROM){
    const raw=randomBytes(32).toString('hex');
    await authTokens.insertOne({tokenHash:hashToken(raw),userId:user._id,type:'reset',expiresAt:new Date(Date.now()+60*60*1000)});
    const link=appOrigin+'/reset-password.html?token='+raw;
    await sendEmail(email,'Reset your Vidya-Avidya password','<p>Use this secure link to reset your password.</p><p><a href="'+link+'">Reset password</a></p><p>This link expires in one hour. If you did not request this, ignore this email.</p>');
  }
  res.json({message:'If an account exists for that email, password reset instructions will be sent.'});
}));
app.post('/api/auth/reset-password', authLimit, asyncRoute(async(req,res)=>{
  const raw=String(req.body?.token||''), password=typeof req.body?.password==='string'?req.body.password:'';
  if(!/^[a-f0-9]{64}$/.test(raw)||password.length<10||password.length>128) return res.status(400).json({error:'Use a valid reset link and a password between 10 and 128 characters.'});
  const record=await authTokens.findOneAndDelete({tokenHash:hashToken(raw),type:'reset',expiresAt:{$gt:new Date()}});
  if(!record) return res.status(400).json({error:'This reset link is invalid or has expired.'});
  await users.updateOne({_id:record.userId},{$set:{passwordHash:await bcrypt.hash(password,12),passwordChangedAt:new Date()}});
  await authTokens.deleteMany({userId:record.userId,type:'reset'}); res.json({message:'Password updated. You can now sign in.'});
}));
app.get('/api/member/dashboard',member,asyncRoute(async(req,res)=>{
  const user=await users.findOne({_id:new ObjectId(req.memberId)},{projection:{name:1,email:1,createdAt:1,isVerified:1}});
  if(!user)return res.status(404).json({error:'Account not found.'});
  const [mine,pending,approved,rejected,history]=await Promise.all([
    files.find({'metadata.ownerId':req.memberId}).sort({uploadDate:-1}).limit(100).toArray(),
    files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'pending'}),
    files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'approved'}),
    files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'rejected'}),
    downloads.find({memberId:req.memberId}).sort({downloadedAt:-1}).limit(20).toArray()
  ]);
  res.json({user:{name:user.name,email:user.email,createdAt:user.createdAt,isVerified:user.isVerified!==false},stats:{uploads:mine.length,pending,approved,rejected},uploads:mine.map(x=>({id:x._id.toString(),name:x.metadata?.originalName||x.filename,category:x.metadata?.category,status:x.metadata?.status,reason:x.metadata?.rejectionReason||'',uploadedAt:x.uploadDate})),downloads:history.map(x=>({name:x.name,downloadedAt:x.downloadedAt}))});
}));
app.get('/api/member/downloads',member,asyncRoute(async(req,res)=>{
  const items=await downloads.find({memberId:req.memberId}).sort({downloadedAt:-1}).limit(100).toArray();res.json({downloads:items.map(x=>({name:x.name,downloadedAt:x.downloadedAt}))});
}));
app.get('/api/admin/overview',admin,asyncRoute(async(_req,res)=>{
  const [members,approved,pending,rejected,downloadsTotal]=await Promise.all([users.countDocuments({}),files.countDocuments({'metadata.status':'approved'}),files.countDocuments({'metadata.status':'pending'}),files.countDocuments({'metadata.status':'rejected'}),downloads.countDocuments({})]);
  res.json({members,approved,pending,rejected,downloads:downloadsTotal});
}));
app.get('/api/admin/members',admin,asyncRoute(async(req,res)=>{
  const page=Math.max(1,Math.min(10000,Number(req.query.page)||1)),limit=50;
  const list=await users.find({}, {projection:{name:1,email:1,createdAt:1,isVerified:1}}).sort({createdAt:-1}).skip((page-1)*limit).limit(limit).toArray();
  res.json({members:list.map(u=>({id:u._id.toString(),name:u.name,email:u.email,createdAt:u.createdAt,isVerified:u.isVerified!==false}))});
}));
app.delete('/api/admin/documents/:id',admin,asyncRoute(async(req,res)=>{
  if(!validId(req.params.id))return res.status(400).json({error:'Invalid document ID.'});
  const id=new ObjectId(req.params.id);const file=await files.findOne({_id:id});if(!file)return res.status(404).json({error:'Document not found.'});
  await bucket.delete(id);res.json({message:'Document permanently deleted.'});
}));


app.post('/api/auth/verify',authLimit,asyncRoute(async(req,res)=>{
 const raw=String(req.body?.token||'');if(!/^[a-f0-9]{64}$/.test(raw))return res.status(400).json({error:'Invalid or expired verification link.'});
 const record=await authTokens.findOneAndDelete({tokenHash:hashToken(raw),type:'verify',expiresAt:{$gt:new Date()}});
 if(!record)return res.status(400).json({error:'This verification link is invalid or has expired.'});
 await users.updateOne({_id:record.userId},{$set:{isVerified:true,verifiedAt:new Date()}});
 const user=await users.findOne({_id:record.userId});res.json({token:signMember(user._id.toString()),user:{name:user.name,email:user.email}});
}));
app.post('/api/auth/forgot-password',authLimit,asyncRoute(async(req,res)=>{
 const email=String(req.body?.email||'').trim().toLowerCase(),user=await users.findOne({email});
 if(user&&process.env.RESEND_API_KEY&&process.env.EMAIL_FROM){const raw=randomBytes(32).toString('hex');await authTokens.insertOne({tokenHash:hashToken(raw),userId:user._id,type:'reset',expiresAt:new Date(Date.now()+3600000)});const link=appOrigin+'/reset-password.html?token='+raw;await sendEmail(email,'Reset your Vidya-Avidya password','<p><a href="'+link+'">Reset password</a></p><p>This link expires in one hour.</p>');}
 res.json({message:'If an account exists for that email, password reset instructions will be sent.'});
}));
app.post('/api/auth/reset-password',authLimit,asyncRoute(async(req,res)=>{
 const raw=String(req.body?.token||''),password=typeof req.body?.password==='string'?req.body.password:'';
 if(!/^[a-f0-9]{64}$/.test(raw)||password.length<10||password.length>128)return res.status(400).json({error:'Use a valid reset link and a password between 10 and 128 characters.'});
 const record=await authTokens.findOneAndDelete({tokenHash:hashToken(raw),type:'reset',expiresAt:{$gt:new Date()}});
 if(!record)return res.status(400).json({error:'This reset link is invalid or has expired.'});
 await users.updateOne({_id:record.userId},{$set:{passwordHash:await bcrypt.hash(password,12),passwordChangedAt:new Date()}});
 await authTokens.deleteMany({userId:record.userId,type:'reset'});res.json({message:'Password updated. You can now sign in.'});
}));
app.get('/api/member/dashboard',member,asyncRoute(async(req,res)=>{
 const user=await users.findOne({_id:new ObjectId(req.memberId)},{projection:{name:1,email:1,createdAt:1,isVerified:1}});if(!user)return res.status(404).json({error:'Account not found.'});
 const [mine,pending,approved,rejected,history]=await Promise.all([files.find({'metadata.ownerId':req.memberId}).sort({uploadDate:-1}).limit(100).toArray(),files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'pending'}),files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'approved'}),files.countDocuments({'metadata.ownerId':req.memberId,'metadata.status':'rejected'}),downloads.find({memberId:req.memberId}).sort({downloadedAt:-1}).limit(20).toArray()]);
 res.json({user:{name:user.name,email:user.email,createdAt:user.createdAt,isVerified:user.isVerified!==false},stats:{uploads:mine.length,pending,approved,rejected},uploads:mine.map(x=>({id:x._id.toString(),name:x.metadata?.originalName||x.filename,category:x.metadata?.category,status:x.metadata?.status,reason:x.metadata?.rejectionReason||'',uploadedAt:x.uploadDate})),downloads:history.map(x=>({name:x.name,downloadedAt:x.downloadedAt}))});
}));
app.get('/api/admin/overview',admin,asyncRoute(async(_req,res)=>{
 const [members,approved,pending,rejected,downloadCount]=await Promise.all([users.countDocuments({}),files.countDocuments({'metadata.status':'approved'}),files.countDocuments({'metadata.status':'pending'}),files.countDocuments({'metadata.status':'rejected'}),downloads.countDocuments({})]);res.json({members,approved,pending,rejected,downloads:downloadCount});
}));
app.get('/api/admin/members',admin,asyncRoute(async(req,res)=>{
 const page=Math.max(1,Number(req.query.page)||1),list=await users.find({}, {projection:{name:1,email:1,createdAt:1,isVerified:1}}).sort({createdAt:-1}).skip((page-1)*50).limit(50).toArray();res.json({members:list.map(u=>({id:u._id.toString(),name:u.name,email:u.email,createdAt:u.createdAt,isVerified:u.isVerified!==false}))});
}));
app.delete('/api/admin/documents/:id',admin,asyncRoute(async(req,res)=>{
 if(!validId(req.params.id))return res.status(400).json({error:'Invalid document ID.'});const id=new ObjectId(req.params.id);if(!await files.findOne({_id:id}))return res.status(404).json({error:'Document not found.'});await bucket.delete(id);res.json({message:'Document permanently deleted.'});
}));

app.get('/api/admin/me', admin, (_req, res) => res.json({ role: 'admin' }));
app.post('/api/admin/login', rateLimit({ windowMs: 900000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false }), asyncRoute(async (req, res) => {
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH)) return res.status(401).json({ error: 'Incorrect password.' });
  res.json({ token: signAdmin() });
}));

app.get('/api/documents', member, asyncRoute(async (req, res) => {
  const category = String(req.query.category || '').toLowerCase();
  if (category && !CATS.has(category)) return res.status(400).json({ error: 'Invalid category.' });
  const page = Math.max(1, Math.min(10000, Number(req.query.page) || 1));
  const limit = 30;
  const q = String(req.query.q || '').trim().slice(0, 100);
  const sortKey = String(req.query.sort || 'newest');
  const filter = { 'metadata.status': 'approved' };
  if (category) filter['metadata.category'] = category;
  if (q) {
    const escaped = q.replaceAll('\\\\','\\\\\\\\').replaceAll('.','\\\\.').replaceAll('*','\\\\*').replaceAll('+','\\\\+').replaceAll('?','\\\\?').replaceAll('^','\\\\^').replaceAll('
    filter.$or = [
      { filename: { $regex: escaped, $options: 'i' } },
      { 'metadata.originalName': { $regex: escaped, $options: 'i' } },
      { 'metadata.description': { $regex: escaped, $options: 'i' } },
      { 'metadata.authorName': { $regex: escaped, $options: 'i' } }
    ];
  }
  const sort = sortKey === 'oldest' ? { uploadDate: 1 } : sortKey === 'name' ? { 'metadata.originalName': 1 } : { uploadDate: -1 };
  const [documents, total] = await Promise.all([
    files.find(filter).sort(sort).skip((page - 1) * limit).limit(limit).toArray(),
    files.countDocuments(filter)
  ]);
  res.json({
    documents: documents.map(file => ({
      id: file._id.toString(), name: file.metadata?.originalName || file.filename,
      category: file.metadata?.category, mimeType: file.metadata?.mimeType,
      description: file.metadata?.description || '', authorName: file.metadata?.authorName || '',
      size: file.length, uploadedAt: file.uploadDate, url: '/api/documents/' + file._id + '/content'
    })),
    page, total, pages: Math.ceil(total / limit)
  });
}));

function validFileSignature(file, extension) {
  const b = file.buffer;
  if (extension === 'pdf') return b.subarray(0, 5).toString() === '%PDF-';
  if (extension === 'png') return b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (extension === 'jpg' || extension === 'jpeg') return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (extension === 'webp') return b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP';
  if (extension === 'docx') return b[0] === 0x50 && b[1] === 0x4b;
  return false;
}
app.post('/api/documents', member, upload.single('file'), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a file to upload.' });
  const category = String(req.body?.category || '').toLowerCase();
  if (!CATS.has(category)) return res.status(400).json({ error: 'Choose a valid subject.' });
  const name = req.file.originalname.replace(/[\\/\0]/g, '_').replace(/[\r\n]/g, '').slice(0, 180);
  const extension = name.split('.').pop().toLowerCase();
  if (!MIME_BY_EXT[extension] || MIME_BY_EXT[extension] !== req.file.mimetype || !validFileSignature(req.file, extension)) {
    return res.status(400).json({ error: 'The file content does not match its file type. Please upload a valid PDF, image or DOCX.' });
  }
  const stream = bucket.openUploadStream(name, {
    contentType: MIME_BY_EXT[extension],
    metadata: { originalName: name, category, mimeType: MIME_BY_EXT[extension], status: 'pending', submittedAt: new Date(), ownerId: req.memberId, authorName: String(req.body?.authorName||'').trim().slice(0,80), description: String(req.body?.description||'').trim().slice(0,500) }
  });
  try {
    await pipeline(Readable.from(req.file.buffer), stream);
    res.status(201).json({ id: stream.id.toString(), status: 'pending', message: 'Submitted for administrator approval.' });
  } catch (error) {
    console.error('Document upload failed:', error.message);
    try { if (stream.id) await bucket.delete(stream.id); } catch {}
    throw error;
  }
}));

async function sendDocument(req, res, adminOnly = false) {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const query = { _id: new ObjectId(req.params.id) };
  if (!adminOnly) query['metadata.status'] = 'approved';
  const file = await files.findOne(query);
  if (!file) return res.status(404).json({ error: 'Document not found.' });
  if (!adminOnly) await downloads.insertOne({memberId:req.memberId,documentId:file._id,name:file.metadata?.originalName||file.filename,downloadedAt:new Date()});
  const mime = TYPES.has(file.metadata?.mimeType) ? file.metadata.mimeType : 'application/octet-stream';
  const filename = String(file.metadata?.originalName || file.filename || 'document').replace(/[\r\n"]/g, '_');
  res.set({
    'Content-Type': mime,
    'Content-Disposition': "inline; filename*=UTF-8''" + encodeURIComponent(filename),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, no-store'
  });
  await pipeline(bucket.openDownloadStream(file._id), res);
}
app.get('/api/documents/:id/content', member, asyncRoute((req, res) => sendDocument(req, res, false)));
app.get('/api/admin/documents/:id/content', admin, asyncRoute((req, res) => sendDocument(req, res, true)));
app.get('/api/admin/pending', admin, asyncRoute(async (_req, res) => {
  const documents = await files.find({ 'metadata.status': 'pending' }).sort({ uploadDate: 1 }).limit(100).toArray();
  res.json({ documents: documents.map(file => ({
    id: file._id.toString(), name: file.metadata?.originalName || file.filename,
    category: file.metadata?.category, mimeType: file.metadata?.mimeType,
    size: file.length, uploadedAt: file.uploadDate
  })) });
}));
app.patch('/api/admin/documents/:id', admin, asyncRoute(async (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const action = req.body?.action;
  if (!['approve', 'reject'].includes(action)) return res.status(400).json({ error: 'Action must be approve or reject.' });
  const rejectionReason=String(req.body?.reason||'').trim().slice(0,500);
  if(action==='reject'&&rejectionReason.length<3)return res.status(400).json({error:'Please provide a rejection reason (at least 3 characters).'});
  const id = new ObjectId(req.params.id);
  const file = await files.findOne({ _id: id, 'metadata.status': 'pending' });
  if (!file) return res.status(404).json({ error: 'Pending document not found.' });
  if (action === 'approve') {
    await files.updateOne({ _id: id, 'metadata.status': 'pending' }, { $set: { 'metadata.status': 'approved', 'metadata.reviewedAt': new Date() } });
    return res.json({ message: 'Approved and published.' });
  }
  await files.updateOne({_id:id,'metadata.status':'pending'},{$set:{'metadata.status':'rejected','metadata.rejectionReason':rejectionReason,'metadata.reviewedAt':new Date()}});
  res.json({ message: 'Submission rejected. The member can see the reason in their dashboard.' });
}));

app.use((error, _req, res, _next) => {
  console.error('Request error:', error.message);
  if (res.headersSent) return res.end();
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Maximum file size is ' + MAX_MB + ' MB.' });
  }
  if (error.message === 'Origin not allowed') return res.status(403).json({ error: 'Origin not allowed.' });
  const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  res.status(status).json({ error: status === 500 ? 'A server error occurred. Please try again.' : error.message });
});

const server = app.listen(PORT, () => console.log('Vidya-Avidya API listening on ' + PORT));
async function shutdown(signal) {
  console.log(signal + ' received; closing Vidya-Avidya API.');
  server.close(async () => {
    try { await client.close(); process.exit(0); }
    catch (error) { console.error('Shutdown error:', error.message); process.exit(1); }
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
,'\\\\
    filter.$or = [
      { filename: { $regex: escaped, $options: 'i' } },
      { 'metadata.originalName': { $regex: escaped, $options: 'i' } },
      { 'metadata.description': { $regex: escaped, $options: 'i' } },
      { 'metadata.authorName': { $regex: escaped, $options: 'i' } }
    ];
  }
  const sort = sortKey === 'oldest' ? { uploadDate: 1 } : sortKey === 'name' ? { 'metadata.originalName': 1 } : { uploadDate: -1 };
  const [documents, total] = await Promise.all([
    files.find(filter).sort(sort).skip((page - 1) * limit).limit(limit).toArray(),
    files.countDocuments(filter)
  ]);
  res.json({
    documents: documents.map(file => ({
      id: file._id.toString(), name: file.metadata?.originalName || file.filename,
      category: file.metadata?.category, mimeType: file.metadata?.mimeType,
      description: file.metadata?.description || '', authorName: file.metadata?.authorName || '',
      size: file.length, uploadedAt: file.uploadDate, url: '/api/documents/' + file._id + '/content'
    })),
    page, total, pages: Math.ceil(total / limit)
  });
}));

function validFileSignature(file, extension) {
  const b = file.buffer;
  if (extension === 'pdf') return b.subarray(0, 5).toString() === '%PDF-';
  if (extension === 'png') return b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (extension === 'jpg' || extension === 'jpeg') return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (extension === 'webp') return b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP';
  if (extension === 'docx') return b[0] === 0x50 && b[1] === 0x4b;
  return false;
}
app.post('/api/documents', member, upload.single('file'), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a file to upload.' });
  const category = String(req.body?.category || '').toLowerCase();
  if (!CATS.has(category)) return res.status(400).json({ error: 'Choose a valid subject.' });
  const name = req.file.originalname.replace(/[\\/\0]/g, '_').replace(/[\r\n]/g, '').slice(0, 180);
  const extension = name.split('.').pop().toLowerCase();
  if (!MIME_BY_EXT[extension] || MIME_BY_EXT[extension] !== req.file.mimetype || !validFileSignature(req.file, extension)) {
    return res.status(400).json({ error: 'The file content does not match its file type. Please upload a valid PDF, image or DOCX.' });
  }
  const stream = bucket.openUploadStream(name, {
    contentType: MIME_BY_EXT[extension],
    metadata: { originalName: name, category, mimeType: MIME_BY_EXT[extension], status: 'pending', submittedAt: new Date(), ownerId: req.memberId, authorName: String(req.body?.authorName||'').trim().slice(0,80), description: String(req.body?.description||'').trim().slice(0,500) }
  });
  try {
    await pipeline(Readable.from(req.file.buffer), stream);
    res.status(201).json({ id: stream.id.toString(), status: 'pending', message: 'Submitted for administrator approval.' });
  } catch (error) {
    console.error('Document upload failed:', error.message);
    try { if (stream.id) await bucket.delete(stream.id); } catch {}
    throw error;
  }
}));

async function sendDocument(req, res, adminOnly = false) {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const query = { _id: new ObjectId(req.params.id) };
  if (!adminOnly) query['metadata.status'] = 'approved';
  const file = await files.findOne(query);
  if (!file) return res.status(404).json({ error: 'Document not found.' });
  if (!adminOnly) await downloads.insertOne({memberId:req.memberId,documentId:file._id,name:file.metadata?.originalName||file.filename,downloadedAt:new Date()});
  const mime = TYPES.has(file.metadata?.mimeType) ? file.metadata.mimeType : 'application/octet-stream';
  const filename = String(file.metadata?.originalName || file.filename || 'document').replace(/[\r\n"]/g, '_');
  res.set({
    'Content-Type': mime,
    'Content-Disposition': "inline; filename*=UTF-8''" + encodeURIComponent(filename),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, no-store'
  });
  await pipeline(bucket.openDownloadStream(file._id), res);
}
app.get('/api/documents/:id/content', member, asyncRoute((req, res) => sendDocument(req, res, false)));
app.get('/api/admin/documents/:id/content', admin, asyncRoute((req, res) => sendDocument(req, res, true)));
app.get('/api/admin/pending', admin, asyncRoute(async (_req, res) => {
  const documents = await files.find({ 'metadata.status': 'pending' }).sort({ uploadDate: 1 }).limit(100).toArray();
  res.json({ documents: documents.map(file => ({
    id: file._id.toString(), name: file.metadata?.originalName || file.filename,
    category: file.metadata?.category, mimeType: file.metadata?.mimeType,
    size: file.length, uploadedAt: file.uploadDate
  })) });
}));
app.patch('/api/admin/documents/:id', admin, asyncRoute(async (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const action = req.body?.action;
  if (!['approve', 'reject'].includes(action)) return res.status(400).json({ error: 'Action must be approve or reject.' });
  const rejectionReason=String(req.body?.reason||'').trim().slice(0,500);
  if(action==='reject'&&rejectionReason.length<3)return res.status(400).json({error:'Please provide a rejection reason (at least 3 characters).'});
  const id = new ObjectId(req.params.id);
  const file = await files.findOne({ _id: id, 'metadata.status': 'pending' });
  if (!file) return res.status(404).json({ error: 'Pending document not found.' });
  if (action === 'approve') {
    await files.updateOne({ _id: id, 'metadata.status': 'pending' }, { $set: { 'metadata.status': 'approved', 'metadata.reviewedAt': new Date() } });
    return res.json({ message: 'Approved and published.' });
  }
  await files.updateOne({_id:id,'metadata.status':'pending'},{$set:{'metadata.status':'rejected','metadata.rejectionReason':rejectionReason,'metadata.reviewedAt':new Date()}});
  res.json({ message: 'Submission rejected. The member can see the reason in their dashboard.' });
}));

app.use((error, _req, res, _next) => {
  console.error('Request error:', error.message);
  if (res.headersSent) return res.end();
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Maximum file size is ' + MAX_MB + ' MB.' });
  }
  if (error.message === 'Origin not allowed') return res.status(403).json({ error: 'Origin not allowed.' });
  const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  res.status(status).json({ error: status === 500 ? 'A server error occurred. Please try again.' : error.message });
});

const server = app.listen(PORT, () => console.log('Vidya-Avidya API listening on ' + PORT));
async function shutdown(signal) {
  console.log(signal + ' received; closing Vidya-Avidya API.');
  server.close(async () => {
    try { await client.close(); process.exit(0); }
    catch (error) { console.error('Shutdown error:', error.message); process.exit(1); }
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
).replaceAll('{','\\\\{').replaceAll('}','\\\\}').replaceAll('(','\\\\(').replaceAll(')','\\\\)').replaceAll('|','\\\\|').replaceAll('[','\\\\[').replaceAll(']','\\\\]');
    filter.$or = [
      { filename: { $regex: escaped, $options: 'i' } },
      { 'metadata.originalName': { $regex: escaped, $options: 'i' } },
      { 'metadata.description': { $regex: escaped, $options: 'i' } },
      { 'metadata.authorName': { $regex: escaped, $options: 'i' } }
    ];
  }
  const sort = sortKey === 'oldest' ? { uploadDate: 1 } : sortKey === 'name' ? { 'metadata.originalName': 1 } : { uploadDate: -1 };
  const [documents, total] = await Promise.all([
    files.find(filter).sort(sort).skip((page - 1) * limit).limit(limit).toArray(),
    files.countDocuments(filter)
  ]);
  res.json({
    documents: documents.map(file => ({
      id: file._id.toString(), name: file.metadata?.originalName || file.filename,
      category: file.metadata?.category, mimeType: file.metadata?.mimeType,
      description: file.metadata?.description || '', authorName: file.metadata?.authorName || '',
      size: file.length, uploadedAt: file.uploadDate, url: '/api/documents/' + file._id + '/content'
    })),
    page, total, pages: Math.ceil(total / limit)
  });
}));

function validFileSignature(file, extension) {
  const b = file.buffer;
  if (extension === 'pdf') return b.subarray(0, 5).toString() === '%PDF-';
  if (extension === 'png') return b.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  if (extension === 'jpg' || extension === 'jpeg') return b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
  if (extension === 'webp') return b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP';
  if (extension === 'docx') return b[0] === 0x50 && b[1] === 0x4b;
  return false;
}
app.post('/api/documents', member, upload.single('file'), asyncRoute(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Choose a file to upload.' });
  const category = String(req.body?.category || '').toLowerCase();
  if (!CATS.has(category)) return res.status(400).json({ error: 'Choose a valid subject.' });
  const name = req.file.originalname.replace(/[\\/\0]/g, '_').replace(/[\r\n]/g, '').slice(0, 180);
  const extension = name.split('.').pop().toLowerCase();
  if (!MIME_BY_EXT[extension] || MIME_BY_EXT[extension] !== req.file.mimetype || !validFileSignature(req.file, extension)) {
    return res.status(400).json({ error: 'The file content does not match its file type. Please upload a valid PDF, image or DOCX.' });
  }
  const stream = bucket.openUploadStream(name, {
    contentType: MIME_BY_EXT[extension],
    metadata: { originalName: name, category, mimeType: MIME_BY_EXT[extension], status: 'pending', submittedAt: new Date(), ownerId: req.memberId, authorName: String(req.body?.authorName||'').trim().slice(0,80), description: String(req.body?.description||'').trim().slice(0,500) }
  });
  try {
    await pipeline(Readable.from(req.file.buffer), stream);
    res.status(201).json({ id: stream.id.toString(), status: 'pending', message: 'Submitted for administrator approval.' });
  } catch (error) {
    console.error('Document upload failed:', error.message);
    try { if (stream.id) await bucket.delete(stream.id); } catch {}
    throw error;
  }
}));

async function sendDocument(req, res, adminOnly = false) {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const query = { _id: new ObjectId(req.params.id) };
  if (!adminOnly) query['metadata.status'] = 'approved';
  const file = await files.findOne(query);
  if (!file) return res.status(404).json({ error: 'Document not found.' });
  if (!adminOnly) await downloads.insertOne({memberId:req.memberId,documentId:file._id,name:file.metadata?.originalName||file.filename,downloadedAt:new Date()});
  const mime = TYPES.has(file.metadata?.mimeType) ? file.metadata.mimeType : 'application/octet-stream';
  const filename = String(file.metadata?.originalName || file.filename || 'document').replace(/[\r\n"]/g, '_');
  res.set({
    'Content-Type': mime,
    'Content-Disposition': "inline; filename*=UTF-8''" + encodeURIComponent(filename),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, no-store'
  });
  await pipeline(bucket.openDownloadStream(file._id), res);
}
app.get('/api/documents/:id/content', member, asyncRoute((req, res) => sendDocument(req, res, false)));
app.get('/api/admin/documents/:id/content', admin, asyncRoute((req, res) => sendDocument(req, res, true)));
app.get('/api/admin/pending', admin, asyncRoute(async (_req, res) => {
  const documents = await files.find({ 'metadata.status': 'pending' }).sort({ uploadDate: 1 }).limit(100).toArray();
  res.json({ documents: documents.map(file => ({
    id: file._id.toString(), name: file.metadata?.originalName || file.filename,
    category: file.metadata?.category, mimeType: file.metadata?.mimeType,
    size: file.length, uploadedAt: file.uploadDate
  })) });
}));
app.patch('/api/admin/documents/:id', admin, asyncRoute(async (req, res) => {
  if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid document ID.' });
  const action = req.body?.action;
  if (!['approve', 'reject'].includes(action)) return res.status(400).json({ error: 'Action must be approve or reject.' });
  const rejectionReason=String(req.body?.reason||'').trim().slice(0,500);
  if(action==='reject'&&rejectionReason.length<3)return res.status(400).json({error:'Please provide a rejection reason (at least 3 characters).'});
  const id = new ObjectId(req.params.id);
  const file = await files.findOne({ _id: id, 'metadata.status': 'pending' });
  if (!file) return res.status(404).json({ error: 'Pending document not found.' });
  if (action === 'approve') {
    await files.updateOne({ _id: id, 'metadata.status': 'pending' }, { $set: { 'metadata.status': 'approved', 'metadata.reviewedAt': new Date() } });
    return res.json({ message: 'Approved and published.' });
  }
  await files.updateOne({_id:id,'metadata.status':'pending'},{$set:{'metadata.status':'rejected','metadata.rejectionReason':rejectionReason,'metadata.reviewedAt':new Date()}});
  res.json({ message: 'Submission rejected. The member can see the reason in their dashboard.' });
}));

app.use((error, _req, res, _next) => {
  console.error('Request error:', error.message);
  if (res.headersSent) return res.end();
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'Maximum file size is ' + MAX_MB + ' MB.' });
  }
  if (error.message === 'Origin not allowed') return res.status(403).json({ error: 'Origin not allowed.' });
  const status = Number.isInteger(error.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  res.status(status).json({ error: status === 500 ? 'A server error occurred. Please try again.' : error.message });
});

const server = app.listen(PORT, () => console.log('Vidya-Avidya API listening on ' + PORT));
async function shutdown(signal) {
  console.log(signal + ' received; closing Vidya-Avidya API.');
  server.close(async () => {
    try { await client.close(); process.exit(0); }
    catch (error) { console.error('Shutdown error:', error.message); process.exit(1); }
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
