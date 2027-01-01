import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { MongoClient, GridFSBucket, ObjectId } from 'mongodb';
import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } from '@aws-sdk/client-s3';
import { Readable } from 'node:stream';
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
  gif: 'image/gif',
  bmp: 'image/bmp',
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
  methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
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
    return callback(new Error('Allowed formats: PDF, JPG, PNG, WEBP, GIF, BMP and DOCX. SVG and unsupported formats are not accepted for security and compatibility.'));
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
const bookmarks = db.collection('bookmarks');
const bucket = new GridFSBucket(db, { bucketName: 'documents' });
const files = db.collection('documents.files');
const dbbyteConfig = ['DBBYTE_ACCESS_KEY_ID', 'DBBYTE_SECRET_ACCESS_KEY', 'DBBYTE_BUCKET'];
const dbbyteConfigured = dbbyteConfig.every(key => Boolean(process.env[key]));
if (dbbyteConfig.some(key => Boolean(process.env[key])) && !dbbyteConfigured) {
  throw new Error('Configure all DBByte variables together: ' + dbbyteConfig.join(', '));
}
const dbbyte = dbbyteConfigured ? new S3Client({
  region: 'us-west-1',
  endpoint: 'https://s3.dbbyte.com',
  forcePathStyle: true,
  credentials: { accessKeyId: process.env.DBBYTE_ACCESS_KEY_ID, secretAccessKey: process.env.DBBYTE_SECRET_ACCESS_KEY }
}) : null;
const dbbyteBucket = process.env.DBBYTE_BUCKET;
await Promise.all([
  files.createIndex({ 'metadata.status': 1, 'metadata.category': 1, uploadDate: -1 }),
  users.createIndex({ email: 1 }, { unique: true }),
  authTokens.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
  downloads.createIndex({ memberId: 1, downloadedAt: -1 }),
  bookmarks.createIndex({ memberId: 1, documentId: 1 }, { unique: true }),
  bookmarks.createIndex({ memberId: 1, savedAt: -1 }),
]);

const validId = id => ObjectId.isValid(id) && String(new ObjectId(id)) === id;
function readToken(req) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(header);
  const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(part => {
    const index = part.indexOf('=');
    return index < 0 ? ['', ''] : [part.slice(0, index).trim(), decodeURIComponent(part.slice(index + 1).trim())];
  }).filter(([key]) => key));
  const token = req.adminCookieAuth ? cookies['__Host-va_admin'] : match?.[1];
  if (!token) throw new Error('Missing token');
  return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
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
    req.adminCookieAuth = true;
    const payload = readToken(req);
    if (payload.role !== 'admin' || payload.sub !== 'admin') throw new Error('Invalid administrator token');
    return next();
  } catch {
    return res.status(401).json({ error: 'Administrator sign-in required.' });
  }
}
function adminCsrf(req, res, next) {
  const origin = (req.headers.origin || '').replace(/\/+$/, '');
  if (!origin || !origins.has(origin)) return res.status(403).json({ error: 'Request origin not allowed.' });
  return next();
}
const signMember = id => jwt.sign({ role: 'user' }, process.env.JWT_SECRET, { subject: id, expiresIn: '7d', algorithm: 'HS256' });
const hashToken = value => createHash('sha256').update(value).digest('hex');
const blockedEmailDomains = new Set(['example.com','example.net','example.org','example.edu','test.com','test.org','localhost','mailinator.com','mailinator.net','guerrillamail.com','10minutemail.com','tempmail.com','temp-mail.org','temp-mail.io','throwawaymail.com','yopmail.com','getnada.com','emailondeck.com','dispostable.com','sharklasers.com','grr.la','trashmail.com','maildrop.cc','moakt.com','mintemail.com','mohmal.com','fakeinbox.com','mailnesia.com','burnermail.io']);
function validEmailAddress(value) {
  if (typeof value !== 'string' || value.length > 254 || /[\s<>(),;:\[\]\\]/.test(value)) return false;
  const parts = value.toLowerCase().split('@');
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  if (!local || local.length > 64 || !domain || !domain.includes('.') || domain.length > 253) return false;
  if (!/^[a-z0-9.!#$%&'*+\/=?^_`{|}~-]+$/i.test(local) || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  const labels = domain.split('.');
  if (labels.some(label => !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label))) return false;
  return labels[labels.length - 1].length >= 2 && !blockedEmailDomains.has(domain) && !domain.endsWith('.invalid');
}
function strongPassword(value) {
  return typeof value === 'string' && value.length >= 12 && value.length <= 128 && /[a-z]/.test(value) && /[A-Z]/.test(value) && /\d/.test(value) && /[^A-Za-z0-9]/.test(value);
}
const sendEmail = async (to, subject, html) => {
  if (!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) return false;
  const response = await fetch('https://api.resend.com/emails', { method:'POST', headers:{Authorization:'Bearer '+process.env.RESEND_API_KEY,'Content-Type':'application/json'}, body:JSON.stringify({from:process.env.EMAIL_FROM,to,subject,html}) });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 1200);
    console.error('Email provider rejected a message:', response.status, detail);
    throw new Error('Email delivery is temporarily unavailable.');
  }
  return true;
};
const signAdmin = () => jwt.sign({ role: 'admin' }, process.env.JWT_SECRET, { subject: 'admin', expiresIn: '8h', algorithm: 'HS256' });

app.get('/api/health', asyncRoute(async (_req, res) => {
  await db.command({ ping: 1 });
  res.json({ ok: true, service: 'vidya-avidya-api', database: 'connected' });
}));

const authLimit = rateLimit({ windowMs: 900000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false });
async function issueVerificationEmail(user) {
  const raw = randomBytes(32).toString('hex');
  await authTokens.deleteMany({ userId: user._id, type: 'verify' });
  await authTokens.insertOne({ tokenHash: hashToken(raw), userId: user._id, type: 'verify', expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000) });
  const link = appOrigin + '/verify-email.html?token=' + raw;
  const html = '<div style="font-family:Arial,sans-serif;line-height:1.6;color:#17233d;max-width:560px;margin:auto"><h2>Verify your Vidya-Avidya email</h2><p>Hello ' + String(user.name).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])) + ',</p><p>Confirm that this email address belongs to you to activate your account.</p><p><a href="' + link + '" style="display:inline-block;background:#b99a5b;color:#17233d;padding:12px 20px;text-decoration:none;border-radius:8px;font-weight:bold">Verify email address</a></p><p>This link expires in 24 hours and can be used once. If you did not create this account, ignore this message.</p></div>';
  const sent = await sendEmail(user.email, 'Verify your Vidya-Avidya account', html);
  if (!sent) throw new Error('Email delivery is not configured.');
}
app.post('/api/auth/register', authLimit, asyncRoute(async (req, res) => {
  const name = String(req.body?.name || '').trim().slice(0, 80);
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  if (name.length < 2 || !validEmailAddress(email)) return res.status(400).json({ error: 'Enter a valid email address. Temporary, disposable and example/test email domains are not accepted.' });
  if (!strongPassword(password)) return res.status(400).json({ error: 'Password must be 12–128 characters and include uppercase and lowercase letters, a number and a symbol.' });
  try {
    const result = await users.insertOne({ name, email, passwordHash: await bcrypt.hash(password, 12), createdAt: new Date(), role: 'user', isVerified: false });
    const user = { _id: result.insertedId, name, email };
    try {
      await issueVerificationEmail(user);
      return res.status(201).json({ verificationRequired: true, message: 'Account created. Check your inbox and spam folder for a verification link. You must verify your email before signing in.' });
    } catch (error) {
      console.error('Registration verification email failed:', error.message);
      return res.status(503).json({ verificationRequired: true, error: 'Your account was created but the verification email could not be sent. Use Resend verification email below after the email service is configured.' });
    }
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: 'An account with this email already exists. If it is not verified, request a new verification email.' });
    throw error;
  }
}));
app.post('/api/auth/resend-verification', authLimit, asyncRoute(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!validEmailAddress(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  const user = await users.findOne({ email, isVerified: { $ne: true } });
  if (user) {
    try { await issueVerificationEmail(user); }
    catch (error) { console.error('Verification resend failed:', error.message); return res.status(503).json({ error: 'We could not send the verification email. Please try again later.' }); }
  }
  return res.json({ message: 'If this address has an unverified account, a new verification link has been sent. Check your inbox and spam folder.' });
}));
app.post('/api/auth/login', authLimit, asyncRoute(async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const user = await users.findOne({ email });
  if (!user || !await bcrypt.compare(password, user.passwordHash)) return res.status(401).json({ error: 'Incorrect email or password.' });
  if (user.isVerified !== true) return res.status(403).json({ error: 'Please verify your email address before signing in. Use the resend verification option if the email has not arrived.', verificationRequired: true });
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
  const email=String(req.body?.email||'').trim().toLowerCase();
  if(!email || email.length>254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({error:'Enter a valid email address.'});
  }
  if(!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) {
    console.error('Password reset unavailable: RESEND_API_KEY or EMAIL_FROM is not configured.');
    return res.status(503).json({error:'Password reset email is temporarily unavailable. Please contact support.'});
  }
  const user=await users.findOne({email});
  if(user) {
    const raw=randomBytes(32).toString('hex');
    await authTokens.deleteMany({userId:user._id,type:'reset'});
    await authTokens.insertOne({tokenHash:hashToken(raw),userId:user._id,type:'reset',expiresAt:new Date(Date.now()+60*60*1000)});
    const link=appOrigin+'/reset-password.html?token='+raw;
    try {
      const sent=await sendEmail(email,'Reset your Vidya-Avidya password','<p>Use this secure link to reset your password.</p><p><a href="'+link+'">Reset password</a></p><p>This link expires in one hour. If you did not request this, ignore this email.</p>');
      if(!sent) throw new Error('Email provider is not configured.');
    } catch(error) {
      await authTokens.deleteMany({userId:user._id,type:'reset'});
      console.error('Password reset email could not be sent:',error.message);
      return res.status(503).json({error:'We could not send the reset email. Please try again later or contact support.'});
    }
  }
  res.json({message:'If an account exists for that email, password reset instructions will be sent. Check your inbox and spam folder.'});
}));
app.post('/api/auth/reset-password', authLimit, asyncRoute(async(req,res)=>{
  const raw=String(req.body?.token||''), password=typeof req.body?.password==='string'?req.body.password:'';
  if(!/^[a-f0-9]{64}$/.test(raw)||!strongPassword(password)) return res.status(400).json({error:'Use a valid reset link and a password of 12–128 characters with uppercase and lowercase letters, a number and a symbol.'});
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
app.delete('/api/member/documents/:id',member,asyncRoute(async(req,res)=>{
  if(!validId(req.params.id))return res.status(400).json({error:'Invalid submission ID.'});
  const id=new ObjectId(req.params.id);
  const file=await files.findOne({_id:id,'metadata.ownerId':req.memberId});
  if(!file)return res.status(404).json({error:'Your submission was not found. You can delete only your own submissions.'});
  // Remove the stored object first. Keep metadata intact if storage deletion fails.
  if(file.metadata?.storageProvider==='dbbyte'){
    if(!dbbyteConfigured)return res.status(503).json({error:'File storage is temporarily unavailable. Please try again later.'});
    await dbbyte.send(new DeleteObjectCommand({Bucket:dbbyteBucket,Key:file.metadata.storageKey}));
  }else{
    await bucket.delete(id);
  }
  await files.deleteOne({_id:id,'metadata.ownerId':req.memberId});
  await Promise.all([
    bookmarks.deleteMany({documentId:id}),
    downloads.deleteMany({documentId:id})
  ]);
  res.json({deleted:true,message:'Your submission and its stored file have been permanently deleted.'});
}));
app.get('/api/member/profile',member,asyncRoute(async(req,res)=>{
 const memberId=req.memberId;
 const [user,reads,saved,uploads,categoryRows,recentReads]=await Promise.all([
  users.findOne({_id:new ObjectId(memberId)},{projection:{name:1,email:1,createdAt:1}}),
  downloads.countDocuments({memberId}),
  bookmarks.countDocuments({memberId}),
  files.countDocuments({'metadata.ownerId':memberId}),
  downloads.aggregate([
   {$match:{memberId}},
   {$lookup:{from:'documents.files',localField:'documentId',foreignField:'_id',as:'doc'}},
   {$unwind:'$doc'},
   {$match:{'doc.metadata.status':'approved'}},
   {$group:{_id:'$doc.metadata.category',count:{$sum:1}}},
   {$sort:{count:-1}}
  ]).toArray(),
  downloads.find({memberId}).sort({downloadedAt:-1}).limit(8).toArray()
 ]);
 if(!user)return res.status(404).json({error:'Account not found.'});
 const topCategory=categoryRows[0]?._id;
 const excluded=[...new Set(recentReads.map(x=>x.documentId?.toString()).filter(Boolean))].map(x=>new ObjectId(x));
 const savedRows=await bookmarks.find({memberId},{projection:{documentId:1}}).limit(200).toArray();
 const excludedIds=[...new Map([...excluded,...savedRows.map(x=>x.documentId)].map(x=>[x.toString(),x])).values()];
 const recommendationFilter={'metadata.status':'approved'};
 if(topCategory)recommendationFilter['metadata.category']=topCategory;
 if(excludedIds.length)recommendationFilter._id={$nin:excludedIds};
 let recommendations=await files.find(recommendationFilter).sort({uploadDate:-1}).limit(5).toArray();
 if(recommendations.length<3&&topCategory){
  const extra=await files.find({'metadata.status':'approved',_id:{$nin:excludedIds}}).sort({uploadDate:-1}).limit(5).toArray();
  recommendations=[...recommendations,...extra.filter(x=>!recommendations.some(y=>y._id.equals(x._id)))].slice(0,5);
 }
 res.json({
  profile:{name:user.name,email:user.email,joinedAt:user.createdAt},
  stats:{reads,saved,uploads,subjectsExplored:categoryRows.length},
  subjects:categoryRows.map(x=>({category:x._id||'general',reads:x.count})),
  recentReads:recentReads.map(x=>({name:x.name,readAt:x.downloadedAt})),
  recommendations:recommendations.map(x=>({id:x._id.toString(),name:x.metadata?.originalName||x.filename,category:x.metadata?.category||'general',authorName:x.metadata?.authorName||'',description:x.metadata?.description||'',mimeType:x.metadata?.mimeType||'',size:x.length,uploadedAt:x.uploadDate}))
 });
}));
app.get('/api/member/bookmarks',member,asyncRoute(async(req,res)=>{const saved=await bookmarks.find({memberId:req.memberId}).sort({savedAt:-1}).limit(200).toArray();const ids=saved.map(x=>x.documentId);const docs=ids.length?await files.find({_id:{$in:ids},'metadata.status':'approved'}).toArray():[];const byId=new Map(docs.map(x=>[x._id.toString(),x]));res.json({documents:saved.map(x=>byId.get(x.documentId.toString())).filter(Boolean).map(file=>({id:file._id.toString(),name:file.metadata?.originalName||file.filename,category:file.metadata?.category,mimeType:file.metadata?.mimeType,description:file.metadata?.description||'',authorName:file.metadata?.authorName||'',size:file.length,uploadedAt:file.uploadDate}))});}));app.post('/api/member/bookmarks/:id',member,asyncRoute(async(req,res)=>{if(!validId(req.params.id))return res.status(400).json({error:'Invalid document ID.'});const id=new ObjectId(req.params.id);const exists=await files.findOne({_id:id,'metadata.status':'approved'},{projection:{_id:1}});if(!exists)return res.status(404).json({error:'Approved document not found.'});await bookmarks.updateOne({memberId:req.memberId,documentId:id},{$setOnInsert:{memberId:req.memberId,documentId:id,savedAt:new Date()}},{upsert:true});res.json({saved:true});}));app.delete('/api/member/bookmarks/:id',member,asyncRoute(async(req,res)=>{if(!validId(req.params.id))return res.status(400).json({error:'Invalid document ID.'});await bookmarks.deleteOne({memberId:req.memberId,documentId:new ObjectId(req.params.id)});res.json({saved:false});}));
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
app.delete('/api/admin/members/:id',admin,adminCsrf,asyncRoute(async(req,res)=>{
  if(!validId(req.params.id))return res.status(400).json({error:'Invalid member ID.'});
  const id=new ObjectId(req.params.id),memberId=id.toString();
  const user=await users.findOne({_id:id},{projection:{name:1,email:1}});
  if(!user)return res.status(404).json({error:'Member account not found.'});
  const owned=await files.find({'metadata.ownerId':memberId}).toArray();
  // Delete stored objects first. If storage is unavailable, retain the account and metadata
  // so the administrator can retry without losing track of the user's files.
  for(const file of owned){
    if(file.metadata?.storageProvider==='dbbyte'){
      if(!dbbyteConfigured)return res.status(503).json({error:'DBByte storage is not configured. Account was not deleted.'});
      await dbbyte.send(new DeleteObjectCommand({Bucket:dbbyteBucket,Key:file.metadata.storageKey}));
    }else{
      await bucket.delete(file._id);
    }
  }
  await files.deleteMany({'metadata.ownerId':memberId});
  await Promise.all([
    bookmarks.deleteMany({memberId}),
    downloads.deleteMany({memberId}),
    downloads.deleteMany({documentId:{$in:owned.map(file=>file._id)}}),
    authTokens.deleteMany({userId:id})
  ]);
  await users.deleteOne({_id:id});
  res.json({deleted:true,message:'Member account and '+owned.length+' owned submission(s) permanently deleted.'});
}));
app.delete('/api/admin/documents/:id',admin,adminCsrf,asyncRoute(async(req,res)=>{
  if(!validId(req.params.id))return res.status(400).json({error:'Invalid document ID.'});
  const id=new ObjectId(req.params.id);const file=await files.findOne({_id:id});if(!file)return res.status(404).json({error:'Document not found.'});
  if (file.metadata?.storageProvider === 'dbbyte') {
    await dbbyte.send(new DeleteObjectCommand({ Bucket: dbbyteBucket, Key: file.metadata.storageKey }));
    await files.deleteOne({ _id: id });
  } else {
    await bucket.delete(id);
  }
  res.json({message:'Document permanently deleted.'});
}));


app.get('/api/admin/me', admin, (_req, res) => res.json({ role: 'admin' }));
app.post('/api/admin/login', rateLimit({ windowMs: 900000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false }), asyncRoute(async (req, res) => {
  const password = typeof req.body?.password === 'string' ? req.body.password : '';
  const passwordHash = process.env.ADMIN_PASSWORD_HASH;
  if (!passwordHash || !process.env.JWT_SECRET) {
    console.error('Admin authentication is unavailable: required server configuration is missing.');
    return res.status(503).json({ error: 'Administrator sign-in is temporarily unavailable. Please contact the site owner.' });
  }
  let valid = false;
  try { valid = password.length > 0 && await bcrypt.compare(password, passwordHash); }
  catch (error) { console.error('Admin password verification failed:', error.message); }
  if (!valid) return res.status(401).json({ error: 'Incorrect password.' });
  res.set('Cache-Control', 'no-store');
  res.cookie('__Host-va_admin', signAdmin(), {
    httpOnly: true, secure: true, sameSite: 'strict', path: '/', maxAge: 8 * 60 * 60 * 1000
  });
  res.json({ authenticated: true });
}));
app.post('/api/admin/logout', admin, adminCsrf, (_req, res) => {
  res.clearCookie('__Host-va_admin', { httpOnly: true, secure: true, sameSite: 'strict', path: '/' });
  res.set('Cache-Control', 'no-store');
  res.json({ message: 'Signed out.' });
});

app.get('/api/documents', member, asyncRoute(async (req, res) => {
  const category = String(req.query.category || '').toLowerCase();
  if (category && category !== 'all' && !CATS.has(category)) return res.status(400).json({ error: 'Invalid category.' });
  const page = Math.max(1, Math.min(10000, Number(req.query.page) || 1));
  const limit = 30;
  const q = String(req.query.q || '').trim().slice(0, 100);
  const sortKey = String(req.query.sort || 'newest');
  const fileType = String(req.query.type || 'all').toLowerCase();
  if (!['all','pdf','image','docx'].includes(fileType)) return res.status(400).json({ error: 'Invalid file type.' });
  const author = String(req.query.author || '').trim().slice(0, 80);
  const filter = { 'metadata.status': 'approved' };
  if (category && category !== 'all') filter['metadata.category'] = category;
  if (fileType === 'pdf') filter['metadata.mimeType'] = 'application/pdf';
  if (fileType === 'docx') filter['metadata.mimeType'] = MIME_BY_EXT.docx;
  if (fileType === 'image') filter['metadata.mimeType'] = { $in: ['image/jpeg','image/png','image/webp','image/gif','image/bmp'] };
  if (author) filter['metadata.authorName'] = { $regex: author, $options: 'i' };
  if (q) {
    const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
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
  if (extension === 'gif') return ['GIF87a','GIF89a'].includes(b.subarray(0, 6).toString());
  if (extension === 'bmp') return b.subarray(0, 2).toString() === 'BM';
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
  if (!dbbyteConfigured) {
    return res.status(503).json({ error: 'DBByte storage is not configured yet. Please try again after storage setup.' });
  }
  const id = new ObjectId();
  const safeKeyName = name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 150);
  const storageKey = 'documents/' + id.toString() + '/' + safeKeyName;
  const metadata = {
    originalName: name, category, mimeType: MIME_BY_EXT[extension], status: 'pending',
    submittedAt: new Date(), ownerId: req.memberId,
    authorName: String(req.body?.authorName||'').trim().slice(0,80),
    description: String(req.body?.description||'').trim().slice(0,500),
    storageProvider: 'dbbyte', storageKey
  };
  try {
    await dbbyte.send(new PutObjectCommand({
      Bucket: dbbyteBucket, Key: storageKey, Body: req.file.buffer,
      ContentType: MIME_BY_EXT[extension], ContentLength: req.file.size
    }));
    await files.insertOne({
      _id: id, length: req.file.size, chunkSize: 0, uploadDate: new Date(),
      filename: name, contentType: MIME_BY_EXT[extension], metadata
    });
    res.status(201).json({ id: id.toString(), status: 'pending', message: 'Submitted for administrator approval.' });
  } catch (error) {
    console.error('Document upload failed:', error.message);
    try { await dbbyte.send(new DeleteObjectCommand({ Bucket: dbbyteBucket, Key: storageKey })); } catch {}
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
  if (file.metadata?.storageProvider === 'dbbyte') {
    if (!dbbyteConfigured) throw new Error('DBByte storage is not configured.');
    const object = await dbbyte.send(new GetObjectCommand({ Bucket: dbbyteBucket, Key: file.metadata.storageKey }));
    if (!object.Body) throw new Error('Stored document is unavailable.');
    await pipeline(object.Body, res);
  } else {
    await pipeline(bucket.openDownloadStream(file._id), res);
  }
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
app.patch('/api/admin/documents/:id', admin, adminCsrf, asyncRoute(async (req, res) => {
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
