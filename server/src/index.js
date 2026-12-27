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

for (const key of ['MONGODB_URI','JWT_SECRET','ADMIN_PASSWORD_HASH']) {
  if (!process.env[key]) throw new Error('Missing environment variable: '+key);
}
const app=express(), PORT=Number(process.env.PORT||8080), DB=process.env.DB_NAME||'vidya_avidya';
const MAX_MB=Math.min(Number(process.env.MAX_FILE_MB||15),20), MAX_BYTES=MAX_MB*1024*1024;
const CATS=new Set(['philosophy','psychology','neuroscience','general']);
const TYPES=new Set(['application/pdf','image/jpeg','image/png','image/webp','application/vnd.openxmlformats-officedocument.wordprocessingml.document']);
const appOrigin=(process.env.APP_ORIGIN||'https://vidya-avidya.onrender.com').replace(/\/+$/,'');
const origins=new Set([appOrigin,...(process.env.ALLOWED_ORIGINS||'').split(',').map(x=>x.trim()).filter(Boolean)]);
app.disable('x-powered-by');
app.use(helmet({crossOriginResourcePolicy:{policy:'cross-origin'},contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'"],styleSrc:["'self'","'unsafe-inline'"],imgSrc:["'self'",'data:','blob:'],frameSrc:["'self'",'blob:'],fontSrc:["'self'",'data:'],objectSrc:["'none'"],baseUri:["'self'"],frameAncestors:["'self'"]}}}));
app.use(cors({origin(o,cb){if(!o||o==='null'||origins.has(o))return cb(null,true);cb(new Error('Origin not allowed'));},methods:['GET','POST','PATCH','OPTIONS'],allowedHeaders:['Content-Type','Authorization']}));
app.use(express.json({limit:'32kb'}));
const PUBLIC_DIR=new URL('../public/',import.meta.url).pathname;
app.use(express.static(PUBLIC_DIR));
app.get('/',(_q,s)=>s.sendFile(PUBLIC_DIR+'index.html'));
app.use('/api',rateLimit({windowMs:900000,limit:300,standardHeaders:'draft-7',legacyHeaders:false}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:MAX_BYTES,files:1},fileFilter(_r,f,cb){TYPES.has(f.mimetype)?cb(null,true):cb(new Error('Allowed: PDF, JPG, PNG, WEBP and DOCX'));}});
const client=new MongoClient(process.env.MONGODB_URI); await client.connect();
const db=client.db(DB), users=db.collection('users'), bucket=new GridFSBucket(db,{bucketName:'documents'}), files=db.collection('documents.files');
await files.createIndex({'metadata.status':1,'metadata.category':1,uploadDate:-1});
await users.createIndex({email:1},{unique:true});
const validId=id=>ObjectId.isValid(id)&&String(new ObjectId(id))===id;
function member(req,res,next){try{const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');const p=jwt.verify(token,process.env.JWT_SECRET);if(p.role!=='user'||!p.sub)throw Error();req.memberId=p.sub;next();}catch{res.status(401).json({error:'Please sign in to upload'});}}
function admin(req,res,next){try{const token=(req.headers.authorization||'').replace(/^Bearer\s+/i,'');const p=jwt.verify(token,process.env.JWT_SECRET);if(p.role!=='admin')throw Error();next();}catch{res.status(401).json({error:'Admin login required'});}}
app.get('/api/health',(_q,s)=>s.json({ok:true,service:'vidya-avidya-api'}));
const authLimit=rateLimit({windowMs:900000,limit:10,standardHeaders:'draft-7',legacyHeaders:false});
app.post('/api/auth/register',authLimit,async(q,s)=>{const name=String(q.body?.name||'').trim().slice(0,80),email=String(q.body?.email||'').trim().toLowerCase(),pass=typeof q.body?.password==='string'?q.body.password:'';if(name.length<2||!/^\S+@\S+\.\S+$/.test(email)||pass.length<10)return s.status(400).json({error:'Enter your name, a valid email, and a password of at least 10 characters'});try{const passwordHash=await bcrypt.hash(pass,12),result=await users.insertOne({name,email,passwordHash,createdAt:new Date(),role:'user'});return s.status(201).json({token:jwt.sign({role:'user',sub:result.insertedId.toString()},process.env.JWT_SECRET,{expiresIn:'7d'}),user:{name,email}})}catch(e){if(e.code===11000)return s.status(409).json({error:'An account with this email already exists'});throw e}});
app.post('/api/auth/login',authLimit,async(q,s)=>{const email=String(q.body?.email||'').trim().toLowerCase(),pass=typeof q.body?.password==='string'?q.body.password:'';const u=await users.findOne({email});if(!u||!await bcrypt.compare(pass,u.passwordHash))return s.status(401).json({error:'Incorrect email or password'});s.json({token:jwt.sign({role:'user',sub:u._id.toString()},process.env.JWT_SECRET,{expiresIn:'7d'}),user:{name:u.name,email:u.email}})});
app.get('/api/auth/me',member,async(q,s)=>{const u=await users.findOne({_id:new ObjectId(q.memberId)},{projection:{name:1,email:1}});if(!u)return s.status(401).json({error:'Account not found'});s.json({user:{name:u.name,email:u.email}})});
app.get('/api/admin/me',admin,(_q,s)=>s.json({role:'admin'}));

app.post('/api/admin/login',rateLimit({windowMs:900000,limit:8}),async(q,s)=>{const pass=typeof q.body?.password==='string'?q.body.password:'';if(!await bcrypt.compare(pass,process.env.ADMIN_PASSWORD_HASH))return s.status(401).json({error:'Incorrect password'});s.json({token:jwt.sign({role:'admin'},process.env.JWT_SECRET,{expiresIn:'8h'})});});
app.get('/api/documents',member,async(q,s)=>{const cat=String(q.query.category||'').toLowerCase();if(cat&&!CATS.has(cat))return s.status(400).json({error:'Invalid category'});const filter={'metadata.status':'approved'};if(cat)filter['metadata.category']=cat;const docs=await files.find(filter).sort({uploadDate:-1}).limit(200).toArray();s.json({documents:docs.map(d=>({id:d._id.toString(),name:d.metadata?.originalName||d.filename,category:d.metadata?.category,mimeType:d.metadata?.mimeType,size:d.length,uploadedAt:d.uploadDate,url:'/api/documents/'+d._id+'/content'}))});});
app.post('/api/documents',member,upload.single('file'),async(q,s)=>{if(!q.file)return s.status(400).json({error:'Choose a file'});const category=String(q.body.category||'').toLowerCase();if(!CATS.has(category))return s.status(400).json({error:'Choose a subject'});const name=q.file.originalname.replace(/[\\\\/\\0]/g,'_').slice(0,180),ext=name.split('.').pop().toLowerCase();if(!new Set(['pdf','jpg','jpeg','png','webp','docx']).has(ext))return s.status(400).json({error:'Invalid extension'});if(q.file.mimetype==='application/pdf'&&q.file.buffer.subarray(0,5).toString()!=='%PDF-')return s.status(400).json({error:'Invalid PDF'});const stream=bucket.openUploadStream(name,{contentType:q.file.mimetype,metadata:{originalName:name,category,mimeType:q.file.mimetype,status:'pending',submittedAt:new Date()}});Readable.from(q.file.buffer).pipe(stream);stream.on('error',e=>{console.error(e);if(!s.headersSent)s.status(500).json({error:'Upload failed'});});stream.on('finish',()=>s.status(201).json({id:stream.id.toString(),status:'pending',message:'Submitted for admin approval'}));});
app.get('/api/documents/:id/content',member,async(q,s)=>{if(!validId(q.params.id))return s.status(400).json({error:'Invalid ID'});const d=await files.findOne({_id:new ObjectId(q.params.id),'metadata.status':'approved'});if(!d)return s.status(404).json({error:'Document not found'});s.set('Content-Type',d.metadata?.mimeType||'application/octet-stream');s.set('Content-Disposition',"inline; filename*=UTF-8''"+encodeURIComponent(d.metadata?.originalName||d.filename));bucket.openDownloadStream(d._id).pipe(s);});
app.get('/api/admin/documents/:id/content',admin,async(q,s)=>{if(!validId(q.params.id))return s.status(400).json({error:'Invalid ID'});const d=await files.findOne({_id:new ObjectId(q.params.id)});if(!d)return s.status(404).json({error:'Document not found'});s.set('Content-Type',d.metadata?.mimeType||'application/octet-stream');s.set('Content-Disposition',"inline; filename*=UTF-8''"+encodeURIComponent(d.metadata?.originalName||d.filename));bucket.openDownloadStream(d._id).pipe(s);});
app.get('/api/admin/pending',admin,async(_q,s)=>{const docs=await files.find({'metadata.status':'pending'}).sort({uploadDate:1}).limit(100).toArray();s.json({documents:docs.map(d=>({id:d._id.toString(),name:d.metadata?.originalName||d.filename,category:d.metadata?.category,mimeType:d.metadata?.mimeType,size:d.length,uploadedAt:d.uploadDate}))});});
app.patch('/api/admin/documents/:id',admin,async(q,s)=>{if(!validId(q.params.id))return s.status(400).json({error:'Invalid ID'});const action=q.body?.action;if(!['approve','reject'].includes(action))return s.status(400).json({error:'Action must be approve or reject'});const id=new ObjectId(q.params.id),d=await files.findOne({_id:id,'metadata.status':'pending'});if(!d)return s.status(404).json({error:'Pending file not found'});if(action==='approve'){await files.updateOne({_id:id},{$set:{'metadata.status':'approved','metadata.reviewedAt':new Date()}});return s.json({message:'Approved and published'});}await bucket.delete(id);s.json({message:'Rejected and deleted'});});
app.use((e,_q,s,_n)=>{console.error(e.message);if(e instanceof multer.MulterError&&e.code==='LIMIT_FILE_SIZE')return s.status(413).json({error:'Maximum file size is '+MAX_MB+' MB'});s.status(400).json({error:e.message||'Request failed'});});
app.listen(PORT,()=>console.log('Vidya-Avidya API listening on '+PORT));
