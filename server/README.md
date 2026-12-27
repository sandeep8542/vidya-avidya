# Vidya-Avidya API

Express + MongoDB Atlas GridFS. Uploads are private and pending by default. Only an authenticated admin can approve them. Public listing and file streaming endpoints return approved files only.

## Deploy
1. Create a free MongoDB Atlas M0 cluster and database user. Set Network Access to permit your hosting provider. A temporary 0.0.0.0/0 rule is convenient for testing but should be restricted where possible.
2. Deploy this repository as a Render Web Service. Root Directory: `server`; Build Command: `npm install`; Start Command: `npm start`.
3. Set private environment variables in Render: `MONGODB_URI`, `DB_NAME=vidya_avidya`, `JWT_SECRET` (long random secret), `ADMIN_PASSWORD_HASH` (bcrypt hash), and optionally `MAX_FILE_MB=15`.
4. Generate a bcrypt hash locally after `npm install`:
   `node -e "const b=require('bcryptjs'); console.log(b.hashSync(process.argv[1],12))" "YOUR-ADMIN-PASSWORD"`
   Store only the resulting hash in Render. Never commit real secrets.
5. Test `https://YOUR-SERVICE.onrender.com/api/health`.
6. Put the service URL into `app/src/main/assets/config.js`, rebuild the APK and install it.

## API
- GET /api/documents?category=psychology — approved files only
- POST /api/documents — multipart fields `file` and `category`; returns pending
- POST /api/admin/login — JSON `{"password":"..." }`; returns 8-hour token
- GET /api/admin/pending — admin token required
- PATCH /api/admin/documents/:id — admin token and `{"action":"approve"}` or `{"action":"reject"}`
- GET /api/documents/:id/content — approved file stream only

Allowed: PDF, JPG, PNG, WEBP, DOCX. Default maximum: 15 MB (hard maximum 20 MB). This initial release has a single admin password and moderation queue. Add accounts, audit logs, malware scanning and stronger abuse protection before broad public launch.
