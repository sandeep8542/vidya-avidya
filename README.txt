VIDYA-AVIDYA

Android app with a Node.js API and MongoDB Atlas GridFS document storage.
All submissions remain pending until the administrator approves them.

BACKEND DEPLOYMENT
1. Create a free MongoDB Atlas M0 cluster and database user.
2. Deploy the server folder as a Render Web Service. Root directory: server.
   Build command: npm install
   Start command: npm start
3. Configure private environment variables in Render:
   MONGODB_URI, DB_NAME=vidya_avidya, JWT_SECRET, ADMIN_PASSWORD_HASH,
   MAX_FILE_MB=15.
4. Generate the admin password hash after npm install in server:
   node -e "const b=require('bcryptjs'); console.log(b.hashSync(process.argv[1],12))" "YOUR-ADMIN-PASSWORD"
   Put the printed hash into ADMIN_PASSWORD_HASH. Never publish the plain password.
5. Test https://YOUR-API.onrender.com/api/health
6. Edit app/src/main/assets/config.js and set:
   window.VIDYA_API_BASE_URL = "https://YOUR-API.onrender.com";
7. Commit the config change. GitHub Actions will build a new APK.

APP FEATURES
- Four subject categories: Philosophy, Psychology, Neuroscience, General.
- Direct mobile upload: PDF, JPG, PNG, WEBP and DOCX (15 MB default limit).
- Uploads are private/pending. Admin signs in from the app to approve or reject.
- Only approved files are listed and streamed to the public library.
- Admin password and MongoDB URI are backend secrets, not APK values.

IMPORTANT
The backend is not usable until MongoDB Atlas and the hosting service are configured.
The app cannot connect to an unconfigured API URL. Free hosting may sleep when idle.
This first version uses a single admin password. Use a strong unique password.
