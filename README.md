# دليل الوافد

## التشغيل
1. ثبّت Node.js إصدار 22.13 أو أحدث (nodejs.org).
2. افتح هذا الفولدر في VS Code ثم Terminal > New Terminal.
3. أنشئ حساب الأدمن:  `node create-admin.js`
4. شغّل السيرفر:        `node server.js`
5. افتح:                http://localhost:3000

لا تحتاج `npm install`. للإيقاف: Ctrl+C

## قاعدة البيانات
تُنشأ تلقائيًا في `data/app.db`، والملفات المرفوعة في `data/uploads/`.
الجداول: users, sessions, universities, applications, documents.
`universities.json` يُستخدم لملء الجدول أول مرة فقط.
خذ نسخة احتياطية من فولدر `data` كله، ولا ترفعه على GitHub.

## قبل النشر على الإنترنت
- استخدم HTTPS (عبر reverse proxy) وشغّل بـ NODE_ENV=production
- خلف reverse proxy يصبح حد المحاولات مشتركًا بين كل الزوار؛ عدّل دالة rateLimit.
- أضف: تأكيد البريد، استعادة كلمة المرور، سياسة خصوصية، فحص الملفات من الفيروسات، نسخ احتياطي.
- راجع قانون حماية البيانات الشخصية المصري لأنك تجمع جوازات سفر.
