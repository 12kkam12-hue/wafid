// إنشاء حساب أدمن:  node create-admin.js
// أو بدون أسئلة:  ADMIN_EMAIL=a@b.com ADMIN_PASSWORD=... node create-admin.js
const readline = require("node:readline/promises");
const { db, hashPassword } = require("./db");

(async () => {
  let email = process.env.ADMIN_EMAIL, password = process.env.ADMIN_PASSWORD;
  if (!email || !password) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    email = await rl.question("Admin email: ");
    password = await rl.question("Password (10+ characters): ");
    rl.close();
  }
  email = email.trim().toLowerCase();
  if (!email.includes("@") || password.length < 10) {
    console.error("Invalid email or password too short.");
    process.exitCode = 1;
    return;
  }
  if (db.prepare("SELECT 1 FROM users WHERE email = ?").get(email)) {
    console.error("This email is already registered. Use a different one.");
    process.exitCode = 1;
    return;
  }
  db.prepare("INSERT INTO users (name, email, password_hash, role) VALUES ('Admin', ?, ?, 'admin')")
    .run(email, await hashPassword(password));
  console.log("Admin account created.");
})();
