const bcrypt = require('bcrypt');

const ROUNDS = 12;

async function register(db, email, password) {
  const hash = await bcrypt.hash(password, ROUNDS);
  await db.users.insert({ email, password_hash: hash });
}

async function login(db, email, password) {
  const user = await db.users.findOne({ email });
  if (!user) return false;
  return bcrypt.compare(password, user.password_hash);
}

module.exports = { register, login };
