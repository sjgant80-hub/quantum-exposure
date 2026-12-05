const jwt = require('jsonwebtoken');
const fs = require('fs');

const PRIVATE_KEY = fs.readFileSync(process.env.JWT_KEY_PATH);
const PUBLIC_KEY = fs.readFileSync(process.env.JWT_PUB_PATH);

exports.issue = (user) =>
  jwt.sign({ sub: user.id, role: user.role }, PRIVATE_KEY, {
    algorithm: 'RS256',
    expiresIn: '1h',
  });

exports.check = (token) => jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] });
