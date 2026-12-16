const crypto = require('crypto');
function enc(pw, data) {
  // ruleid: compat-node22-crypto-createcipher
  const c = crypto.createCipher('aes-256-cbc', pw);
  return c.update(data, 'utf8', 'hex') + c.final('hex');
}
