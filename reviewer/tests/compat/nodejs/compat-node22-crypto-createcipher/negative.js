const crypto = require('crypto');
function enc(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-cbc', key, iv);
  return c.update(data, 'utf8', 'hex') + c.final('hex');
}
