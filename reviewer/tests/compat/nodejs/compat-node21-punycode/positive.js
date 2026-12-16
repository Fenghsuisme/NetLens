// ruleid: compat-node21-punycode
const punycode = require('punycode');
module.exports = (d) => punycode.toASCII(d);
