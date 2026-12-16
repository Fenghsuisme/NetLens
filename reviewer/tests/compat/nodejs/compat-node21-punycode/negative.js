const punycode = require('punycode/');
const url = require('url');
module.exports = (d) => new URL('http://' + d).hostname;
