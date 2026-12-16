function host(u) {
  return new URL(u).hostname;
}
const qs = require('querystring');
function q(s) { return qs.parse(s); }
