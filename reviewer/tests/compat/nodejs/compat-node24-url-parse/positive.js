const url = require('url');
function host(u) {
  // ruleid: compat-node24-url-parse
  return url.parse(u).hostname;
}
