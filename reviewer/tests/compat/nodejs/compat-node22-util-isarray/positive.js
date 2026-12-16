const util = require('util');
function f(x) {
  // ruleid: compat-node22-util-isarray
  return util.isArray(x);
}
