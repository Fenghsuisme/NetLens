const util = require('node:util');
function merge(a, b) {
  // ruleid: compat-node22-util-extend
  return util._extend(a, b);
}
