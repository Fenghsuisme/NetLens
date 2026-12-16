const util = require('util');
function f(x) {
  return Array.isArray(x) && util.inspect(x).length > 0;
}
