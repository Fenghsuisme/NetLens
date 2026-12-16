const util = require('util');
function info(m) {
  console.log(new Date().toLocaleString(), util.format('%s', m));
}
