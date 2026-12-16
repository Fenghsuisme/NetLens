const fs = require('fs');
function canRead(p) {
  // ruleid: compat-node24-fs-access-constants
  fs.accessSync(p, fs.R_OK);
  return true;
}
