const fs = require('fs');
function canRead(p) {
  fs.accessSync(p, fs.constants.R_OK);
  return true;
}
