const fs = require('fs');
function clean(dir) {
  // ruleid: compat-node25-fs-rmdir-recursive
  fs.rmdirSync(dir, { recursive: true });
}
