const fs = require('fs');
function clean(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
  fs.rmdirSync(dir);
}
