const cp = require('child_process');
function run(file) {
  cp.spawn('ls', ['-l', file], { shell: false });
  return cp.spawn('ls', ['-l', file]);
}
