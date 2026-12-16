const cp = require('child_process');
function run(file) {
  // ruleid: compat-node24-spawn-shell-args
  return cp.spawn('ls', ['-l', file], { shell: true });
}
