const tls = require('tls');
function wrap(ctx) {
  // ruleid: compat-node24-tls-createsecurepair
  return tls.createSecurePair(ctx, true);
}
