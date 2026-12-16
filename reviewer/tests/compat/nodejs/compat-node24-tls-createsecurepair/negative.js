const tls = require('tls');
function wrap(sock, ctx) {
  return new tls.TLSSocket(sock, { secureContext: ctx, isServer: true });
}
