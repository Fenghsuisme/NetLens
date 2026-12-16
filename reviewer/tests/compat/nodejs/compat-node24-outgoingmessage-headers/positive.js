function contentType(res) {
  // ruleid: compat-node24-outgoingmessage-headers
  return res._headers['content-type'];
}
