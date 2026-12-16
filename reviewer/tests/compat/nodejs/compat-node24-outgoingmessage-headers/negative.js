function contentType(res) {
  return res.getHeader('content-type') || res.getHeaders()['x-a'];
}
