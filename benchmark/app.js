// Cible pédagogique volontairement vulnérable. Aucune donnée réelle.
const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const app = express();
app.get('/health', (req, res) => res.json({status: 'ok', revision: process.env.REVISION}));
app.get('/', (req, res) => res.send('<h1>Security benchmark - demonstration</h1><a href="/echo?q=hello">Echo</a> <a href="/hash?password=demo">Hash</a> <a href="/token?token=invalid">Token</a>'));
// CASE: md5-password ; vulnerable ; CWE-328
app.get('/hash', (req, res) => {
  const passwordHash = crypto.createHash('md5').update(String(req.query.password || '')).digest('hex');
  res.json({passwordHash});
});
// CASE: jwt-unverified ; vulnerable ; CWE-347
app.get('/token', (req, res) => {
  const claims = jwt.decode(String(req.query.token || ''));
  res.json({trustedIdentity: claims, protectedData: claims && claims.role === 'admin' ? 'lab-private' : 'denied'});
});
// CASE: reflected-xss ; vulnerable ; CWE-79
app.get('/echo', (req, res) => {
  res.send(String(req.query.q || 'hello'));
});
// CASE: md5-checksum ; benign control, no security guarantee claimed
function checksumForDisplay(data) {
  return crypto.createHash('md5').update(data).digest('hex');
}
// CASE: jwt-verified ; benign control, verification follows decoding
function verifiedIdentity(token, key) {
  const preview = jwt.decode(token);
  jwt.verify(token, key);
  return preview;
}
// CASE: sha256 ; benign control
function strongDigest(data) { return crypto.createHash('sha256').update(data).digest('hex'); }
app.listen(3000, '0.0.0.0');
