const express = require('express');
const http = require('http');
const https = require('https');
const path = require('path');
 
const PORT = Number(process.env.PORT || 80);
const API_URL = new URL(process.env.API_URL || 'http://127.0.0.1:3000');
const PAGES = ['index', 'login', 'register', 'dashboard'];
 
const app = express();
app.disable('x-powered-by');
 
app.use(function (req, res, next) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; " +
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; " +
      "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
 
app.use('/api', function (req, res) {
  const headers = Object.assign({}, req.headers, {
    host: API_URL.host,
    'x-forwarded-for': req.socket.remoteAddress
  });
  const upstream = http.request(
    { hostname: API_URL.hostname, port: API_URL.port, method: req.method, path: req.originalUrl, headers: headers },
    function (upstreamRes) {
      res.writeHead(upstreamRes.statusCode, upstreamRes.headers);
      upstreamRes.pipe(res);
    }
  );
  upstream.on('error', function () {
    if (!res.headersSent) {
      res.status(502).json({ error: 'The back end is unavailable.' });
    } else {
      res.end();
    }
  });
  req.pipe(upstream);
});
 
app.get('/', function (req, res) {
  res.sendFile(path.join(__dirname, 'index.html'));
});
PAGES.forEach(function (page) {
  app.get('/' + page + '.html', function (req, res) {
    res.sendFile(path.join(__dirname, page + '.html'));
  });
});
app.use('/css', express.static(path.join(__dirname, 'css')));
app.use('/js', express.static(path.join(__dirname, 'js')));
 
app.use(function (req, res) {
  res.status(404).type('text/plain').send('Not found');
});
 
app.listen(PORT, function () {
  console.log('Front end listening on port ' + PORT + ', proxying /api to ' + API_URL.origin);
});
 
// Breach-lookup relay. Bind it to the private VLAN address only, and allow it through UFW
// from the back-end VM only. It forwards just the 5-character hash prefix.
if (process.env.RELAY_BIND) {
  const relay = http.createServer(function (req, res) {
    const match = /^\/range\/([0-9A-F]{5})$/.exec(req.url);
    if (req.method !== 'GET' || !match) {
      res.writeHead(404);
      res.end();
      return;
    }
    https
      .get(
        'https://api.pwnedpasswords.com/range/' + match[1],
        { headers: { 'Add-Padding': 'true', 'User-Agent': 'VaultGuard-IT340' }, timeout: 5000 },
        function (upstreamRes) {
          res.writeHead(upstreamRes.statusCode, { 'Content-Type': 'text/plain' });
          upstreamRes.pipe(res);
        }
      )
      .on('error', function () {
        res.writeHead(502);
        res.end();
      });
  });
  relay.listen(Number(process.env.RELAY_PORT || 8081), process.env.RELAY_BIND, function () {
    console.log('Breach relay listening on ' + process.env.RELAY_BIND + ':' + (process.env.RELAY_PORT || 8081));
  });
}
 
