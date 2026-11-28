const http = require('http');
const env = require('./env');
const handler = require('./app');

http.createServer(handler).listen(env.PORT, '0.0.0.0', () => {
  console.log(`\n[VELTRIX v2] LIVE on http://localhost:${env.PORT}\n`);
});
