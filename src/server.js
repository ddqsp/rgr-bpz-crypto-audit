'use strict';

const { createApp } = require('./app');

const HOST = '127.0.0.1';
const PORT = process.env.PORT ? Number(process.env.PORT) : 8080;

const app = createApp();
app.listen(PORT, HOST, () => {

  console.log(`vulnapp (RGR, варіант 13) слухає на http://${HOST}:${PORT}`);
});
