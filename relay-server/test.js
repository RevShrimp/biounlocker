'use strict';

const assert = require('assert');
const { spawn } = require('child_process');
const WebSocket = require('ws');

const TEST_PORT = 18989;
const proc = spawn(process.execPath, ['server.js'], {
  cwd: __dirname,
  env: { ...process.env, PORT: String(TEST_PORT), RELAY_TOKEN: 'secret-test-token' },
  stdio: ['ignore', 'pipe', 'pipe'],
});

function waitForServer() {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Server start timeout')), 5000);
    proc.stdout.on('data', (chunk) => {
      if (chunk.toString().includes('Listening on port')) {
        clearTimeout(timer);
        resolve();
      }
    });
    proc.on('exit', (code) => reject(new Error(`Server exited early: ${code}`)));
  });
}

function nextMessage(ws) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Message timeout')), 5000);
    ws.once('message', (data) => {
      clearTimeout(timer);
      resolve(JSON.parse(data.toString()));
    });
  });
}

async function run() {
  await waitForServer();

  const deviceId = 'laptop-test-12345678';
  const url = `ws://127.0.0.1:${TEST_PORT}/?token=secret-test-token`;

  const laptop = new WebSocket(url);
  await new Promise((r) => laptop.once('open', r));
  laptop.send(JSON.stringify({ type: 'register', role: 'laptop', deviceId }));
  const regLaptop = await nextMessage(laptop);
  assert.strictEqual(regLaptop.type, 'registered');

  const phone = new WebSocket(url);
  await new Promise((r) => phone.once('open', r));
  phone.send(JSON.stringify({ type: 'register', role: 'phone', deviceId }));
  const regPhone = await nextMessage(phone);
  assert.strictEqual(regPhone.type, 'registered');
  assert.strictEqual(regPhone.laptopOnline, true);

  // Phone initiates unlock -> Laptop receives it -> Laptop sends challenge -> Phone receives it
  const laptopRecvPromise = nextMessage(laptop);
  phone.send(JSON.stringify({ type: 'unlock_init' }));
  const initMsg = await laptopRecvPromise;
  assert.strictEqual(initMsg.type, 'unlock_init');
  assert.ok(initMsg._phoneId);

  const phoneRecvPromise = nextMessage(phone);
  laptop.send(
    JSON.stringify({
      type: 'unlock_challenge',
      _phoneId: initMsg._phoneId,
      challengeId: 'ch-1',
      nonceBase64: 'AAAA',
    })
  );
  const chalMsg = await phoneRecvPromise;
  assert.strictEqual(chalMsg.type, 'unlock_challenge');
  assert.strictEqual(chalMsg.challengeId, 'ch-1');

  laptop.close();
  phone.close();
  console.log('Relay server integration test PASSED!');
}

run()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => {
    proc.kill();
  });
