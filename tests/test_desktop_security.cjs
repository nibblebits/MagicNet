const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { pathToFileURL } = require('node:url');
const appDir = path.resolve(__dirname, '../desktop-app');
const metadata = require(path.join(appDir, 'magicnetTypes.js'));

function load(file, mocks, extra = {}) {
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(path.join(appDir, file), 'utf8'), {
    module, exports: module.exports, __dirname: appDir,
    require: name => Object.hasOwn(mocks, name) ? mocks[name] : require(name),
    console, ...extra,
  }, { filename: file });
  return module.exports;
}

const windows = [];
class BrowserWindow {
  constructor(options) {
    this.options = options;
    this.listeners = {};
    this.webContents = {
      setWindowOpenHandler: handler => { this.openHandler = handler; },
      on: (channel, handler) => { this.listeners[channel] = handler; },
      send() {},
    };
    windows.push(this);
  }
  loadFile(file) { this.file = file; }
}
const manager = load('windowManager.js', {
  electron: { BrowserWindow }, './magicnetTypes': metadata,
});
const main = manager.createMainWindow();
manager.createAboutWindow();
manager.createEventDialogWindow(main, { type: 2 });
for (const window of windows) {
  assert.equal(window.options.webPreferences.nodeIntegration, false);
  assert.equal(window.options.webPreferences.nodeIntegrationInWorker, false);
  assert.equal(window.options.webPreferences.contextIsolation, true);
  assert.equal(window.openHandler().action, 'deny');
  let prevented = false;
  window.listeners['will-navigate']({ preventDefault() { prevented = true; } }, 'https://example.com/');
  assert.equal(prevented, true);
  prevented = false;
  window.listeners['will-navigate']({ preventDefault() { prevented = true; } }, pathToFileURL(window.file).href);
  assert.equal(prevented, false);
}
for (const type of [-1, 2.5, '2', 3, '__proto__'])
  assert.equal(manager.createEventDialogWindow(main, { type }), null);
assert.equal(windows.length, 3);

const exposed = {};
const sends = [], subscriptions = [];
load('preload.js', {
  electron: {
    contextBridge: { exposeInMainWorld: (name, value) => { exposed[name] = value; } },
    ipcRenderer: {
      send: (...args) => sends.push(args),
      on: (...args) => subscriptions.push(args),
      removeListener() {},
    },
  }, './magicnetTypes': metadata,
}, { window: { addEventListener() {} }, process: { versions: {} } });
exposed.api.send('execute-command', 'malicious');
exposed.api.send('eventShowDialog', { type: 2 });
assert.equal(sends.length, 1);
exposed.api.receive('execute-command', () => {});
let delivered;
exposed.api.receive('initialize-data', value => { delivered = value; });
assert.equal(subscriptions.length, 1);
subscriptions[0][1]({ privilegedEvent: true }, 'safe payload');
assert.equal(delivered, 'safe payload');

let handler;
let dialogs = 0;
const initializeIPC = load('ipc.js', {
  electron: { ipcMain: { on: (_name, fn) => { handler = fn; } } },
  './windowManager': { createEventDialogWindow() { dialogs++; } },
});
initializeIPC();
const frame = { url: pathToFileURL(path.join(appDir, 'forms/index.html')).href };
const sender = { mainFrame: frame, getOwnerBrowserWindow: () => ({ isDestroyed: () => false }) };
handler({ sender, senderFrame: { url: frame.url } }, { type: 2 });
handler({ sender, senderFrame: { url: 'https://example.com/' } }, { type: 2 });
assert.equal(dialogs, 0);
handler({ sender, senderFrame: frame }, { type: 2 });
assert.equal(dialogs, 1);

const rendered = {};
let renderEvent;
load('forms/js/events/block_event.js', {}, {
  window: { api: { receive: (_channel, fn) => { renderEvent = fn; } }, addEventListener() {} },
  $: selector => ({
    text: value => { rendered[selector] = value; },
    html: () => { throw new Error('Network data must not become HTML'); },
  }),
});
const payload = '<img src=x onerror=alert(1)>';
renderEvent({ data: { new_block_event: { block: { hash: payload, prev_hash: payload, key: payload, time: 0 } } } });
assert.equal(rendered['.block-hash'], payload);
console.log('desktop security regressions passed');
