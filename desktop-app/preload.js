// preload.js

const { contextBridge, ipcRenderer, dialog } = require('electron')
const { MagicNetEventTypeInformation} = require('./magicnetTypes');
const sendChannels = new Set(['eventShowDialog']);
const receiveChannels = new Set(['initialize-data', 'magicnet-event-received', 'set-connection-status-label']);


contextBridge.exposeInMainWorld(
  'api', {
    send: (channel, data) => {
      if (sendChannels.has(channel)) ipcRenderer.send(channel, data);
    },
    receive: (channel, func) => {
      if (!receiveChannels.has(channel) || typeof func !== 'function') return;
      const listener = (event, ...args) => func(...args);
      ipcRenderer.on(channel, listener);
      return () => ipcRenderer.removeListener(channel, listener);
    },

  }
)


contextBridge.exposeInMainWorld('MagicNetEventTypeInformation', MagicNetEventTypeInformation);

// All the Node.js APIs are available in the preload process.
// It has the same sandbox as a Chrome extension.
window.addEventListener('DOMContentLoaded', () => {

  const { ipcRenderer } = require('electron');


  const replaceText = (selector, text) => {
    const element = document.getElementById(selector)
    if (element) element.innerText = text
  }

  for (const dependency of ['chrome', 'node', 'electron']) {
    replaceText(`${dependency}-version`, process.versions[dependency])
  }
})

