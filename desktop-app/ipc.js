// ipc.js

const { ipcMain } = require("electron");
const path = require("path");
const { pathToFileURL } = require("url");
const { createEventDialogWindow } = require('./windowManager');

module.exports = function initializeIPC() {
  // Event to show a dialog box
  ipcMain.on('eventShowDialog', handleEventShowDialog);
}

function handleEventShowDialog(event, data) {
  const senderWebContents = event.sender;
  const expectedURL = pathToFileURL(path.join(__dirname, "forms/index.html")).href;
  if (!event.senderFrame || event.senderFrame !== senderWebContents.mainFrame ||
      event.senderFrame.url !== expectedURL) return;
  const senderWindow = senderWebContents.getOwnerBrowserWindow();
  if (!senderWindow || senderWindow.isDestroyed()) return;
  createEventDialogWindow(senderWindow, data);
}
