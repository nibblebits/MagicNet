const { BrowserWindow } = require("electron");
const { MagicNetEventTypeInformation } = require("./magicnetTypes");
const path = require("path");
const { pathToFileURL } = require("url");

const webPreferences = {
  preload: path.join(__dirname, "preload.js"),
  nodeIntegration: false,
  nodeIntegrationInWorker: false,
  contextIsolation: true,
  // The isolated preload imports the local event metadata module.
  sandbox: false,
};

function loadLocalFile(window, file) {
  const absolutePath = path.join(__dirname, file);
  const expectedURL = pathToFileURL(absolutePath).href;
  window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
  window.webContents.on("will-navigate", (event, url) => {
    if (url !== expectedURL) event.preventDefault();
  });
  window.loadFile(absolutePath);
}

//...
function createMainWindow() {
  const mainWindow = new BrowserWindow({
    width: 1000,
    height: 600,
    webPreferences: { ...webPreferences },
  });

  loadLocalFile(mainWindow, "forms/index.html");

  return mainWindow;
}

function createEventDialogWindow(parentWindow, data) {
  if (!data || !Number.isInteger(data.type) || data.type < 0 ||
      data.type >= MagicNetEventTypeInformation.length) return null;
  const eventDialogWindow = new BrowserWindow({
    width: 400,
    height: 400,
    parent: parentWindow,
    webPreferences: { ...webPreferences },
  });

  eventDialogWindow.webContents.on("did-finish-load", () => {
    eventDialogWindow.webContents.send("initialize-data", data);
  });

  const isValidIndex = (index, array) => index >= 0 && index < array.length;

  if (isValidIndex(data.type, MagicNetEventTypeInformation)) {
    const { event_file } = MagicNetEventTypeInformation[data.type];
    loadLocalFile(eventDialogWindow, event_file);
  } else {
    console.error(`Invalid index: ${data.type}`);
    // Handle error as needed
  }
  

  return eventDialogWindow;
}

function createAboutWindow() {
  const aboutWindow = new BrowserWindow({
    width: 256,
    height: 256,
    webPreferences: { ...webPreferences },
  });

  loadLocalFile(aboutWindow, "forms/about.html");
  return aboutWindow;
}

module.exports = {
  createMainWindow,
  createAboutWindow,
  createEventDialogWindow,
};
