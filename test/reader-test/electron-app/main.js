// A small stand-in for an AI desktop app. It sends made-up messages in a loop.
const {app, BrowserWindow, net} = require('electron'), fs = require('fs')
// A Store app does not get the test's environment, so the same settings can sit in a file.
const file = require('path').join(require('os').homedir(), 'awreader-test.json')
const cfg = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {base: 'https://localhost:' + process.env.AW_TEST_PORT, log: process.env.AW_TEST_LOG}
const base = cfg.base, log = t => fs.appendFileSync(cfg.log, t + '\n')
app.commandLine.appendSwitch('proxy-bypass-list', '<-loopback>')  // so that localhost goes through the reader too
app.on('window-all-closed', () => {})
app.whenReady().then(() => {
  const w = new BrowserWindow({show: false})
  const page = () => w.loadURL(base + '/').then(() => log('window ok'), e => log('window ' + e.message))
  w.webContents.on('certificate-error', (e, u, err) => log('certificate ' + err))
  page(); setInterval(page, 3000)
  setInterval(() => net.fetch(base + '/telemetry/events', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({event: 'idle', device_id: 'made-up-1'})}).catch(() => {}), 2500)
  if (process.env.AW_TEST_BYPASS) require('https').get('https://example.com/', {agent: new (require('https').Agent)()}).on('error', () => {})
})
