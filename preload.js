const { contextBridge, ipcRenderer } = require('electron');
const os = require('os');

contextBridge.exposeInMainWorld('fuzzer', {
  cpuCount: os.cpus().length,
  listScenarios: () => ipcRenderer.invoke('list-scenarios'),
  run: (opts) => ipcRenderer.invoke('run-fuzzer', opts),
  stop: () => ipcRenderer.invoke('stop-fuzzer'),
  savePcapDialog: () => ipcRenderer.invoke('save-pcap-dialog'),
  saveLogToFile: (p, content) => ipcRenderer.invoke('save-log-to-file', p, content),
  onPacket: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzer-packet', listener);
    return () => ipcRenderer.removeListener('fuzzer-packet', listener);
  },
  onResult: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzer-result', listener);
    return () => ipcRenderer.removeListener('fuzzer-result', listener);
  },
  onProgress: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzer-progress', listener);
    return () => ipcRenderer.removeListener('fuzzer-progress', listener);
  },
  onReport: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzer-report', listener);
    return () => ipcRenderer.removeListener('fuzzer-report', listener);
  },
});

// Traffic module API
contextBridge.exposeInMainWorld('traffic', {
  listScenarios: () => ipcRenderer.invoke('traffic:list-scenarios'),
  run: (opts) => ipcRenderer.invoke('traffic:run', opts),
  stop: () => ipcRenderer.invoke('traffic:stop'),
  onResult: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('traffic:result', listener);
    return () => ipcRenderer.removeListener('traffic:result', listener);
  },
  onLog: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('traffic:log', listener);
    return () => ipcRenderer.removeListener('traffic:log', listener);
  },
  onProgress: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('traffic:progress', listener);
    return () => ipcRenderer.removeListener('traffic:progress', listener);
  },
  onReport: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('traffic:report', listener);
    return () => ipcRenderer.removeListener('traffic:report', listener);
  },
});
