const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("safeVault", {
  status: () => ipcRenderer.invoke("vault:status"),
  activity: () => ipcRenderer.send("activity:ping"),
  onLocked: callback => { const listener = (_, info) => callback(info); ipcRenderer.on("vault:locked", listener); return () => ipcRenderer.removeListener("vault:locked", listener); },
  create: p => ipcRenderer.invoke("vault:create", p),
  unlock: p => ipcRenderer.invoke("vault:unlock", p),
  lock: () => ipcRenderer.invoke("vault:lock"),
  list: () => ipcRenderer.invoke("entries:list"),
  save: v => ipcRenderer.invoke("entries:save", v),
  remove: id => ipcRenderer.invoke("entries:delete", id),
  categories: () => ipcRenderer.invoke("categories:list"),
  createCategory: name => ipcRenderer.invoke("categories:create", name),
  renameCategory: (oldName, newName) => ipcRenderer.invoke("categories:rename", oldName, newName),
  deleteCategory: (name, moveTo) => ipcRenderer.invoke("categories:delete", name, moveTo),
  generate: o => ipcRenderer.invoke("password:generate", o),
  copy: s => ipcRenderer.invoke("clipboard:copy", s),
  exportBackup: p => ipcRenderer.invoke("backup:export", p),
  importBackup: p => ipcRenderer.invoke("backup:import", p),
  backupInspect: () => ipcRenderer.invoke("backup:inspect"),
  backupMeta: () => ipcRenderer.invoke("backup:meta"),
  uiSettings: () => ipcRenderer.invoke("ui:get"),
  setUiSettings: p => ipcRenderer.invoke("ui:set", p)
});
