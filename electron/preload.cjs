const { contextBridge, ipcRenderer } = require("electron");
// 主进程处理函数抛出的错误会被 Electron 包装成“Error invoking remote method '通道': Error: 原始信息”，
// 这里统一去掉包装，界面只显示原始信息。
const invoke = (channel, ...args) => ipcRenderer.invoke(channel, ...args).catch(error => {
  throw new Error(String(error && error.message !== undefined ? error.message : error).replace(/^Error invoking remote method '[^']*': (?:Error: )?/, ""));
});
contextBridge.exposeInMainWorld("safeVault", {
  status: () => invoke("vault:status"),
  activity: () => ipcRenderer.send("activity:ping"),
  onLocked: callback => { const listener = (_, info) => callback(info); ipcRenderer.on("vault:locked", listener); return () => ipcRenderer.removeListener("vault:locked", listener); },
  create: p => invoke("vault:create", p),
  unlock: p => invoke("vault:unlock", p),
  changeMasterPassword: (currentPassword, newPassword) => invoke("vault:change-password", currentPassword, newPassword),
  lock: () => invoke("vault:lock"),
  list: () => invoke("entries:list"),
  save: v => invoke("entries:save", v),
  remove: id => invoke("entries:delete", id),
  listTrash: () => invoke("entries:trash"),
  restoreEntry: id => invoke("entries:restore", id),
  destroyEntry: id => invoke("entries:destroy", id),
  emptyTrash: () => invoke("entries:empty-trash"),
  categories: () => invoke("categories:list"),
  createCategory: name => invoke("categories:create", name),
  renameCategory: (oldName, newName) => invoke("categories:rename", oldName, newName),
  deleteCategory: (name, moveTo) => invoke("categories:delete", name, moveTo),
  setCategoryStyle: (name, patch) => invoke("categories:style", name, patch),
  reorderCategories: order => invoke("categories:reorder", order),
  generate: o => invoke("password:generate", o),
  copy: s => invoke("clipboard:copy", s),
  totpParse: text => invoke("totp:parse", text),
  totpCode: id => invoke("totp:code", id),
  exportBackup: p => invoke("backup:export", p),
  importBackup: p => invoke("backup:import", p),
  backupInspect: () => invoke("backup:inspect"),
  backupMeta: () => invoke("backup:meta"),
  csvPreview: () => invoke("csv:preview"),
  csvRun: () => invoke("csv:run"),
  recoveryOpenFolder: () => invoke("recovery:open-folder"),
  recoveryPickBackup: () => invoke("recovery:pick-backup"),
  recoveryRun: (newPassword, backupPassword, backupPath) => invoke("recovery:run", newPassword, backupPassword, backupPath),
  uiSettings: () => invoke("ui:get"),
  setUiSettings: p => invoke("ui:set", p)
});
