export {};
declare global {
  interface Window {
    safeVault: {
      status:()=>Promise<{exists:boolean;unlocked:boolean}>;
      activity:()=>void;
      onLocked:(callback:(info:{reason:string})=>void)=>()=>void;
      create:(p:string)=>Promise<any>; unlock:(p:string)=>Promise<any>; lock:()=>Promise<any>;
      list:()=>Promise<Entry[]>; save:(v:Partial<Entry>)=>Promise<any>; remove:(id:string)=>Promise<any>;
      categories:()=>Promise<Category[]>; createCategory:(name:string)=>Promise<any>;
      renameCategory:(oldName:string,newName:string)=>Promise<any>; deleteCategory:(name:string,moveTo:string)=>Promise<any>;
      generate:(o:{length:number;symbols:boolean})=>Promise<string>; copy:(s:string)=>Promise<any>;
      exportBackup:(p:string)=>Promise<{ok?:boolean;canceled?:boolean;count?:number}>; importBackup:(p:string)=>Promise<{ok?:boolean;canceled?:boolean;count?:number}>;
      backupInspect:()=>Promise<{canceled?:boolean;format?:string;version?:number;exportedAt?:string|null;entryCount?:number|null;file?:string}>; backupMeta:()=>Promise<{lastBackupAt?:string|null;history?:{file:string;count:number;exportedAt:string}[]}>;
      uiSettings:()=>Promise<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}>; setUiSettings:(p:{autoLockMinutes?:number;minimizeToTray?:boolean;globalShortcutEnabled?:boolean})=>Promise<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}>;
    }
  }
  interface Entry { id:string; title:string; username:string; password:string; url:string; category:string; notes:string; favorite:boolean; tags?:string[]; createdAt:string; updatedAt:string; passwordChangedAt?:number; }
  interface Category { name:string; builtin:boolean; }
}
