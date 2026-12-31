export {};
declare global {
  interface Window {
    safeVault: {
      status:()=>Promise<{exists:boolean;unlocked:boolean;needsRecovery?:boolean;reason?:string;kind?:string;dataDir?:string}>;
      recoveryOpenFolder:()=>Promise<{ok:boolean}>;
      recoveryPickBackup:()=>Promise<{canceled:boolean;file?:string}>;
      recoveryRun:(newPassword:string,backupPassword:string,backupPath:string)=>Promise<{ok:boolean;count:number;savedPath:string}>;
      activity:()=>void;
      onLocked:(callback:(info:{reason:string})=>void)=>()=>void;
      create:(p:string)=>Promise<any>; unlock:(p:string)=>Promise<any>; lock:()=>Promise<any>;
      changeMasterPassword:(currentPassword:string,newPassword:string)=>Promise<{ok?:boolean}>;
      list:()=>Promise<Entry[]>; save:(v:Partial<Entry>)=>Promise<any>; remove:(id:string)=>Promise<{ok:boolean;moved:number}>;
      listTrash:()=>Promise<TrashItem[]>; restoreEntry:(id:string)=>Promise<{ok:boolean;restored:number}>;
      destroyEntry:(id:string)=>Promise<{ok:boolean;destroyed:number}>; emptyTrash:()=>Promise<{ok:boolean;destroyed:number}>;
      categories:()=>Promise<Category[]>; createCategory:(name:string)=>Promise<any>;
      renameCategory:(oldName:string,newName:string)=>Promise<any>; deleteCategory:(name:string,moveTo:string)=>Promise<any>;
      setCategoryStyle:(name:string,patch:{icon?:CategoryIcon;color?:CategoryColor})=>Promise<any>; reorderCategories:(order:string[])=>Promise<any>;
      generate:(o:{length:number;symbols:boolean})=>Promise<string>; copy:(s:string)=>Promise<any>;
      totpParse:(text:string)=>Promise<TotpConfig&{issuer:string;accountName:string}>; totpCode:(id:string)=>Promise<{code:string;remainingSeconds:number}>;
      exportBackup:(p:string)=>Promise<{ok?:boolean;canceled?:boolean;count?:number}>; importBackup:(p:string)=>Promise<{ok?:boolean;canceled?:boolean;count?:number;categoriesAdded?:number}>;
      backupInspect:()=>Promise<{canceled?:boolean;format?:string;version?:number;exportedAt?:string|null;entryCount?:number|null;file?:string}>; backupMeta:()=>Promise<{lastBackupAt?:string|null;history?:{file:string;count:number;exportedAt:string}[]}>;
      csvPreview:()=>Promise<{canceled?:boolean;file?:string;profile?:string;total?:number;willImport?:number;duplicateCount?:number;skippedCount?:number;warnings?:number;categoriesCount?:number}>;
      csvRun:()=>Promise<{canceled?:boolean;imported?:number;categoriesAdded?:number;duplicateCount?:number;skippedCount?:number;warnings?:number}>;
      uiSettings:()=>Promise<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}>; setUiSettings:(p:{autoLockMinutes?:number;minimizeToTray?:boolean;globalShortcutEnabled?:boolean})=>Promise<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}>;
    }
  }
  interface Entry { id:string; title:string; username:string; password:string; url:string; category:string; notes:string; favorite:boolean; tags?:string[]; createdAt:string; updatedAt:string; passwordChangedAt?:number; totp?:TotpConfig; }
  // 回收站摘要：主进程只发展示和还原要用的字段，不含密码、备注和验证码密钥。时间为毫秒时间戳。
  interface TrashItem { id:string; title:string; username:string; category:string; deletedAt:number; expiresAt:number; }
  // 两步验证码设置（RFC 6238）：密钥是规范写法的 Base32 文本（大写、不带填充）。
  interface TotpConfig { secret:string; algorithm:"SHA1"|"SHA256"|"SHA512"; digits:6|8; period:number; }
  // 图标和颜色的可选值与 electron/category-style.json 一一对应。
  type CategoryIcon="globe"|"mail"|"users"|"briefcase"|"credit-card"|"folder-open"|"key-round"|"server"|"cloud"|"code"|"smartphone"|"gamepad"|"shopping-cart"|"home"|"wifi"|"car"|"plane"|"heart"|"graduation-cap"|"music"|"film"|"book-open"|"building2"|"tag";
  type CategoryColor="grey"|"green"|"teal"|"sky"|"blue"|"indigo"|"purple"|"pink"|"orange"|"amber";
  interface Category { name:string; builtin:boolean; icon:CategoryIcon; color:CategoryColor; }
}
