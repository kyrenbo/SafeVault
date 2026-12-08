export {};
declare global {
  interface Window {
    safeVault: {
      status:()=>Promise<{exists:boolean;unlocked:boolean}>;
      create:(p:string)=>Promise<any>; unlock:(p:string)=>Promise<any>; lock:()=>Promise<any>;
      list:()=>Promise<Entry[]>; save:(v:Partial<Entry>)=>Promise<any>; remove:(id:string)=>Promise<any>;
      generate:(o:{length:number;symbols:boolean})=>Promise<string>; copy:(s:string)=>Promise<any>;
    }
  }
  interface Entry { id:string; title:string; username:string; password:string; url:string; category:string; notes:string; favorite:boolean; createdAt:string; updatedAt:string; }
}
