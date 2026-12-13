import React,{useEffect,useMemo,useState} from "react";
import {ShieldCheck,LockKeyhole,Search,Plus,Globe,Mail,Briefcase,Wallet,KeyRound,Settings,LogOut,Eye,EyeOff,Copy,Edit3,Trash2,Star,MoreHorizontal,ShieldAlert,Check,RefreshCw,X,ChevronRight,LayoutDashboard,FolderLock,Activity,Sun,Moon} from "lucide-react";

const categories=["全部","网站","邮箱","社交","工作","金融","其他"];
const iconFor=(c:string)=> c==="邮箱"?Mail:c==="工作"?Briefcase:c==="金融"?Wallet:Globe;
function App(){
 const [status,setStatus]=useState<{exists:boolean;unlocked:boolean}|null>(null);
 const [entries,setEntries]=useState<Entry[]>([]);
 const [master,setMaster]=useState(""); const [confirm,setConfirm]=useState("");
 const [error,setError]=useState(""); const [busy,setBusy]=useState(false);
 const [query,setQuery]=useState(""); const [category,setCategory]=useState("全部"); const [tab,setTab]=useState("vault");
 const [editing,setEditing]=useState<Entry|null>(null); const [showForm,setShowForm]=useState(false);
 const [selectedId,setSelectedId]=useState<string|null>(null);
 const [showPassword,setShowPassword]=useState(false); const [toast,setToast]=useState("");
 const [theme,setTheme]=useState<"system"|"light"|"dark">(()=>(localStorage.getItem("safevault.theme")||"system") as "system"|"light"|"dark");
 const [resolvedTheme,setResolvedTheme]=useState<"light"|"dark">("light");
 const [backupPassword,setBackupPassword]=useState(""); const [restorePassword,setRestorePassword]=useState(""); const [backupBusy,setBackupBusy]=useState(false);
 const [generatorLength,setGeneratorLength]=useState(20); const [generatorSymbols,setGeneratorSymbols]=useState(true); const [generated,setGenerated]=useState("");
 async function refresh(){const s=await window.safeVault.status();setStatus(s);if(s.unlocked)setEntries(await window.safeVault.list());}
 useEffect(()=>{refresh().catch(e=>setError(e.message));},[]);
 useEffect(()=>{
  const ping=()=>window.safeVault.activity();
  window.addEventListener("pointerdown",ping,{passive:true});
  window.addEventListener("keydown",ping);
  window.addEventListener("wheel",ping,{passive:true});
  window.addEventListener("touchstart",ping,{passive:true});
  const unsubscribe=window.safeVault.onLocked(async info=>{
   setEntries([]);setSelectedId(null);setShowForm(false);setEditing(null);setGenerated("");setShowPassword(false);
   const s=await window.safeVault.status();setStatus(s);
   setTab("vault");
   setToast(info.reason==="idle"?"因长时间无操作，保险箱已自动锁定":info.reason==="suspend"?"设备休眠，保险箱已自动锁定":"保险箱已锁定");
   setTimeout(()=>setToast(""),3000);
  });
  return ()=>{window.removeEventListener("pointerdown",ping);window.removeEventListener("keydown",ping);window.removeEventListener("wheel",ping);window.removeEventListener("touchstart",ping);unsubscribe();};
 },[]);
 useEffect(()=>{
  const mq=matchMedia("(prefers-color-scheme: dark)");
  const apply=()=>{const r=theme==="system"?(mq.matches?"dark":"light"):theme;document.documentElement.dataset.theme=r;setResolvedTheme(r);};
  apply();
  localStorage.setItem("safevault.theme",theme);
  const onChange=()=>{if(theme==="system")apply();};
  mq.addEventListener("change",onChange);
  return ()=>mq.removeEventListener("change",onChange);
 },[theme]);
 async function submitAuth(e:React.FormEvent){e.preventDefault();setError("");setBusy(true);try{if(status?.exists)await window.safeVault.unlock(master);else{if(master!==confirm)throw new Error("两次输入的主密码不一致。");await window.safeVault.create(master);}setMaster("");setConfirm("");await refresh();}catch(e:any){setError(e.message||"操作失败");}finally{setBusy(false);}}
 async function lock(){await window.safeVault.lock();setEntries([]);await refresh();setTab("vault");}
 function notify(s:string){setToast(s);setTimeout(()=>setToast(""),2200);}
 async function copy(s:string){await window.safeVault.copy(s);notify("已复制到剪贴板");}
 async function exportBackup(){setError("");setBackupBusy(true);try{const r=await window.safeVault.exportBackup(backupPassword);if(r.ok)notify(`加密备份已导出（${r.count} 条记录）`);setBackupPassword("");}catch(e:any){setError(e.message||"备份导出失败");}finally{setBackupBusy(false);}}
 async function importBackup(){if(!window.confirm("恢复备份将替换当前密码库中的全部记录，建议先导出当前备份。确定继续吗？"))return;setError("");setBackupBusy(true);try{const r=await window.safeVault.importBackup(restorePassword);if(r.ok){setSelectedId(null);await refresh();notify(`备份恢复成功（${r.count} 条记录）`);}setRestorePassword("");}catch(e:any){setError(e.message||"备份恢复失败");}finally{setBackupBusy(false);}}
 async function save(v:Partial<Entry>){await window.safeVault.save(v);setShowForm(false);setEditing(null);await refresh();notify("保存成功");}
 async function remove(id:string){if(!confirmDelete())return;await window.safeVault.remove(id);if(selectedId===id)setSelectedId(null);await refresh();notify("已删除");}
 function confirmDelete(){return window.confirm("确定删除这条密码记录？此操作无法撤销。");}
 const filtered=useMemo(()=>entries.filter(x=>(category==="全部"||x.category===category)&&[x.title,x.username,x.url].join(" ").toLowerCase().includes(query.toLowerCase())),[entries,category,query]);
 const weak=entries.filter(x=>x.password.length<12).length;
 const duplicates=entries.filter((x,i)=>entries.findIndex(y=>y.password===x.password)!==i).length;
 const selectedEntry=entries.find(x=>x.id===selectedId)||null;
 const categoryCounts=categories.slice(1).map(name=>({name,count:entries.filter(x=>x.category===name).length}));
 if(!status)return <div className="loading">正在启动 SafeVault…</div>;
 if(!status.unlocked)return <main className="auth-wrap"><div className="auth-card"><div className="brand-mark"><ShieldCheck size={30}/></div><div className="eyebrow">PRIVATE PASSWORD VAULT</div><h1>{status.exists?"欢迎回来":"创建你的安全保险箱"}</h1><p className="muted">{status.exists?"输入主密码以解锁本地密码库。":"设置一个强主密码。它是解密保险箱的唯一凭据。"}</p><form onSubmit={submitAuth} className="auth-form"><label>主密码<input autoFocus type="password" value={master} onChange={e=>setMaster(e.target.value)} placeholder="至少 12 个字符" minLength={12} required/></label>{!status.exists&&<label>确认主密码<input type="password" value={confirm} onChange={e=>setConfirm(e.target.value)} placeholder="再次输入主密码" required/></label>}{error&&<div className="error">{error}</div>}<button className="primary wide" disabled={busy}>{busy?"处理中…":status.exists?"解锁保险箱":"创建保险箱"}</button></form><div className="auth-foot"><LockKeyhole size={14}/> 本地加密 · 不上传服务器</div></div></main>;
 return <div className="app-shell">
  <aside className="sidebar"><div className="brand"><div className="brand-mark small"><ShieldCheck size={22}/></div><div><b>SafeVault</b><small>私人密码保险箱</small></div></div>
   <div className="side-label">工作空间</div><button className={`nav-item ${tab==="vault"?"active":""}`} onClick={()=>setTab("vault")}><FolderLock size={18}/>密码库<span className="nav-count">{entries.length}</span></button><button className={`nav-item ${tab==="categories"?"active":""}`} onClick={()=>setTab("categories")}><LayoutDashboard size={18}/>分类管理</button><button className={`nav-item ${tab==="generator"?"active":""}`} onClick={()=>setTab("generator")}><KeyRound size={18}/>密码生成器</button><button className={`nav-item ${tab==="security"?"active":""}`} onClick={()=>setTab("security")}><Activity size={18}/>安全检查</button><button className={`nav-item ${tab==="settings"?"active":""}`} onClick={()=>setTab("settings")}><Settings size={18}/>设置</button>
   <div className="sidebar-bottom"><div className="local-card"><div className="local-icon"><ShieldCheck size={17}/></div><div><b>本地保护已启用</b><small>数据仅保存在此设备</small></div></div><button className="nav-item" onClick={lock}><LogOut size={18}/>锁定保险箱</button><div className="version">SAFEVAULT DESKTOP · DEMO</div></div>
  </aside>
  <main className="main"><header className="topbar"><div><div className="breadcrumb">保险箱 <ChevronRight size={14}/> <b>{tab==="vault"?"密码库":tab==="generator"?"密码生成器":tab==="security"?"安全检查":tab==="categories"?"分类管理":"设置"}</b></div></div><div className="top-actions"><span className="secure-pill"><span/>已加密</span><button className="avatar" title={resolvedTheme==="dark"?"切换到明亮主题":"切换到暗色主题"} onClick={()=>setTheme(resolvedTheme==="dark"?"light":"dark")}>{resolvedTheme==="dark"?<Sun size={17}/>:<Moon size={17}/>}</button><button className="avatar" title="锁定保险箱" onClick={lock}><LockKeyhole size={17}/></button></div></header>
   <div className="content">
    {tab==="vault"&&<><div className="page-heading"><div><div className="eyebrow">YOUR DIGITAL SAFE</div><h1>密码库</h1><p>集中管理你的账号与密码，安全又省心。</p></div><button className="primary" onClick={()=>{setEditing(null);setShowForm(true)}}><Plus size={17}/>添加密码</button></div>
     <div className="stats-grid"><div className="stat-card"><div className="stat-icon blue"><KeyRound/></div><div><small>已保存密码</small><strong>{entries.length}</strong><span>条记录</span></div></div><div className="stat-card"><div className="stat-icon purple"><Star/></div><div><small>收藏项目</small><strong>{entries.filter(x=>x.favorite).length}</strong><span>个常用账号</span></div></div><div className="stat-card"><div className="stat-icon green"><ShieldCheck/></div><div><small>安全状态</small><strong>{weak+duplicates===0?"良好":"需关注"}</strong><span>{weak+duplicates===0?"暂未发现明显问题":`${weak+duplicates} 项待检查`}</span></div></div></div>
     <div className="toolbar"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索名称、用户名或网址…"/></div><button className="icon-button" title="刷新" onClick={()=>refresh()}><RefreshCw size={17}/></button></div>
     <div className="category-row">{categories.map(c=><button key={c} className={`chip ${category===c?"selected":""}`} onClick={()=>setCategory(c)}>{c}</button>)}</div>
     <div className="section-head"><h2>所有项目</h2><span>{filtered.length} 条记录</span></div>
     <div className={`vault-layout ${selectedEntry?"has-detail":""}`}>
      <div className="entry-list">
       {filtered.length===0
        ?<div className="empty"><div className="empty-icon"><LockKeyhole/></div><b>{entries.length===0?"你的密码库还是空的":"没有找到匹配的记录"}</b><p>{entries.length===0?"添加第一条账号密码，开始使用 SafeVault。":"试试其他关键词或分类。"}</p>{entries.length===0&&<button className="primary" onClick={()=>setShowForm(true)}><Plus size={16}/>添加第一条密码</button>}</div>
        :filtered.map(item=>{const I=iconFor(item.category);return(
        <div className={`entry-row ${selectedId===item.id?"chosen":""}`} key={item.id}>
         <button type="button" className="entry-main" onClick={()=>{setSelectedId(item.id);setShowPassword(false);}}>
          <span className="entry-logo"><I size={20}/></span>
          <span className="entry-info"><b>{item.title}</b><span>{item.username||item.url||"未填写账号"}</span></span>
          <span className="category-tag">{item.category}</span>
         </button>
         <div className="entry-actions">
          <button type="button" title="复制密码" onClick={()=>copy(item.password)}><Copy size={16}/></button>
          <button type="button" title="编辑" onClick={()=>{setEditing(item);setShowForm(true)}}><Edit3 size={16}/></button>
          <button type="button" title="删除" onClick={()=>remove(item.id)}><Trash2 size={16}/></button>
         </div>
         <button type="button" className={`favorite ${item.favorite?"on":""}`} title={item.favorite?"取消收藏":"加入收藏"} onClick={()=>save({...item,favorite:!item.favorite})}><Star size={17} fill={item.favorite?"currentColor":"none"}/></button>
        </div>)})}
      </div>
      {selectedEntry&&<aside className="detail-panel">
       <div className="detail-head"><div><small>账号详情</small><h2>{selectedEntry.title}</h2></div><button className="icon-button" title="关闭详情" onClick={()=>setSelectedId(null)}><X size={17}/></button></div>
       <div className="detail-logo"><ShieldCheck size={25}/></div>
       <div className="detail-field"><small>用户名 / 邮箱</small><b>{selectedEntry.username||"未填写"}</b>{selectedEntry.username&&<button title="复制用户名" onClick={()=>copy(selectedEntry.username)}><Copy size={14}/></button>}</div>
       <div className="detail-field"><small>密码</small><b className="secret">{showPassword?selectedEntry.password:"••••••••••••"}</b><button type="button" title={showPassword?"隐藏密码":"显示密码"} onClick={()=>setShowPassword(!showPassword)}>{showPassword?<EyeOff size={14}/>:<Eye size={14}/>}</button><button type="button" title="复制密码" onClick={()=>copy(selectedEntry.password)}><Copy size={14}/></button></div>
       <div className="detail-field"><small>网址</small><b>{selectedEntry.url||"未填写"}</b></div>
       <div className="detail-field"><small>分类</small><b>{selectedEntry.category}</b></div>
       <div className="detail-notes"><small>备注</small><p>{selectedEntry.notes||"暂无备注"}</p></div>
       <div className="detail-actions"><button className="secondary" onClick={()=>{setEditing(selectedEntry);setShowForm(true)}}><Edit3 size={15}/>编辑</button><button className="secondary danger" onClick={()=>remove(selectedEntry.id)}><Trash2 size={15}/>删除</button></div>
       <div className="detail-date">最近更新：{new Date(selectedEntry.updatedAt).toLocaleString()}</div>
      </aside>}
     </div>
    </>}
    {tab==="generator"&&<><div className="page-heading"><div><div className="eyebrow">STRONG PASSWORDS</div><h1>密码生成器</h1><p>生成难以猜测的随机密码，避免重复使用。</p></div></div><div className="generator-card"><div className="generator-title"><div className="stat-icon purple"><KeyRound/></div><div><h2>生成安全密码</h2><p>密码仅在本机生成，不会发送到网络。</p></div></div><div className="generated-box"><code>{generated||"点击下方按钮生成密码"}</code><button className="icon-button" disabled={!generated} onClick={()=>copy(generated)}><Copy size={18}/></button></div><div className="range-label"><label>密码长度</label><b>{generatorLength} 位</b></div><input className="range" type="range" min="12" max="64" value={generatorLength} onChange={e=>setGeneratorLength(+e.target.value)}/><label className="check-option"><input type="checkbox" checked={generatorSymbols} onChange={e=>setGeneratorSymbols(e.target.checked)}/>包含特殊字符</label><button className="primary wide" onClick={async()=>setGenerated(await window.safeVault.generate({length:generatorLength,symbols:generatorSymbols}))}><RefreshCw size={17}/>生成新密码</button><div className="tip"><ShieldCheck size={17}/> 建议为每个网站使用不同的随机密码。</div></div></>}
    {tab==="categories"&&<><div className="page-heading"><div><div className="eyebrow">ORGANIZE YOUR VAULT</div><h1>分类管理</h1><p>按用途浏览密码记录，点击分类即可查看对应项目。</p></div></div><div className="category-manage-grid">{categoryCounts.map(({name,count})=>{const I=iconFor(name);return <button className="category-card" key={name} onClick={()=>{setCategory(name);setTab("vault");setSelectedId(null)}}><span className="entry-logo"><I size={20}/></span><span><b>{name}</b><small>{count} 条记录</small></span><ChevronRight size={17}/></button>})}</div><div className="notice"><ShieldCheck size={19}/><div><b>分类说明</b><p>当前版本提供内置分类。自定义分类和标签将在后续版本加入；此页面不会修改或移动你的密码数据。</p></div></div></>}
    {tab==="settings"&&<><div className="page-heading"><div><div className="eyebrow">PREFERENCES & SECURITY</div><h1>设置</h1><p>查看 SafeVault 当前运行方式与本地安全信息。</p></div></div><div className="settings-list"><section><div className="settings-icon"><LockKeyhole/></div><div><b>本地保险箱</b><p>密码记录保存在本机 SQLite 数据库中，记录内容使用 AES-256-GCM 加密。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><KeyRound/></div><div><b>主密码派生</b><p>使用 Argon2id 从主密码派生保险箱密钥。主密码不会被保存。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><ShieldCheck/></div><div><b>网络与同步</b><p>当前版本不提供账号系统、云端存储或云同步，核心密码管理功能可离线使用。</p></div><span className="setting-state">纯本地</span></section><section><div className="settings-icon"><Activity/></div><div><b>自动锁定</b><p>连续 5 分钟没有键盘或鼠标操作时自动锁定；设备进入系统休眠时也会锁定。</p></div><span className="setting-state">5 分钟</span></section></div>
<div className="backup-card"><h2>外观</h2><p>选择界面主题；“跟随系统”会自动匹配 Windows 的深浅色模式，切换后立即生效并记住选择。</p><div className="theme-options"><label><input type="radio" name="sv-theme" checked={theme==="system"} onChange={()=>setTheme("system")}/>跟随系统</label><label><input type="radio" name="sv-theme" checked={theme==="light"} onChange={()=>setTheme("light")}/>明亮</label><label><input type="radio" name="sv-theme" checked={theme==="dark"} onChange={()=>setTheme("dark")}/>暗色</label></div></div>
     <div className="backup-card"><h2>加密备份与恢复</h2><p>备份使用独立口令通过 Argon2id 派生密钥，并以 AES-256-GCM 加密。备份口令不会保存，请务必妥善保管。</p><label>备份口令（至少 12 个字符）<input type="password" value={backupPassword} onChange={e=>setBackupPassword(e.target.value)} placeholder="设置独立的备份口令" minLength={12}/></label><button className="primary" disabled={backupBusy||backupPassword.length<12} onClick={exportBackup}>导出加密备份</button><div className="backup-divider"/><label>恢复口令<input type="password" value={restorePassword} onChange={e=>setRestorePassword(e.target.value)} placeholder="输入创建备份时使用的口令"/></label><button className="secondary" disabled={backupBusy||restorePassword.length<12} onClick={importBackup}>选择备份文件并恢复</button>{error&&<div className="error">{error}</div>}<small>恢复会替换当前密码库中的全部记录；恢复前请先备份当前数据。备份文件可迁移到其他设备，恢复后的记录使用当前保险箱主密码重新加密。</small></div>
     <div className="notice"><ShieldAlert size={19}/><div><b>安全提醒</b><p>请妥善保管主密码。忘记主密码时，当前版本没有密码找回或万能解锁机制；请定期创建加密备份，并妥善保管备份口令。复制的内容会在 30 秒后尝试自动清理。</p></div></div></>}
    {tab==="security"&&<><div className="page-heading"><div><div className="eyebrow">SECURITY OVERVIEW</div><h1>安全检查</h1><p>快速了解密码库中需要关注的项目。</p></div></div><div className="security-grid"><div className="security-card"><div className="stat-icon green"><ShieldCheck/></div><h2>{weak+duplicates===0?"状态良好":"需要关注"}</h2><p>根据本地记录进行基础检查。</p></div><div className="security-card"><div className="stat-icon orange"><ShieldAlert/></div><h2>{weak} 条</h2><p>密码长度少于 12 位</p></div><div className="security-card"><div className="stat-icon purple"><RefreshCw/></div><h2>{duplicates} 条</h2><p>重复密码记录（按记录数统计）</p></div></div><div className="notice"><ShieldAlert size={19}/><div><b>检查范围说明</b><p>当前 Demo 仅检查密码长度和重复情况，不会连接外部泄露数据库，也不代表密码绝对安全。请为重要账户启用多因素认证。</p></div></div></>}
   </div>
  </main>
  {showForm&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setShowForm(false)}}><div className="modal"><div className="modal-head"><div><h2>{editing?"编辑密码":"添加密码"}</h2><p>记录会在本地加密后保存。</p></div><button className="icon-button" onClick={()=>setShowForm(false)}><X/></button></div><EntryForm initial={editing} onSave={save} onCancel={()=>setShowForm(false)}/></div></div>}
  {toast&&<div className="toast"><Check size={17}/>{toast}</div>}
 </div>
}
function EntryForm({initial,onSave,onCancel}:{initial:Entry|null;onSave:(v:Partial<Entry>)=>void;onCancel:()=>void}){
 const [v,setV]=useState<Partial<Entry>>(initial||{title:"",username:"",password:"",url:"",category:"网站",notes:"",favorite:false});
 const [visible,setVisible]=useState(false); const [err,setErr]=useState("");
 const set=(k:keyof Entry,val:any)=>setV(p=>({...p,[k]:val}));
 return <form className="entry-form" onSubmit={e=>{e.preventDefault();if(!v.title?.trim()||!v.password){setErr("名称和密码为必填项。");return;}onSave(v);}}>
  <label>名称 <input autoFocus value={v.title||""} onChange={e=>set("title",e.target.value)} placeholder="例如：Google"/></label>
  <div className="form-grid"><label>分类<select value={v.category||"网站"} onChange={e=>set("category",e.target.value)}>{categories.slice(1).map(c=><option key={c}>{c}</option>)}</select></label><label>网址<input value={v.url||""} onChange={e=>set("url",e.target.value)} placeholder="https://example.com"/></label></div>
  <label>用户名 / 邮箱<input value={v.username||""} onChange={e=>set("username",e.target.value)} placeholder="登录账号"/></label>
  <label>密码<div className="password-input"><input type={visible?"text":"password"} value={v.password||""} onChange={e=>set("password",e.target.value)} placeholder="输入密码"/><button type="button" onClick={()=>setVisible(!visible)}>{visible?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>
  <label>备注<textarea value={v.notes||""} onChange={e=>set("notes",e.target.value)} rows={3} placeholder="可选备注"/></label>
  <label className="check-option"><input type="checkbox" checked={!!v.favorite} onChange={e=>set("favorite",e.target.checked)}/>加入收藏</label>
  {err&&<div className="error">{err}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={onCancel}>取消</button><button className="primary">保存密码</button></div>
 </form>
}
export default App;
