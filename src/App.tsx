import React,{useEffect,useMemo,useState} from "react";
import {ShieldCheck,LockKeyhole,Search,Plus,Globe,Mail,Briefcase,Wallet,KeyRound,Settings,LogOut,Eye,EyeOff,Copy,Edit3,Trash2,Star,MoreHorizontal,ShieldAlert,Check,RefreshCw,X,ChevronRight,LayoutDashboard,FolderLock,Activity,Sun,Moon} from "lucide-react";
import {analyze,checkPassword,parsePasswordList,type HealthReport,type HealthRule,type RuleId} from "./security/password-health";
import commonPasswordText from "./data/common-passwords.txt?raw";
// 常见密码字典随应用打包，检查全程在本机完成。
const COMMON_PASSWORDS=parsePasswordList(commonPasswordText);
const RULE_SHORT:Record<string,string>={common:"常见密码，很容易被猜中",short:"长度不足 12 位","similar-username":"和用户名太像","low-entropy":"字符组成太单一"};

// 解锁前的回退显示；解锁后由 categories:list 提供（首次读取会播种这六项）。
const FALLBACK_CATEGORIES:Category[]=[{name:"网站",builtin:true},{name:"邮箱",builtin:true},{name:"社交",builtin:true},{name:"工作",builtin:true},{name:"金融",builtin:true},{name:"其他",builtin:true}];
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
 const [cats,setCats]=useState<Category[]>(FALLBACK_CATEGORIES);
 const [tagFilter,setTagFilter]=useState<string|null>(null);
 const [ruleFilter,setRuleFilter]=useState<RuleId|null>(null);
 const [newCatName,setNewCatName]=useState("");
 const [renamingCat,setRenamingCat]=useState<string|null>(null); const [renameValue,setRenameValue]=useState("");
 const [deletingCat,setDeletingCat]=useState<Category|null>(null); const [deleteMoveTo,setDeleteMoveTo]=useState("其他");
 const [backupPassword,setBackupPassword]=useState(""); const [restorePassword,setRestorePassword]=useState(""); const [backupBusy,setBackupBusy]=useState(false);
 const [backupMeta,setBackupMeta]=useState<{lastBackupAt?:string|null;history?:{file:string;count:number;exportedAt:string}[]}|null>(null);
 const [inspectInfo,setInspectInfo]=useState<{format?:string;version?:number;exportedAt?:string|null;entryCount?:number|null;file?:string}|null>(null);
 const [ui,setUi]=useState<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}|null>(null);
 const [generatorLength,setGeneratorLength]=useState(20); const [generatorSymbols,setGeneratorSymbols]=useState(true); const [generated,setGenerated]=useState("");
 async function refresh(){const s=await window.safeVault.status();setStatus(s);if(s.unlocked){setEntries(await window.safeVault.list());setCats(await window.safeVault.categories());setBackupMeta(await window.safeVault.backupMeta());}setUi(await window.safeVault.uiSettings());}
 useEffect(()=>{refresh().catch(e=>setError(e.message));},[]);
 useEffect(()=>{
  const ping=()=>window.safeVault.activity();
  window.addEventListener("pointerdown",ping,{passive:true});
  window.addEventListener("keydown",ping);
  window.addEventListener("wheel",ping,{passive:true});
  window.addEventListener("touchstart",ping,{passive:true});
  const unsubscribe=window.safeVault.onLocked(async info=>{
   setEntries([]);setSelectedId(null);setShowForm(false);setEditing(null);setGenerated("");setShowPassword(false);setRuleFilter(null);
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
 async function exportBackup(){setError("");setBackupBusy(true);try{const r=await window.safeVault.exportBackup(backupPassword);if(r.ok){notify(`加密备份已导出（${r.count} 条记录）`);setBackupMeta(await window.safeVault.backupMeta());}setBackupPassword("");}catch(e:any){setError(e.message||"备份导出失败");}finally{setBackupBusy(false);}}
 async function importBackup(){if(!window.confirm("恢复备份将替换当前密码库中的全部记录，建议先导出当前备份。确定继续吗？"))return;setError("");setBackupBusy(true);try{const r=await window.safeVault.importBackup(restorePassword);if(r.ok){setSelectedId(null);await refresh();notify(`备份恢复成功（${r.count} 条记录）`);}setRestorePassword("");}catch(e:any){setError(e.message||"备份恢复失败");}finally{setBackupBusy(false);}}
 async function inspectBackup(){setError("");setInspectInfo(null);setBackupBusy(true);try{const r=await window.safeVault.backupInspect();if(!r.canceled)setInspectInfo(r);}catch(e:any){setError(e.message||"读取备份信息失败");}finally{setBackupBusy(false);}}
 async function applyUi(patch:Partial<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean}>){try{setUi(await window.safeVault.setUiSettings(patch));}catch(e:any){setError(e.message||"设置保存失败");}}
 async function save(v:Partial<Entry>){await window.safeVault.save(v);setShowForm(false);setEditing(null);await refresh();notify("保存成功");}
 async function remove(id:string){if(!confirmDelete())return;await window.safeVault.remove(id);if(selectedId===id)setSelectedId(null);await refresh();notify("已删除");}
 function confirmDelete(){return window.confirm("确定删除这条密码记录？此操作无法撤销。");}
 async function addCategory(){if(!newCatName.trim())return;setError("");try{const r=await window.safeVault.createCategory(newCatName);setCats(r.categories);setNewCatName("");notify("分类已创建");}catch(e:any){setError(e.message||"创建分类失败");}}
 async function doRenameCat(){if(!renamingCat||!renameValue.trim())return;setError("");try{const r=await window.safeVault.renameCategory(renamingCat,renameValue);setCats(r.categories);setRenamingCat(null);await refresh();notify(`分类已重命名${r.moved?`，迁移 ${r.moved} 条记录`:""}`);}catch(e:any){setError(e.message||"重命名失败");}}
 async function doDeleteCat(){if(!deletingCat)return;setError("");try{const r=await window.safeVault.deleteCategory(deletingCat.name,deleteMoveTo);setCats(r.categories);setDeletingCat(null);if(category===deletingCat.name)setCategory("全部");await refresh();notify(`分类已删除${r.moved?`，迁移 ${r.moved} 条记录`:""}`);}catch(e:any){setError(e.message||"删除失败");}}
 const health=useMemo(()=>analyze(entries,{commonPasswords:COMMON_PASSWORDS}),[entries]);
 const flagged=Object.values(health.perEntry).filter(h=>h.length>0).length;
 const ruleById=new Map<string,HealthRule>(health.rules.map(r=>[r.id,r]));
 const filtered=useMemo(()=>entries.filter(x=>(category==="全部"||x.category===category)&&(tagFilter===null||(x.tags||[]).includes(tagFilter))&&(ruleFilter===null||(health.perEntry[x.id]||[]).includes(ruleFilter))&&[x.title,x.username,x.url,(x.tags||[]).join(" ")].join(" ").toLowerCase().includes(query.toLowerCase())),[entries,health,category,query,tagFilter,ruleFilter]);
 const allTags=useMemo(()=>[...new Set(entries.flatMap(x=>x.tags||[]))].sort(),[entries]);
 const knownNames=new Set(cats.map(c=>c.name));
 const orphanCats=[...new Set(entries.map(x=>x.category).filter(c=>!knownNames.has(c)))];
 const filterCategories=["全部",...cats.map(c=>c.name),...orphanCats];
 const backupStale=entries.length>0&&(!backupMeta?.lastBackupAt||Date.now()-Date.parse(backupMeta.lastBackupAt)>7*24*3600*1000);
 const activeRule=ruleFilter?ruleById.get(ruleFilter):undefined;
 // 从安全检查跳回密码库并定位到某条记录：先清掉其他筛选，保证这条记录一定在列表里。
 function jumpTo(id:string){setRuleFilter(null);setQuery("");setCategory("全部");setTagFilter(null);setSelectedId(id);setShowPassword(false);setTab("vault");}
 // 在密码库里只看命中某条规则的记录。
 function openRule(rule:RuleId){setRuleFilter(rule);setQuery("");setCategory("全部");setTagFilter(null);setSelectedId(null);setTab("vault");}
 const selectedEntry=entries.find(x=>x.id===selectedId)||null;
 const selectedHits=selectedEntry?(health.perEntry[selectedEntry.id]||[]):[];
 const categoryCounts=[...cats,...orphanCats.map(name=>({name,builtin:false}))].map(c=>({name:c.name,count:entries.filter(x=>x.category===c.name).length}));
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
     <div className="stats-grid">
      <div className="stat-card"><div className="stat-icon blue"><KeyRound/></div><div><small>已保存密码</small><strong>{entries.length}</strong><span>条记录</span></div></div>
      <div className="stat-card"><div className="stat-icon purple"><Star/></div><div><small>收藏项目</small><strong>{entries.filter(x=>x.favorite).length}</strong><span>个常用账号</span></div></div>
      <button type="button" className="stat-card" title="查看安全检查" onClick={()=>setTab("security")}><div className="stat-icon green"><ShieldCheck/></div><div><small>安全状态</small><strong>{flagged===0?"良好":"需关注"}</strong><span>{flagged===0?"暂未发现明显问题":`${flagged} 条记录待处理`}</span></div></button>
     </div>
     {backupStale&&<div className="notice backup-remind"><ShieldAlert size={19}/><div><b>备份提醒</b><p>{backupMeta?.lastBackupAt?`上次备份于 ${new Date(backupMeta.lastBackupAt).toLocaleDateString()}，已超过 7 天。`:"这个保险箱还没有创建过备份。"}</p></div><button className="secondary" onClick={()=>setTab("settings")}>前往备份</button></div>}
     {activeRule&&<div className="notice rule-filter"><ShieldAlert size={19}/><div><b>正在查看：{activeRule.title}</b><p>列表里是命中这条规则的 {filtered.length} 条记录，逐条编辑密码即可消除提示。</p></div><button className="secondary" onClick={()=>setRuleFilter(null)}>清除筛选</button></div>}
     <div className="toolbar"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索名称、用户名或网址…"/></div><button className="icon-button" title="刷新" onClick={()=>refresh()}><RefreshCw size={17}/></button></div>
     <div className="category-row">{filterCategories.map(c=><button key={c} className={`chip ${category===c?"selected":""}`} onClick={()=>setCategory(c)}>{c}</button>)}</div>
     {allTags.length>0&&<div className="tag-row">{allTags.map(t=><button key={t} type="button" className={`tag-chip ${tagFilter===t?"selected":""}`} title={tagFilter===t?"点击取消该标签筛选":"按标签筛选"} onClick={()=>setTagFilter(tagFilter===t?null:t)}>#{t}</button>)}</div>}
     <div className="section-head"><h2>所有项目</h2><span>{filtered.length} 条记录</span></div>
     <div className={`vault-layout ${selectedEntry?"has-detail":""}`}>
      <div className="entry-list">
       {filtered.length===0
        ?<div className="empty"><div className="empty-icon"><LockKeyhole/></div><b>{entries.length===0?"你的密码库还是空的":"没有找到匹配的记录"}</b><p>{entries.length===0?"添加第一条账号密码，开始使用 SafeVault。":"试试其他关键词或分类。"}</p>{entries.length===0&&<button className="primary" onClick={()=>setShowForm(true)}><Plus size={16}/>添加第一条密码</button>}</div>
        :filtered.map(item=>{const I=iconFor(item.category);const hits=health.perEntry[item.id]||[];return(
        <div className={`entry-row ${selectedId===item.id?"chosen":""}`} key={item.id}>
         <button type="button" className="entry-main" onClick={()=>{setSelectedId(item.id);setShowPassword(false);}}>
          <span className="entry-logo"><I size={20}/></span>
          <span className="entry-info"><b>{item.title}</b><span>{item.username||item.url||"未填写账号"}</span></span>
          {hits.length>0&&<span className="entry-flag" title={`有 ${hits.length} 项安全提示，详情见安全检查`}><ShieldAlert size={14}/>有安全提示</span>}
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
      <div className="detail-field"><small>密码修改时间</small><b>{selectedEntry.passwordChangedAt?new Date(selectedEntry.passwordChangedAt).toLocaleDateString():"未知（这条记录创建于加入修改时间之前）"}</b></div>
      <div className="detail-field"><small>安全提示</small>{selectedHits.length===0?<b>{selectedEntry.password?"未发现问题":"未填写密码"}</b>:<b className="detail-hints">{selectedHits.map(r=><span key={r} className={`tag-chip static sev-${ruleById.get(r)?.severity}`}>{ruleById.get(r)?.title}</span>)}</b>}</div>
      {(selectedEntry.tags||[]).length>0&&<div className="detail-field"><small>标签</small><b className="detail-tags">{selectedEntry.tags!.map(t=><span key={t} className="tag-chip static">#{t}</span>)}</b></div>}
       <div className="detail-notes"><small>备注</small><p>{selectedEntry.notes||"暂无备注"}</p></div>
       <div className="detail-actions"><button className="secondary" onClick={()=>{setEditing(selectedEntry);setShowForm(true)}}><Edit3 size={15}/>编辑</button><button className="secondary danger" onClick={()=>remove(selectedEntry.id)}><Trash2 size={15}/>删除</button></div>
       <div className="detail-date">最近更新：{new Date(selectedEntry.updatedAt).toLocaleString()}</div>
      </aside>}
     </div>
    </>}
    {tab==="generator"&&<><div className="page-heading"><div><div className="eyebrow">STRONG PASSWORDS</div><h1>密码生成器</h1><p>生成难以猜测的随机密码，避免重复使用。</p></div></div><div className="generator-card"><div className="generator-title"><div className="stat-icon purple"><KeyRound/></div><div><h2>生成安全密码</h2><p>密码仅在本机生成，不会发送到网络。</p></div></div><div className="generated-box"><code>{generated||"点击下方按钮生成密码"}</code><button className="icon-button" disabled={!generated} onClick={()=>copy(generated)}><Copy size={18}/></button></div><div className="range-label"><label>密码长度</label><b>{generatorLength} 位</b></div><input className="range" type="range" min="12" max="64" value={generatorLength} onChange={e=>setGeneratorLength(+e.target.value)}/><label className="check-option"><input type="checkbox" checked={generatorSymbols} onChange={e=>setGeneratorSymbols(e.target.checked)}/>包含特殊字符</label><button className="primary wide" onClick={async()=>setGenerated(await window.safeVault.generate({length:generatorLength,symbols:generatorSymbols}))}><RefreshCw size={17}/>生成新密码</button><div className="tip"><ShieldCheck size={17}/> 建议为每个网站使用不同的随机密码。</div></div></>}
    {tab==="categories"&&<><div className="page-heading"><div><div className="eyebrow">ORGANIZE YOUR VAULT</div><h1>分类管理</h1><p>新建自定义分类，重命名或删除已有分类；受影响的记录会自动迁移。</p></div></div>
     <div className="category-create"><input value={newCatName} onChange={e=>setNewCatName(e.target.value)} placeholder="新分类名称（最多 40 字）" maxLength={40} onKeyDown={e=>{if(e.key==="Enter"){e.preventDefault();addCategory();}}}/><button className="primary" onClick={addCategory}><Plus size={16}/>新建分类</button></div>
     {error&&<div className="error">{error}</div>}
     <div className="category-manage-grid">{categoryCounts.map(({name,count})=>{const I=iconFor(name);const isBuiltin=cats.find(c=>c.name===name)?.builtin;return(
      renamingCat===name
      ?<div className="category-card editing" key={name}><span className="entry-logo"><I size={20}/></span><input autoFocus value={renameValue} onChange={e=>setRenameValue(e.target.value)} maxLength={40} onKeyDown={e=>{if(e.key==="Enter"){e.preventDefault();doRenameCat();}if(e.key==="Escape"){e.preventDefault();setRenamingCat(null);}}}/><button className="icon-button" title="保存重命名" onClick={doRenameCat}><Check size={17}/></button><button className="icon-button" title="取消" onClick={()=>setRenamingCat(null)}><X size={17}/></button></div>
      :<div className="category-card" key={name}><button type="button" className="category-main" onClick={()=>{setCategory(name);setTab("vault");setSelectedId(null)}}><span className="entry-logo"><I size={20}/></span><span className="category-info"><b>{name}{isBuiltin&&<small className="category-builtin">内置</small>}</b><small>{count} 条记录</small></span><ChevronRight size={17}/></button><div className="category-actions"><button type="button" title="重命名" onClick={()=>{setRenamingCat(name);setRenameValue(name);}}><Edit3 size={15}/></button><button type="button" title={isBuiltin?"内置分类不能删除，可重命名":"删除分类" } disabled={isBuiltin} onClick={()=>{setDeletingCat({name,builtin:!!isBuiltin});setDeleteMoveTo("其他");}}><Trash2 size={15}/></button></div></div>
     )})}</div>
     <div className="notice"><ShieldCheck size={19}/><div><b>分类说明</b><p>分类与记录同样加密存储。删除自定义分类时，其中的记录会迁移到你选择的目标分类；内置分类可重命名但不能删除，用于兜底。标签在编辑记录时添加。</p></div></div></>}
     {tab==="settings"&&<>
     <div className="page-heading"><div><div className="eyebrow">PREFERENCES & SECURITY</div><h1>设置</h1><p>查看 SafeVault 当前运行方式与本地安全信息。</p></div></div><div className="settings-list"><section><div className="settings-icon"><LockKeyhole/></div><div><b>本地保险箱</b><p>密码记录保存在本机 SQLite 数据库中，记录内容使用 AES-256-GCM 加密。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><KeyRound/></div><div><b>主密码派生</b><p>使用 Argon2id 从主密码派生保险箱密钥。主密码不会被保存。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><ShieldCheck/></div><div><b>网络与同步</b><p>当前版本不提供账号系统、云端存储或云同步，核心密码管理功能可离线使用。</p></div><span className="setting-state">纯本地</span></section><section><div className="settings-icon"><Activity/></div><div><b>自动锁定</b><p>{ui?(ui.autoLockMinutes===0?"自动锁定已关闭，仅在手动锁定或系统休眠时锁定。":`连续 ${ui.autoLockMinutes} 分钟没有键盘或鼠标操作时自动锁定；设备进入系统休眠时也会锁定。`):"连续 5 分钟没有键盘或鼠标操作时自动锁定；设备进入系统休眠时也会锁定。"}</p></div><span className="setting-state">{ui?(ui.autoLockMinutes===0?"已关闭":`${ui.autoLockMinutes} 分钟`):"5 分钟"}</span></section></div>
<div className="backup-card"><h2>外观</h2><p>选择界面主题；“跟随系统”会自动匹配 Windows 的深浅色模式，切换后立即生效并记住选择。</p><div className="theme-options"><label><input type="radio" name="sv-theme" checked={theme==="system"} onChange={()=>setTheme("system")}/>跟随系统</label><label><input type="radio" name="sv-theme" checked={theme==="light"} onChange={()=>setTheme("light")}/>明亮</label><label><input type="radio" name="sv-theme" checked={theme==="dark"} onChange={()=>setTheme("dark")}/>暗色</label></div></div>
<div className="backup-card"><h2>桌面行为</h2><p>托盘常驻与锁定行为；设置保存在本机，不涉及敏感数据。</p>
<label>无操作自动锁定<select className="ui-select" value={ui?.autoLockMinutes??5} disabled={!ui} onChange={e=>applyUi({autoLockMinutes:Number(e.target.value)})}><option value={1}>1 分钟</option><option value={5}>5 分钟（推荐）</option><option value={10}>10 分钟</option><option value={15}>15 分钟</option><option value={0}>永不（有风险）</option></select></label>
<label>关闭窗口时<select className="ui-select" value={ui?(ui.minimizeToTray?"tray":"quit"):"tray"} disabled={!ui} onChange={e=>applyUi({minimizeToTray:e.target.value==="tray"})}><option value="tray">最小化到托盘（推荐）</option><option value="quit">退出应用</option></select></label>
<label className="check-line"><input type="checkbox" checked={!!ui?.globalShortcutEnabled} disabled={!ui} onChange={e=>applyUi({globalShortcutEnabled:e.target.checked})}/>全局快捷键锁定（Ctrl+Alt+L）{ui&&ui.shortcut==="conflict"&&<span className="shortcut-warn">快捷键被其他程序占用</span>}</label>
<div className="ui-meta"><span>版本 {ui?.version??"—"}</span><span>数据目录 {ui?.dataDir??"—"}</span></div></div>
     <div className="backup-card"><h2>加密备份与恢复</h2><p>备份使用独立口令通过 Argon2id 派生密钥，并以 AES-256-GCM 加密。备份口令不会保存，请务必妥善保管。</p><label>备份口令（至少 12 个字符）<input type="password" value={backupPassword} onChange={e=>setBackupPassword(e.target.value)} placeholder="设置独立的备份口令" minLength={12}/></label><div className="backup-actions"><button className="primary" disabled={backupBusy||backupPassword.length<12} onClick={exportBackup}>导出加密备份</button><button className="secondary" disabled={backupBusy} onClick={inspectBackup}>预览备份信息</button></div>
      {inspectInfo&&<div className="backup-inspect"><div><small>格式</small><b>{inspectInfo.format} v{inspectInfo.version}</b></div><div><small>导出时间</small><b>{inspectInfo.exportedAt?new Date(inspectInfo.exportedAt).toLocaleString():"未知（旧版备份）"}</b></div><div><small>记录数</small><b>{inspectInfo.entryCount==null?"未知（旧版备份）":inspectInfo.entryCount}</b></div></div>}
      <div className="backup-divider"/>
      <label>恢复口令<input type="password" value={restorePassword} onChange={e=>setRestorePassword(e.target.value)} placeholder="输入创建备份时使用的口令"/></label><button className="secondary" disabled={backupBusy||restorePassword.length<12} onClick={importBackup}>选择备份文件并恢复</button>{error&&<div className="error">{error}</div>}<small>恢复会替换当前密码库中的全部记录；恢复前请先备份当前数据。备份文件可迁移到其他设备，恢复后的记录使用当前保险箱主密码重新加密。预览只读取文件头元数据，不会解密内容。</small>
      {backupMeta&&!!backupMeta.history?.length&&<div className="backup-history"><small>最近导出</small>{backupMeta.history.map((h,i)=><div key={i} className="backup-history-item"><b>{h.file.split(/[\\/]/).pop()}</b><span>{new Date(h.exportedAt).toLocaleString()} · {h.count} 条</span></div>)}</div>}</div>
     <div className="notice"><ShieldAlert size={19}/><div><b>安全提醒</b><p>请妥善保管主密码。忘记主密码时，当前版本没有密码找回或万能解锁机制；请定期创建加密备份，并妥善保管备份口令。复制的内容会在 30 秒后尝试自动清理。</p></div></div></>}
    {tab==="security"&&<SecurityPage health={health} entries={entries} onOpenEntry={jumpTo} onOpenRule={openRule}/>}
   </div>
  </main>
  {showForm&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setShowForm(false)}}><div className="modal"><div className="modal-head"><div><h2>{editing?"编辑密码":"添加密码"}</h2><p>记录会在本地加密后保存。</p></div><button className="icon-button" onClick={()=>setShowForm(false)}><X/></button></div><EntryForm initial={editing} catNames={cats.map(c=>c.name).concat(orphanCats)} onSave={save} onCancel={()=>setShowForm(false)}/></div></div>}
  {deletingCat&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setDeletingCat(null)}}><div className="modal"><div className="modal-head"><div><h2>删除分类「{deletingCat.name}」</h2><p>删除不可撤销。该分类下的记录会迁移到目标分类。</p></div><button className="icon-button" onClick={()=>setDeletingCat(null)}><X/></button></div><div className="entry-form"><label>迁移记录到<select value={deleteMoveTo} onChange={e=>setDeleteMoveTo(e.target.value)}>{cats.filter(c=>c.name!==deletingCat.name).map(c=><option key={c.name}>{c.name}</option>)}</select></label>{error&&<div className="error">{error}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={()=>setDeletingCat(null)}>取消</button><button type="button" className="secondary danger" onClick={doDeleteCat}><Trash2 size={15}/>删除并迁移</button></div></div></div></div>}
  {toast&&<div className="toast"><Check size={17}/>{toast}</div>}
 </div>
}
function EntryForm({initial,catNames,onSave,onCancel}:{initial:Entry|null;catNames:string[];onSave:(v:Partial<Entry>)=>void;onCancel:()=>void}){
 const [v,setV]=useState<Partial<Entry>>(initial||{title:"",username:"",password:"",url:"",category:catNames[0]||"网站",notes:"",favorite:false,tags:[]});
 const [visible,setVisible]=useState(false); const [err,setErr]=useState("");
 const [tagInput,setTagInput]=useState("");
 // 用生成器填入 20 位强密码，并显示明文方便确认；想隐藏可再点眼睛按钮。
 const fillGenerated=async()=>{const p=await window.safeVault.generate({length:20,symbols:true});set("password",p);setVisible(true);};
 const set=(k:keyof Entry,val:any)=>setV(p=>({...p,[k]:val}));
 const addTag=()=>{const t=tagInput.trim().slice(0,40);setTagInput("");if(!t)return;const cur=v.tags||[];if(cur.length>=8){setErr("最多 8 个标签。");return;}if(cur.includes(t)){setErr("标签已存在。");return;}setErr("");set("tags",[...cur,t]);};
 const removeTag=(t:string)=>set("tags",(v.tags||[]).filter(x=>x!==t));
 return <form className="entry-form" onSubmit={e=>{e.preventDefault();if(!v.title?.trim()||!v.password){setErr("名称和密码为必填项。");return;}onSave(v);}}>
  <label>名称 <input autoFocus value={v.title||""} onChange={e=>set("title",e.target.value)} placeholder="例如：Google"/></label>
  <div className="form-grid"><label>分类<select value={v.category||catNames[0]||"网站"} onChange={e=>set("category",e.target.value)}>{(v.category&&!catNames.includes(v.category)?[v.category]:[]).concat(catNames).map(c=><option key={c}>{c}</option>)}</select></label><label>网址<input value={v.url||""} onChange={e=>set("url",e.target.value)} placeholder="https://example.com"/></label></div>
  <label>用户名 / 邮箱<input value={v.username||""} onChange={e=>set("username",e.target.value)} placeholder="登录账号"/></label>
  <label>密码<div className="password-input"><input type={visible?"text":"password"} value={v.password||""} onChange={e=>set("password",e.target.value)} placeholder="输入密码"/><button type="button" className="generate" title="用生成器换一个强密码（20 位，含特殊字符）" onClick={fillGenerated}><RefreshCw size={17}/></button><button type="button" onClick={()=>setVisible(!visible)}>{visible?<EyeOff size={17}/>:<Eye size={17}/>}</button></div><PasswordHint password={v.password||""} username={v.username||""}/></label>
  <label>标签<div className="tag-editor">{(v.tags||[]).map(t=><button key={t} type="button" className="tag-chip static removable" title="点击移除标签" onClick={()=>removeTag(t)}>#{t}<X size={12}/></button>)}<input value={tagInput} onChange={e=>setTagInput(e.target.value)} onKeyDown={e=>{if(e.key==="Enter"||e.key===","){e.preventDefault();addTag();}}} placeholder={(v.tags||[]).length?"再添加一个标签（回车确认）":"添加标签，如：工作 / 邮箱（回车确认）"} maxLength={40}/></div></label>
  <label>备注<textarea value={v.notes||""} onChange={e=>set("notes",e.target.value)} rows={3} placeholder="可选备注"/></label>
  <label className="check-option"><input type="checkbox" checked={!!v.favorite} onChange={e=>set("favorite",e.target.checked)}/>加入收藏</label>
  {err&&<div className="error">{err}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={onCancel}>取消</button><button className="primary">保存密码</button></div>
 </form>
}
// 表单里实时给出的密码提示：只做与历史无关的四项检查，命中时说明原因，全部通过时给一句确认。
function PasswordHint({password,username}:{password:string;username:string}){
 const hits=useMemo(()=>password?checkPassword(password,{commonPasswords:COMMON_PASSWORDS,username}):[],[password,username]);
 if(!password)return null;
 if(hits.length===0)return <div className="pw-hint ok"><Check size={14}/>强度不错</div>;
 return <div className="pw-hint warn"><ShieldAlert size={14}/>{hits.map(h=>RULE_SHORT[h]).join("；")}</div>;
}
// 安全检查页：一个分数加逐条规则的命中清单。分数完全由这些规则扣出来，每项扣了多少都摆在明面上。
function SecurityPage({health,entries,onOpenEntry,onOpenRule}:{health:HealthReport;entries:Entry[];onOpenEntry:(id:string)=>void;onOpenRule:(rule:RuleId)=>void}){
 const titles=new Map(entries.map(e=>[e.id,e.title]));
 const flagged=Object.values(health.perEntry).filter(h=>h.length>0).length;
 const tone=health.score>=90?"":health.score>=70?"mid":"low";
 const name=(id:string)=>titles.get(id)||"未命名记录";
 return <>
  <div className="page-heading"><div><div className="eyebrow">SECURITY OVERVIEW</div><h1>安全检查</h1><p>按本地规则逐条检查密码的健康状况，全程不联网。</p></div></div>
  <div className="health-grid">
   <div className="health-side">
   <div className={`health-score ${tone}`}><small>健康评分</small><strong>{health.score}</strong><span>满分 100</span><p>{entries.length===0?"密码库还没有记录，添加之后这里会开始检查。":health.checkedCount===0?"记录都没有填写密码。":flagged===0?"所有记录都没有发现问题。":`${flagged} 条记录有待处理项，逐条修改后评分会回升。`}</p></div>
   <div className="notice"><ShieldAlert size={19}/><div><b>检查范围说明</b><p>检查全部在本机完成，不联网，也不查询泄露数据库。规则只看密码本身的特点，识别不了在常见密码上改几个字母的变形；评分高不代表密码绝对安全，重要账户请开启多因素认证。修复方法：编辑记录，点密码栏里的生成按钮换一个强密码。</p></div></div>
   </div>
   <div className="rule-list">{health.rules.map(r=><div className={`rule sev-${r.severity} ${r.hits.length?"hit":""}`} key={r.id}>
    <div className="rule-head"><b>{r.title}</b><span className="rule-count">{r.hits.length?`${r.hits.length} 条命中`:"未命中"}</span>{r.hits.length>0&&<span className="rule-points">扣 {Math.round(r.pointsLost*10)/10} 分</span>}</div>
    <p>{r.desc}</p>
    {r.hits.length>0&&<div className={`rule-targets ${r.id==="reused"?"groups":""}`}>
     {r.id==="reused"
      ?health.reusedGroups.map((g,i)=><div className="reuse-group" key={i}>{g.ids.map(id=><button key={id} type="button" className="tag-chip jump" onClick={()=>onOpenEntry(id)}>{name(id)}</button>)}<small>共用同一个密码</small></div>)
      :r.hits.slice(0,6).map(id=><button key={id} type="button" className="tag-chip jump" onClick={()=>onOpenEntry(id)}>{name(id)}</button>)}
     {r.id!=="reused"&&r.hits.length>6&&<button type="button" className="tag-chip jump more" onClick={()=>onOpenRule(r.id)}>还有 {r.hits.length-6} 条</button>}
     <button type="button" className="link-button" onClick={()=>onOpenRule(r.id)}>在密码库中查看</button>
    </div>}
    {r.id==="stale"&&health.unknownAge>0&&<p>另有 {health.unknownAge} 条记录不知道密码是什么时候改的，修改一次密码后开始计时。</p>}
   </div>)}</div>
  </div>
 </>;
}
export default App;
