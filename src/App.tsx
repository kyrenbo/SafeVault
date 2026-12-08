import React,{useEffect,useMemo,useState} from "react";
import {ShieldCheck,LockKeyhole,Search,Plus,Globe,Mail,Briefcase,Wallet,KeyRound,Settings,LogOut,Eye,EyeOff,Copy,Edit3,Trash2,Star,MoreHorizontal,ShieldAlert,Check,RefreshCw,X,ChevronRight,LayoutDashboard,FolderLock,Activity} from "lucide-react";

const categories=["全部","网站","邮箱","社交","工作","金融","其他"];
const iconFor=(c:string)=> c==="邮箱"?Mail:c==="工作"?Briefcase:c==="金融"?Wallet:Globe;
function App(){
 const [status,setStatus]=useState<{exists:boolean;unlocked:boolean}|null>(null);
 const [entries,setEntries]=useState<Entry[]>([]);
 const [master,setMaster]=useState(""); const [confirm,setConfirm]=useState("");
 const [error,setError]=useState(""); const [busy,setBusy]=useState(false);
 const [query,setQuery]=useState(""); const [category,setCategory]=useState("全部"); const [tab,setTab]=useState("vault");
 const [editing,setEditing]=useState<Entry|null>(null); const [showForm,setShowForm]=useState(false);
 const [showPassword,setShowPassword]=useState(false); const [toast,setToast]=useState("");
 const [generatorLength,setGeneratorLength]=useState(20); const [generatorSymbols,setGeneratorSymbols]=useState(true); const [generated,setGenerated]=useState("");
 async function refresh(){const s=await window.safeVault.status();setStatus(s);if(s.unlocked)setEntries(await window.safeVault.list());}
 useEffect(()=>{refresh().catch(e=>setError(e.message));},[]);
 async function submitAuth(e:React.FormEvent){e.preventDefault();setError("");setBusy(true);try{if(status?.exists)await window.safeVault.unlock(master);else{if(master!==confirm)throw new Error("两次输入的主密码不一致。");await window.safeVault.create(master);}setMaster("");setConfirm("");await refresh();}catch(e:any){setError(e.message||"操作失败");}finally{setBusy(false);}}
 async function lock(){await window.safeVault.lock();setEntries([]);await refresh();setTab("vault");}
 function notify(s:string){setToast(s);setTimeout(()=>setToast(""),2200);}
 async function copy(s:string){await window.safeVault.copy(s);notify("已复制到剪贴板");}
 async function save(v:Partial<Entry>){await window.safeVault.save(v);setShowForm(false);setEditing(null);await refresh();notify("保存成功");}
 async function remove(id:string){if(!confirmDelete())return;await window.safeVault.remove(id);await refresh();notify("已删除");}
 function confirmDelete(){return window.confirm("确定删除这条密码记录？此操作无法撤销。");}
 const filtered=useMemo(()=>entries.filter(x=>(category==="全部"||x.category===category)&&[x.title,x.username,x.url].join(" ").toLowerCase().includes(query.toLowerCase())),[entries,category,query]);
 const weak=entries.filter(x=>x.password.length<12).length;
 const duplicates=entries.filter((x,i)=>entries.findIndex(y=>y.password===x.password)!==i).length;
 if(!status)return <div className="loading">正在启动 SafeVault…</div>;
 if(!status.unlocked)return <main className="auth-wrap"><div className="auth-card"><div className="brand-mark"><ShieldCheck size={30}/></div><div className="eyebrow">PRIVATE PASSWORD VAULT</div><h1>{status.exists?"欢迎回来":"创建你的安全保险箱"}</h1><p className="muted">{status.exists?"输入主密码以解锁本地密码库。":"设置一个强主密码。它是解密保险箱的唯一凭据。"}</p><form onSubmit={submitAuth} className="auth-form"><label>主密码<input autoFocus type="password" value={master} onChange={e=>setMaster(e.target.value)} placeholder="至少 12 个字符" minLength={12} required/></label>{!status.exists&&<label>确认主密码<input type="password" value={confirm} onChange={e=>setConfirm(e.target.value)} placeholder="再次输入主密码" required/></label>}{error&&<div className="error">{error}</div>}<button className="primary wide" disabled={busy}>{busy?"处理中…":status.exists?"解锁保险箱":"创建保险箱"}</button></form><div className="auth-foot"><LockKeyhole size={14}/> 本地加密 · 不上传服务器</div></div></main>;
 return <div className="app-shell">
  <aside className="sidebar"><div className="brand"><div className="brand-mark small"><ShieldCheck size={22}/></div><div><b>SafeVault</b><small>私人密码保险箱</small></div></div>
   <div className="side-label">工作空间</div><button className={`nav-item ${tab==="vault"?"active":""}`} onClick={()=>setTab("vault")}><FolderLock size={18}/>密码库<span className="nav-count">{entries.length}</span></button><button className={`nav-item ${tab==="generator"?"active":""}`} onClick={()=>setTab("generator")}><KeyRound size={18}/>密码生成器</button><button className={`nav-item ${tab==="security"?"active":""}`} onClick={()=>setTab("security")}><Activity size={18}/>安全检查</button>
   <div className="sidebar-bottom"><div className="local-card"><div className="local-icon"><ShieldCheck size={17}/></div><div><b>本地保护已启用</b><small>数据仅保存在此设备</small></div></div><button className="nav-item" onClick={lock}><LogOut size={18}/>锁定保险箱</button><div className="version">SAFEVAULT DESKTOP · DEMO</div></div>
  </aside>
  <main className="main"><header className="topbar"><div><div className="breadcrumb">保险箱 <ChevronRight size={14}/> <b>{tab==="vault"?"密码库":tab==="generator"?"密码生成器":"安全检查"}</b></div></div><div className="top-actions"><span className="secure-pill"><span/>已加密</span><button className="avatar" title="锁定保险箱" onClick={lock}><LockKeyhole size={17}/></button></div></header>
   <div className="content">
    {tab==="vault"&&<><div className="page-heading"><div><div className="eyebrow">YOUR DIGITAL SAFE</div><h1>密码库</h1><p>集中管理你的账号与密码，安全又省心。</p></div><button className="primary" onClick={()=>{setEditing(null);setShowForm(true)}}><Plus size={17}/>添加密码</button></div>
     <div className="stats-grid"><div className="stat-card"><div className="stat-icon blue"><KeyRound/></div><div><small>已保存密码</small><strong>{entries.length}</strong><span>条记录</span></div></div><div className="stat-card"><div className="stat-icon purple"><Star/></div><div><small>收藏项目</small><strong>{entries.filter(x=>x.favorite).length}</strong><span>个常用账号</span></div></div><div className="stat-card"><div className="stat-icon green"><ShieldCheck/></div><div><small>安全状态</small><strong>{weak+duplicates===0?"良好":"需关注"}</strong><span>{weak+duplicates===0?"暂未发现明显问题":`${weak+duplicates} 项待检查`}</span></div></div></div>
     <div className="toolbar"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索名称、用户名或网址…"/></div><button className="icon-button" title="刷新" onClick={()=>refresh()}><RefreshCw size={17}/></button></div>
     <div className="category-row">{categories.map(c=><button key={c} className={`chip ${category===c?"selected":""}`} onClick={()=>setCategory(c)}>{c}</button>)}</div>
     <div className="section-head"><h2>所有项目</h2><span>{filtered.length} 条记录</span></div>
     <div className="entry-list">{filtered.length===0?<div className="empty"><div className="empty-icon"><LockKeyhole/></div><b>{entries.length===0?"你的密码库还是空的":"没有找到匹配的记录"}</b><p>{entries.length===0?"添加第一条账号密码，开始使用 SafeVault。":"试试其他关键词或分类。"}</p>{entries.length===0&&<button className="primary" onClick={()=>setShowForm(true)}><Plus size={16}/>添加第一条密码</button>}</div>:filtered.map(item=>{const I=iconFor(item.category);return <div className="entry-row" key={item.id}><div className="entry-logo"><I size={20}/></div><div className="entry-info"><b>{item.title}</b><span>{item.username||item.url||"未填写账号"}</span></div><span className="category-tag">{item.category}</span><div className="entry-actions"><button title="复制密码" onClick={()=>copy(item.password)}><Copy size={16}/></button><button title="编辑" onClick={()=>{setEditing(item);setShowForm(true)}}><Edit3 size={16}/></button><button title="删除" onClick={()=>remove(item.id)}><Trash2 size={16}/></button></div><button className={`favorite ${item.favorite?"on":""}`} title="收藏" onClick={()=>save({...item,favorite:!item.favorite})}><Star size={17} fill={item.favorite?"currentColor":"none"}/></button></div>})}</div>
    </>}
    {tab==="generator"&&<><div className="page-heading"><div><div className="eyebrow">STRONG PASSWORDS</div><h1>密码生成器</h1><p>生成难以猜测的随机密码，避免重复使用。</p></div></div><div className="generator-card"><div className="generator-title"><div className="stat-icon purple"><KeyRound/></div><div><h2>生成安全密码</h2><p>密码仅在本机生成，不会发送到网络。</p></div></div><div className="generated-box"><code>{generated||"点击下方按钮生成密码"}</code><button className="icon-button" disabled={!generated} onClick={()=>copy(generated)}><Copy size={18}/></button></div><div className="range-label"><label>密码长度</label><b>{generatorLength} 位</b></div><input className="range" type="range" min="12" max="64" value={generatorLength} onChange={e=>setGeneratorLength(+e.target.value)}/><label className="check-option"><input type="checkbox" checked={generatorSymbols} onChange={e=>setGeneratorSymbols(e.target.checked)}/>包含特殊字符</label><button className="primary wide" onClick={async()=>setGenerated(await window.safeVault.generate({length:generatorLength,symbols:generatorSymbols}))}><RefreshCw size={17}/>生成新密码</button><div className="tip"><ShieldCheck size={17}/> 建议为每个网站使用不同的随机密码。</div></div></>}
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
