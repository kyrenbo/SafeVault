import React,{useEffect,useMemo,useRef,useState} from "react";
import {ShieldCheck,LockKeyhole,Search,Plus,Globe,Mail,Briefcase,KeyRound,Settings,LogOut,Eye,EyeOff,Copy,Edit3,Trash2,Star,MoreHorizontal,ShieldAlert,Check,RefreshCw,X,ChevronRight,LayoutDashboard,FolderLock,Activity,Sun,Moon,Users,CreditCard,FolderOpen,Server,Cloud,Code,Smartphone,Gamepad2,ShoppingCart,Home,Wifi,Car,Plane,Heart,GraduationCap,Music,Film,BookOpen,Building2,Tag,GripVertical,Palette,Upload,type LucideIcon} from "lucide-react";
import {analyze,checkPassword,parsePasswordList,type HealthReport,type HealthRule,type RuleId} from "./security/password-health";
import categoryStyle from "../electron/category-style.json";
import commonPasswordText from "./data/common-passwords.txt?raw";
import {TotpField} from "./TotpField";
import {TrashPage} from "./TrashPage";
import RecoveryScreen from "./RecoveryScreen";
// 常见密码字典随应用打包，检查全程在本机完成。
const COMMON_PASSWORDS=parsePasswordList(commonPasswordText);
const RULE_SHORT:Record<string,string>={common:"常见密码，很容易被猜中",short:"长度不足 12 位","similar-username":"和用户名太像","low-entropy":"字符组成太单一"};

// 解锁前的回退显示；解锁后由 categories:list 提供（首次读取会播种这六项）。
const FALLBACK_CATEGORIES:Category[]=[{name:"网站",builtin:true,icon:"globe",color:"blue"},{name:"邮箱",builtin:true,icon:"mail",color:"teal"},{name:"社交",builtin:true,icon:"users",color:"purple"},{name:"工作",builtin:true,icon:"briefcase",color:"orange"},{name:"金融",builtin:true,icon:"credit-card",color:"green"},{name:"其他",builtin:true,icon:"folder-open",color:"grey"}];
// 图标 id 的可选值在 electron/category-style.json；这里必须覆盖每一个 id，少一个类型检查就报错。
const ICON_COMPONENTS:Record<CategoryIcon,LucideIcon>={globe:Globe,mail:Mail,users:Users,briefcase:Briefcase,"credit-card":CreditCard,"folder-open":FolderOpen,"key-round":KeyRound,server:Server,cloud:Cloud,code:Code,smartphone:Smartphone,gamepad:Gamepad2,"shopping-cart":ShoppingCart,home:Home,wifi:Wifi,car:Car,plane:Plane,heart:Heart,"graduation-cap":GraduationCap,music:Music,film:Film,"book-open":BookOpen,building2:Building2,tag:Tag};
// 记录引用了不在分类列表里的分类名时（例如恢复了不含该分类的备份），按这个外观显示。
const ORPHAN_STYLE:Pick<Category,"icon"|"color">={icon:"tag",color:"grey"};
// 把分类颜色写到元素的 --cat / --cat-soft 上，具体外观由样式表决定。
const catVars=(color:CategoryColor)=>({"--cat":`var(--cat-${color}-strong)`,"--cat-soft":`var(--cat-${color}-soft)`} as React.CSSProperties);
function App(){
 const [status,setStatus]=useState<{exists:boolean;unlocked:boolean;needsRecovery?:boolean;reason?:string;kind?:string;dataDir?:string}|null>(null);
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
 const [deletingCat,setDeletingCat]=useState<{name:string}|null>(null); const [deleteMoveTo,setDeleteMoveTo]=useState("其他");
 const [stylingCat,setStylingCat]=useState<string|null>(null);
 // 拖拽排序：拖动中只改 draftOrder（卡片即时让位），松手后才保存。dragOrder 供 document 上的监听读最新顺序。
 const [draftOrder,setDraftOrder]=useState<string[]|null>(null); const [draggingName,setDraggingName]=useState<string|null>(null);
 const dragOrder=useRef<string[]|null>(null); const gridRef=useRef<HTMLDivElement>(null);
 const [backupPassword,setBackupPassword]=useState(""); const [restorePassword,setRestorePassword]=useState(""); const [backupBusy,setBackupBusy]=useState(false);
 const [backupMeta,setBackupMeta]=useState<{lastBackupAt?:string|null;history?:{file:string;count:number;exportedAt:string}[]}|null>(null);
 const [inspectInfo,setInspectInfo]=useState<{format?:string;version?:number;exportedAt?:string|null;entryCount?:number|null;file?:string}|null>(null);
 const [csvInfo,setCsvInfo]=useState<{file?:string;profile?:string;total?:number;willImport?:number;duplicateCount?:number;skippedCount?:number;warnings?:number;categoriesCount?:number}|null>(null);
 const [csvBusy,setCsvBusy]=useState(false);
  const [trash,setTrash]=useState<TrashItem[]>([]);
 const [ui,setUi]=useState<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean;version:string;dataDir:string;shortcut:string}|null>(null);
 const [generatorLength,setGeneratorLength]=useState(20); const [generatorSymbols,setGeneratorSymbols]=useState(true); const [generated,setGenerated]=useState("");
 async function refresh(){const s=await window.safeVault.status();setStatus(s);if(s.unlocked){setEntries(await window.safeVault.list());setCats(await window.safeVault.categories());setBackupMeta(await window.safeVault.backupMeta());}setUi(await window.safeVault.uiSettings());}
 const [pwDialog,setPwDialog]=useState(false);
 // 提示条共用一个消失计时器：新提示出现时先取消上一个，否则前一条的计时器会把后一条提前清掉。
 const toastTimer=useRef<number>();
 useEffect(()=>{refresh().catch(e=>setError(e.message));},[]);
 useEffect(()=>{
  const ping=()=>window.safeVault.activity();
  window.addEventListener("pointerdown",ping,{passive:true});
  window.addEventListener("keydown",ping);
  window.addEventListener("wheel",ping,{passive:true});
  window.addEventListener("touchstart",ping,{passive:true});
  const unsubscribe=window.safeVault.onLocked(async info=>{
   setEntries([]);setSelectedId(null);setShowForm(false);setEditing(null);setGenerated("");setShowPassword(false);setRuleFilter(null);setPwDialog(false);setBackupPassword("");setRestorePassword("");setCsvInfo(null);setTrash([]);
   const s=await window.safeVault.status();setStatus(s);
   setTab("vault");
   notify(info.reason==="idle"?"因长时间无操作，保险箱已自动锁定":info.reason==="suspend"?"设备休眠，保险箱已自动锁定":"保险箱已锁定",3000);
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
 function notify(s:string,ms=2200){setToast(s);clearTimeout(toastTimer.current);toastTimer.current=window.setTimeout(()=>setToast(""),ms);}
 async function copy(s:string){await window.safeVault.copy(s);notify("已复制到剪贴板");}
 async function exportBackup(){setError("");setBackupBusy(true);try{const r=await window.safeVault.exportBackup(backupPassword);if(r.ok){notify(`加密备份已导出（${r.count} 条记录）`);setBackupMeta(await window.safeVault.backupMeta());}setBackupPassword("");}catch(e:any){setError(e.message||"备份导出失败");}finally{setBackupBusy(false);}}
 async function importBackup(){if(!window.confirm("恢复备份将替换当前密码库中的全部记录。已有的分类会保留，备份里缺少的分类会补建。建议先导出当前备份，确定继续吗？"))return;setError("");setBackupBusy(true);try{const r=await window.safeVault.importBackup(restorePassword);if(r.ok){setSelectedId(null);await refresh();notify(r.categoriesAdded?`备份恢复成功（${r.count} 条记录，补建 ${r.categoriesAdded} 个分类）`:`备份恢复成功（${r.count} 条记录）`);}setRestorePassword("");}catch(e:any){setError(e.message||"备份恢复失败");}finally{setBackupBusy(false);}}
 async function inspectBackup(){setError("");setInspectInfo(null);setBackupBusy(true);try{const r=await window.safeVault.backupInspect();if(!r.canceled)setInspectInfo(r);}catch(e:any){setError(e.message||"读取备份信息失败");}finally{setBackupBusy(false);}}
 // CSV 导入（追加不覆盖）：预览只拿统计，行内容不出主进程；确认后才真正写库。
 async function csvPreview(){setError("");setCsvBusy(true);try{const r=await window.safeVault.csvPreview();if(!r.canceled)setCsvInfo(r);}catch(e:any){setError(e.message||"读取 CSV 失败");}finally{setCsvBusy(false);}}
 async function csvRun(){setCsvBusy(true);try{const r=await window.safeVault.csvRun();if(!r.canceled){setCsvInfo(null);await refresh();notify(`导入完成：新增 ${r.imported} 条，跳过重复 ${r.duplicateCount} 条，补建分类 ${r.categoriesAdded} 个。源 CSV 是明文，确认无误后请删除。`);}}catch(e:any){setError(e.message||"导入失败");}finally{setCsvBusy(false);}}
 async function applyUi(patch:Partial<{autoLockMinutes:number;minimizeToTray:boolean;globalShortcutEnabled:boolean}>){try{setUi(await window.safeVault.setUiSettings(patch));}catch(e:any){setError(e.message||"设置保存失败");}}
 async function save(v:Partial<Entry>){await window.safeVault.save(v);setShowForm(false);setEditing(null);await refresh();notify("保存成功");}
 async function remove(id:string){if(!confirmDelete())return;await window.safeVault.remove(id);if(selectedId===id)setSelectedId(null);await refresh();notify("已移到回收站，30 天内可还原");}
  function confirmDelete(){return window.confirm("确定删除这条密码记录？删除后可以在回收站恢复，保留 30 天。");}
  async function openTrash(){setTab("trash");try{setTrash(await window.safeVault.listTrash());}catch(e:any){setError(e.message);}}
  async function restoreTrashed(id:string){try{const title=trash.find(t=>t.id===id)?.title;const r=await window.safeVault.restoreEntry(id);await refresh();setTrash(await window.safeVault.listTrash());notify(r.restored?`已还原「${title}」，回到密码库`:"这条记录已不在回收站");}catch(e:any){setError(e.message);}}
  async function destroyTrashed(id:string){if(!window.confirm("彻底删除这条记录？之后无法恢复。"))return;try{await window.safeVault.destroyEntry(id);setTrash(await window.safeVault.listTrash());notify("已彻底删除");}catch(e:any){setError(e.message);}}
  async function emptyTrashAll(){if(!window.confirm("清空回收站？里面的记录将被彻底删除，无法恢复。"))return;try{const r=await window.safeVault.emptyTrash();setTrash([]);notify(`已清空回收站，共 ${r.destroyed} 条`);}catch(e:any){setError(e.message);}}
 async function addCategory(){if(!newCatName.trim())return;setError("");try{const r=await window.safeVault.createCategory(newCatName);setCats(r.categories);setNewCatName("");notify("分类已创建");}catch(e:any){setError(e.message||"创建分类失败");}}
 async function doRenameCat(){if(!renamingCat||!renameValue.trim())return;setError("");try{const r=await window.safeVault.renameCategory(renamingCat,renameValue);setCats(r.categories);setRenamingCat(null);await refresh();notify(`分类已重命名${r.moved?`，迁移 ${r.moved} 条记录`:""}`);}catch(e:any){setError(e.message||"重命名失败");}}
 async function doDeleteCat(){if(!deletingCat)return;setError("");try{const r=await window.safeVault.deleteCategory(deletingCat.name,deleteMoveTo);setCats(r.categories);setDeletingCat(null);if(category===deletingCat.name)setCategory("全部");await refresh();notify(`分类已删除${r.moved?`，迁移 ${r.moved} 条记录`:""}`);}catch(e:any){setError(e.message||"删除失败");}}
 async function pickStyle(name:string,patch:Partial<Pick<Category,"icon"|"color">>){setError("");try{setCats((await window.safeVault.setCategoryStyle(name,patch)).categories);}catch(e:any){setError(e.message||"分类外观保存失败");}}
 async function applyOrder(order:string[]){setError("");try{setCats((await window.safeVault.reorderCategories(order)).categories);}catch(e:any){setError(e.message||"排序保存失败");}}
 // 拖拽把手：按住并移动超过 4px 才算拖拽，避免和点击混淆。监听挂在 document 上，卡片换位置也不会丢事件。
 function gripPointerDown(e:React.PointerEvent<HTMLButtonElement>,name:string){
  if(e.button!==0)return;
  e.preventDefault();
  const startX=e.clientX,startY=e.clientY,from=savedCatOrder; let active=false;
  const move=(ev:PointerEvent)=>{
   if(!active){if(Math.hypot(ev.clientX-startX,ev.clientY-startY)<4)return;active=true;dragOrder.current=[...from];setDraftOrder(dragOrder.current);setDraggingName(name);setStylingCat(null);}
   const over=nearestCard(ev.clientX,ev.clientY)?.dataset.catCard;
   if(!over||over===name)return;
   const rest=dragOrder.current!.filter(n=>n!==name); rest.splice(rest.indexOf(over),0,name);
   dragOrder.current=rest; setDraftOrder(rest);
  };
  const up=()=>{
   document.removeEventListener("pointermove",move); document.removeEventListener("pointerup",up); document.removeEventListener("pointercancel",up);
   const order=dragOrder.current; dragOrder.current=null; setDraftOrder(null); setDraggingName(null);
   if(active&&order&&order.some((n,i)=>n!==from[i]))applyOrder(order);
  };
  dragOrder.current=null;
  document.addEventListener("pointermove",move); document.addEventListener("pointerup",up); document.addEventListener("pointercancel",up);
 }
 // 离指针最近的分类卡片：指针落在卡片之间时也能落到某一张。
 function nearestCard(x:number,y:number){
  let best:HTMLElement|null=null,bestDist=Infinity;
  for(const card of gridRef.current?.querySelectorAll<HTMLElement>("[data-cat-card]")??[]){const r=card.getBoundingClientRect();const d=Math.hypot(x-(r.left+r.right)/2,y-(r.top+r.bottom)/2);if(d<bestDist){bestDist=d;best=card;}}
  return best;
 }
 // 方向键排序：选中把手后按上、下方向键移动一位并立即保存；保存后把焦点放回这张卡片的把手。
 async function gripKey(e:React.KeyboardEvent<HTMLButtonElement>,name:string){
  if(e.key!=="ArrowUp"&&e.key!=="ArrowDown")return;
  e.preventDefault();
  const i=savedCatOrder.indexOf(name),j=e.key==="ArrowDown"?i+1:i-1;
  if(j<0||j>=savedCatOrder.length)return;
  const order=[...savedCatOrder];[order[i],order[j]]=[order[j],order[i]];
  await applyOrder(order);
  gridRef.current?.querySelector<HTMLElement>(`[data-cat-card="${CSS.escape(name)}"] .cat-grip`)?.focus();
 }
 const health=useMemo(()=>analyze(entries,{commonPasswords:COMMON_PASSWORDS}),[entries]);
 const flagged=Object.values(health.perEntry).filter(h=>h.length>0).length;
 const ruleById=new Map<string,HealthRule>(health.rules.map(r=>[r.id,r]));
 // 带验证码的记录可以用“验证码”这个词搜到；密钥本身不参与搜索。
 const filtered=useMemo(()=>entries.filter(x=>(category==="全部"||x.category===category)&&(tagFilter===null||(x.tags||[]).includes(tagFilter))&&(ruleFilter===null||(health.perEntry[x.id]||[]).includes(ruleFilter))&&[x.title,x.username,x.url,(x.tags||[]).join(" "),...(x.totp?["验证码"]:[])].join(" ").toLowerCase().includes(query.toLowerCase())),[entries,health,category,query,tagFilter,ruleFilter]);
 const allTags=useMemo(()=>[...new Set(entries.flatMap(x=>x.tags||[]))].sort(),[entries]);
 const knownNames=new Set(cats.map(c=>c.name));
 const orphanCats=[...new Set(entries.map(x=>x.category).filter(c=>!knownNames.has(c)))];
 const filterCategories=["全部",...cats.map(c=>c.name),...orphanCats];
 const catByName=useMemo(()=>new Map(cats.map(c=>[c.name,c] as [string,Category])),[cats]);
 // 分类的外观：列表里的用各自的设置，列表外的（孤立分类）用灰色标签图标。
 const styleOf=(name:string):Pick<Category,"icon"|"color">=>catByName.get(name)??ORPHAN_STYLE;
 const savedCatOrder=cats.map(c=>c.name);
 const backupStale=entries.length>0&&(!backupMeta?.lastBackupAt||Date.now()-Date.parse(backupMeta.lastBackupAt)>7*24*3600*1000);
 const activeRule=ruleFilter?ruleById.get(ruleFilter):undefined;
 // 从安全检查跳回密码库并定位到某条记录：先清掉其他筛选，保证这条记录一定在列表里。
 function jumpTo(id:string){setRuleFilter(null);setQuery("");setCategory("全部");setTagFilter(null);setSelectedId(id);setShowPassword(false);setTab("vault");}
 // 在密码库里只看命中某条规则的记录。
 function openRule(rule:RuleId){setRuleFilter(rule);setQuery("");setCategory("全部");setTagFilter(null);setSelectedId(null);setTab("vault");}
 const selectedEntry=entries.find(x=>x.id===selectedId)||null;
 const selectedHits=selectedEntry?(health.perEntry[selectedEntry.id]||[]):[];
 // 管理页卡片的顺序：拖动中按 draftOrder，平时按保存的顺序；孤立分类排在最后，不参与排序。
 const categoryCounts=(draftOrder??savedCatOrder).concat(orphanCats).map(name=>({name,count:entries.filter(x=>x.category===name).length}));
 // 提示条只定义这一处：锁定页和主界面都要显示它（例如自动锁定的原因）。
 const toastNode=toast&&<div className="toast"><Check size={17}/>{toast}</div>;
 if(!status)return <div className="loading">正在启动 SafeVault…</div>;
 // 数据库打不开（需要恢复）：不进解锁页，进恢复页。此时保险箱不存在，解锁也无从谈起。
 if(status.needsRecovery)return <><RecoveryScreen status={{needsRecovery:true,reason:status.reason||"",kind:status.kind||"",dataDir:status.dataDir||""}} onRecovered={refresh} toast={notify}/></>;
 if(!status.unlocked)return <><main className="auth-wrap"><div className="auth-card"><div className="brand-mark"><ShieldCheck size={30}/></div><div className="eyebrow">PRIVATE PASSWORD VAULT</div><h1>{status.exists?"欢迎回来":"创建你的安全保险箱"}</h1><p className="muted">{status.exists?"输入主密码以解锁本地密码库。":"设置一个强主密码。它是解密保险箱的唯一凭据。"}</p><form onSubmit={submitAuth} className="auth-form"><label>主密码<input autoFocus type="password" value={master} onChange={e=>setMaster(e.target.value)} placeholder="至少 12 个字符" minLength={12} required/></label>{!status.exists&&<label>确认主密码<input type="password" value={confirm} onChange={e=>setConfirm(e.target.value)} placeholder="再次输入主密码" required/></label>}{error&&<div className="error">{error}</div>}<button className="primary wide" disabled={busy}>{busy?"处理中…":status.exists?"解锁保险箱":"创建保险箱"}</button></form><div className="auth-foot"><LockKeyhole size={14}/> 本地加密 · 不上传服务器</div></div></main>{toastNode}</>;
 return <div className="app-shell">
  <aside className="sidebar"><div className="brand"><div className="brand-mark small"><ShieldCheck size={22}/></div><div><b>SafeVault</b><small>私人密码保险箱</small></div></div>
   <div className="side-label">工作空间</div><button className={`nav-item ${tab==="vault"?"active":""}`} onClick={()=>setTab("vault")}><FolderLock size={18}/>密码库<span className="nav-count">{entries.length}</span></button><button className={`nav-item ${tab==="categories"?"active":""}`} onClick={()=>setTab("categories")}><LayoutDashboard size={18}/>分类管理</button><button className={`nav-item ${tab==="trash"?"active":""}`} onClick={openTrash}><Trash2 size={18}/>回收站</button><button className={`nav-item ${tab==="generator"?"active":""}`} onClick={()=>setTab("generator")}><KeyRound size={18}/>密码生成器</button><button className={`nav-item ${tab==="security"?"active":""}`} onClick={()=>setTab("security")}><Activity size={18}/>安全检查</button><button className={`nav-item ${tab==="settings"?"active":""}`} onClick={()=>setTab("settings")}><Settings size={18}/>设置</button>
   <div className="sidebar-bottom"><div className="local-card"><div className="local-icon"><ShieldCheck size={17}/></div><div><b>本地保护已启用</b><small>数据仅保存在此设备</small></div></div><button className="nav-item" onClick={lock}><LogOut size={18}/>锁定保险箱</button><div className="version">SAFEVAULT DESKTOP · DEMO</div></div>
  </aside>
  <main className="main"><header className="topbar"><div><div className="breadcrumb">保险箱 <ChevronRight size={14}/> <b>{tab==="vault"?"密码库":tab==="generator"?"密码生成器":tab==="security"?"安全检查":tab==="categories"?"分类管理":tab==="trash"?"回收站":"设置"}</b></div></div><div className="top-actions"><span className="secure-pill"><span/>已加密</span><button className="avatar" title={resolvedTheme==="dark"?"切换到明亮主题":"切换到暗色主题"} onClick={()=>setTheme(resolvedTheme==="dark"?"light":"dark")}>{resolvedTheme==="dark"?<Sun size={17}/>:<Moon size={17}/>}</button><button className="avatar" title="锁定保险箱" onClick={lock}><LockKeyhole size={17}/></button></div></header>
   <div className="content">
    {tab==="vault"&&<><div className="page-heading"><div><div className="eyebrow">YOUR DIGITAL SAFE</div><h1>密码库</h1><p>集中管理你的账号与密码，安全又省心。</p></div><div className="heading-actions"><button className="secondary" disabled={csvBusy} onClick={csvPreview}><Upload size={17}/>导入 CSV</button><button className="primary" onClick={()=>{setEditing(null);setShowForm(true)}}><Plus size={17}/>添加密码</button></div></div>
     <div className="stats-grid">
      <div className="stat-card"><div className="stat-icon blue"><KeyRound/></div><div><small>已保存密码</small><strong>{entries.length}</strong><span>条记录</span></div></div>
      <div className="stat-card"><div className="stat-icon purple"><Star/></div><div><small>收藏项目</small><strong>{entries.filter(x=>x.favorite).length}</strong><span>个常用账号</span></div></div>
      <button type="button" className="stat-card" title="查看安全检查" onClick={()=>setTab("security")}><div className="stat-icon green"><ShieldCheck/></div><div><small>安全状态</small><strong>{flagged===0?"良好":"需关注"}</strong><span>{flagged===0?"暂未发现明显问题":`${flagged} 条记录待处理`}</span></div></button>
     </div>
     {backupStale&&<div className="notice backup-remind"><ShieldAlert size={19}/><div><b>备份提醒</b><p>{backupMeta?.lastBackupAt?`上次备份于 ${new Date(backupMeta.lastBackupAt).toLocaleDateString()}，已超过 7 天。`:"这个保险箱还没有创建过备份。"}</p></div><button className="secondary" onClick={()=>setTab("settings")}>前往备份</button></div>}
     {activeRule&&<div className="notice rule-filter"><ShieldAlert size={19}/><div><b>正在查看：{activeRule.title}</b><p>列表里是命中这条规则的 {filtered.length} 条记录，逐条编辑密码即可消除提示。</p></div><button className="secondary" onClick={()=>setRuleFilter(null)}>清除筛选</button></div>}
     <div className="toolbar"><div className="search"><Search size={17}/><input value={query} onChange={e=>setQuery(e.target.value)} placeholder="搜索名称、用户名或网址…"/></div><button className="icon-button" title="刷新" onClick={()=>refresh()}><RefreshCw size={17}/></button></div>
     <div className="category-row"><button type="button" className={`chip ${category==="全部"?"selected":""}`} onClick={()=>setCategory("全部")}>全部</button>{filterCategories.slice(1).map(c=><button type="button" key={c} className={`chip cat-chip ${category===c?"selected":""}`} style={catVars(styleOf(c).color)} onClick={()=>setCategory(c)}><i className="chip-dot"/>{c}</button>)}</div>
     {allTags.length>0&&<div className="tag-row">{allTags.map(t=><button key={t} type="button" className={`tag-chip ${tagFilter===t?"selected":""}`} title={tagFilter===t?"点击取消该标签筛选":"按标签筛选"} onClick={()=>setTagFilter(tagFilter===t?null:t)}>#{t}</button>)}</div>}
     <div className="section-head"><h2>所有项目</h2><span>{filtered.length} 条记录</span></div>
     <div className={`vault-layout ${selectedEntry?"has-detail":""}`}>
      <div className="entry-list">
       {filtered.length===0
        ?<div className="empty"><div className="empty-icon"><LockKeyhole/></div><b>{entries.length===0?"你的密码库还是空的":"没有找到匹配的记录"}</b><p>{entries.length===0?"添加第一条账号密码，开始使用 SafeVault。":"试试其他关键词或分类。"}</p>{entries.length===0&&<button className="primary" onClick={()=>setShowForm(true)}><Plus size={16}/>添加第一条密码</button>}</div>
        :filtered.map(item=>{const catStyle=styleOf(item.category);const hits=health.perEntry[item.id]||[];return(
        <div className={`entry-row ${selectedId===item.id?"chosen":""}`} key={item.id}>
         <button type="button" className="entry-main" onClick={()=>{setSelectedId(item.id);setShowPassword(false);}}>
          <CategoryTile {...catStyle}/>
          <span className="entry-info"><b>{item.title}</b><span>{item.username||item.url||"未填写账号"}</span></span>
          {hits.length>0&&<span className="entry-flag" title={`有 ${hits.length} 项安全提示，详情见安全检查`}><ShieldAlert size={14}/>有安全提示</span>}
          {item.totp&&<span className="entry-mark" title="这条记录带两步验证码"><ShieldCheck size={14}/>验证码</span>}
          <span className="category-tag cat-tag" style={catVars(catStyle.color)}>{item.category}</span>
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
       {/* 两步验证码放在面板最上面：这是打开详情最常看的内容，默认窗口高度下不用滚动就能看到。 */}
       {selectedEntry.totp&&<TotpField key={selectedEntry.id} id={selectedEntry.id} config={selectedEntry.totp} onCopied={()=>notify("验证码已复制，30 秒后自动清空")}/>}
       <div className="detail-logo"><ShieldCheck size={25}/></div>
       <div className="detail-field"><small>用户名 / 邮箱</small><b>{selectedEntry.username||"未填写"}</b>{selectedEntry.username&&<button title="复制用户名" onClick={()=>copy(selectedEntry.username)}><Copy size={14}/></button>}</div>
       <div className="detail-field"><small>密码</small><b className="secret">{showPassword?selectedEntry.password:"••••••••••••"}</b><button type="button" title={showPassword?"隐藏密码":"显示密码"} onClick={()=>setShowPassword(!showPassword)}>{showPassword?<EyeOff size={14}/>:<Eye size={14}/>}</button><button type="button" title="复制密码" onClick={()=>copy(selectedEntry.password)}><Copy size={14}/></button></div>
       <div className="detail-field"><small>网址</small><b>{selectedEntry.url||"未填写"}</b></div>
      <div className="detail-field"><small>分类</small><b className="cat-text" style={catVars(styleOf(selectedEntry.category).color)}><i className="chip-dot"/>{selectedEntry.category}</b></div>
      <div className="detail-field"><small>密码修改时间</small><b>{selectedEntry.passwordChangedAt?new Date(selectedEntry.passwordChangedAt).toLocaleDateString():"未知"}</b></div>
      <div className="detail-field"><small>安全提示</small>{selectedHits.length===0?<b>{selectedEntry.password?"未发现问题":"未填写密码"}</b>:<b className="detail-hints">{selectedHits.map(r=><span key={r} className={`tag-chip static sev-${ruleById.get(r)?.severity}`}>{ruleById.get(r)?.title}</span>)}</b>}</div>
      {(selectedEntry.tags||[]).length>0&&<div className="detail-field"><small>标签</small><b className="detail-tags">{selectedEntry.tags!.map(t=><span key={t} className="tag-chip static">#{t}</span>)}</b></div>}
       <div className="detail-notes"><small>备注</small><p>{selectedEntry.notes||"暂无备注"}</p></div>
       <div className="detail-actions"><button className="secondary" onClick={()=>{setEditing(selectedEntry);setShowForm(true)}}><Edit3 size={15}/>编辑</button><button className="secondary danger" onClick={()=>remove(selectedEntry.id)}><Trash2 size={15}/>删除</button></div>
       <div className="detail-date">最近更新：{new Date(selectedEntry.updatedAt).toLocaleString()}</div>
      </aside>}
     </div>
    </>}
    {tab==="generator"&&<><div className="page-heading"><div><div className="eyebrow">STRONG PASSWORDS</div><h1>密码生成器</h1><p>生成难以猜测的随机密码，避免重复使用。</p></div></div><div className="generator-card"><div className="generator-title"><div className="stat-icon purple"><KeyRound/></div><div><h2>生成安全密码</h2><p>密码仅在本机生成，不会发送到网络。</p></div></div><div className="generated-box"><code>{generated||"点击下方按钮生成密码"}</code><button className="icon-button" disabled={!generated} onClick={()=>copy(generated)}><Copy size={18}/></button></div><div className="range-label"><label>密码长度</label><b>{generatorLength} 位</b></div><input className="range" type="range" min="12" max="64" value={generatorLength} onChange={e=>setGeneratorLength(+e.target.value)}/><label className="check-option"><input type="checkbox" checked={generatorSymbols} onChange={e=>setGeneratorSymbols(e.target.checked)}/>包含特殊字符</label><button className="primary wide" onClick={async()=>setGenerated(await window.safeVault.generate({length:generatorLength,symbols:generatorSymbols}))}><RefreshCw size={17}/>生成新密码</button><div className="tip"><ShieldCheck size={17}/> 建议为每个网站使用不同的随机密码。</div></div></>}
    {tab==="trash"&&<><TrashPage items={trash} cats={cats} onRestore={restoreTrashed} onDestroy={destroyTrashed} onEmpty={emptyTrashAll}/>{error&&<div className="error">{error}</div>}</>}
    {tab==="categories"&&<><div className="page-heading"><div><div className="eyebrow">ORGANIZE YOUR VAULT</div><h1>分类管理</h1><p>新建自定义分类，重命名或删除已有分类；受影响的记录会自动迁移。</p></div></div>
     <div className="category-create"><input value={newCatName} onChange={e=>setNewCatName(e.target.value)} placeholder="新分类名称（最多 40 字）" maxLength={40} onKeyDown={e=>{if(e.key==="Enter"){e.preventDefault();addCategory();}}}/><button className="primary" onClick={addCategory}><Plus size={16}/>新建分类</button></div>
     {error&&<div className="error">{error}</div>}
     <div className="category-manage-grid" ref={gridRef}>{categoryCounts.map(({name,count})=>{
      const catStyle=styleOf(name); const inVault=catByName.has(name); const isBuiltin=inVault&&catByName.get(name)!.builtin;
      return <React.Fragment key={name}>
       {renamingCat===name
        ?<div className="category-card editing"><CategoryTile {...catStyle}/><input autoFocus value={renameValue} onChange={e=>setRenameValue(e.target.value)} maxLength={40} onKeyDown={e=>{if(e.key==="Enter"){e.preventDefault();doRenameCat();}if(e.key==="Escape"){e.preventDefault();setRenamingCat(null);}}}/><button className="icon-button" title="保存重命名" onClick={doRenameCat}><Check size={17}/></button><button className="icon-button" title="取消" onClick={()=>setRenamingCat(null)}><X size={17}/></button></div>
        :<div className={`category-card ${draggingName===name?"dragging":""}`} data-cat-card={name}>
         {inVault
          ?<button type="button" className="cat-grip" title="拖动调整顺序；也可以按上、下方向键移动" aria-label={`调整“${name}”的顺序`} onPointerDown={e=>gripPointerDown(e,name)} onKeyDown={e=>gripKey(e,name)}><GripVertical size={16}/></button>
          :<span className="cat-grip-spacer"/>}
         <button type="button" className="category-main" onClick={()=>{setCategory(name);setTab("vault");setSelectedId(null)}}><CategoryTile {...catStyle}/><span className="category-info"><b>{name}{isBuiltin&&<small className="category-builtin">内置</small>}</b><small>{count} 条记录</small></span></button>
         <div className="category-actions">
          <button type="button" title="重命名" onClick={()=>{setRenamingCat(name);setRenameValue(name);}}><Edit3 size={15}/></button>
          {inVault&&<button type="button" title="外观" aria-pressed={stylingCat===name} onClick={()=>setStylingCat(stylingCat===name?null:name)}><Palette size={15}/></button>}
          <button type="button" title={isBuiltin?"内置分类不能删除，可重命名":"删除分类"} disabled={isBuiltin} onClick={()=>{setDeletingCat({name});setDeleteMoveTo("其他");}}><Trash2 size={15}/></button>
         </div>
        </div>}
       {stylingCat===name&&inVault&&<CategoryStylePanel category={catByName.get(name)!} onPick={pickStyle} onDone={()=>setStylingCat(null)}/>}
      </React.Fragment>;
     })}</div>
     <div className="notice"><ShieldCheck size={19}/><div><b>分类说明</b><p>分类与记录同样加密存储。删除自定义分类时，其中的记录会迁移到你选择的目标分类；内置分类可重命名但不能删除，用于兜底。标签在编辑记录时添加。</p></div></div></>}
     {tab==="settings"&&<>
     <div className="page-heading"><div><div className="eyebrow">PREFERENCES & SECURITY</div><h1>设置</h1><p>查看 SafeVault 当前运行方式与本地安全信息。</p></div></div><div className="settings-list"><section><div className="settings-icon"><LockKeyhole/></div><div><b>本地保险箱</b><p>密码记录保存在本机 SQLite 数据库中，记录内容使用 AES-256-GCM 加密。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><KeyRound/></div><div><b>主密码派生</b><p>使用 Argon2id 从主密码派生保险箱密钥。主密码不会被保存。</p></div><span className="setting-state">已启用</span></section><section><div className="settings-icon"><ShieldCheck/></div><div><b>网络与同步</b><p>当前版本不提供账号系统、云端存储或云同步，核心密码管理功能可离线使用。</p></div><span className="setting-state">纯本地</span></section><section><div className="settings-icon"><Activity/></div><div><b>自动锁定</b><p>{ui?(ui.autoLockMinutes===0?"自动锁定已关闭，仅在手动锁定或系统休眠时锁定。":`连续 ${ui.autoLockMinutes} 分钟没有键盘或鼠标操作时自动锁定；设备进入系统休眠时也会锁定。`):"连续 5 分钟没有键盘或鼠标操作时自动锁定；设备进入系统休眠时也会锁定。"}</p></div><span className="setting-state">{ui?(ui.autoLockMinutes===0?"已关闭":`${ui.autoLockMinutes} 分钟`):"5 分钟"}</span></section></div>
      <div className="backup-card"><h2>主密码</h2><p>主密码用于解锁保险箱，不会被保存，也无法找回。修改后会用新主密码重新加密全部记录，已导出的备份不受影响。</p><div className="backup-actions"><button className="secondary" onClick={()=>setPwDialog(true)}>修改主密码</button></div></div>
<div className="backup-card"><h2>外观</h2><p>选择界面主题；“跟随系统”会自动匹配 Windows 的深浅色模式，切换后立即生效并记住选择。</p><div className="theme-options"><label><input type="radio" name="sv-theme" checked={theme==="system"} onChange={()=>setTheme("system")}/>跟随系统</label><label><input type="radio" name="sv-theme" checked={theme==="light"} onChange={()=>setTheme("light")}/>明亮</label><label><input type="radio" name="sv-theme" checked={theme==="dark"} onChange={()=>setTheme("dark")}/>暗色</label></div></div>
<div className="backup-card"><h2>桌面行为</h2><p>托盘常驻与锁定行为；设置保存在本机，不涉及敏感数据。</p>
<label>无操作自动锁定<select className="ui-select" value={ui?.autoLockMinutes??5} disabled={!ui} onChange={e=>applyUi({autoLockMinutes:Number(e.target.value)})}><option value={1}>1 分钟</option><option value={5}>5 分钟（推荐）</option><option value={10}>10 分钟</option><option value={15}>15 分钟</option><option value={0}>永不（有风险）</option></select></label>
<label>关闭窗口时<select className="ui-select" value={ui?(ui.minimizeToTray?"tray":"quit"):"tray"} disabled={!ui} onChange={e=>applyUi({minimizeToTray:e.target.value==="tray"})}><option value="tray">最小化到托盘（推荐）</option><option value="quit">退出应用</option></select></label>
<label className="check-line"><input type="checkbox" checked={!!ui?.globalShortcutEnabled} disabled={!ui} onChange={e=>applyUi({globalShortcutEnabled:e.target.checked})}/>全局快捷键锁定（Ctrl+Alt+L）{ui&&ui.shortcut==="conflict"&&<span className="shortcut-warn">快捷键被其他程序占用</span>}</label>
<div className="ui-meta"><span>版本 {ui?.version??"—"}</span><span>数据目录 {ui?.dataDir??"—"}</span></div></div>
     <div className="backup-card"><h2>加密备份与恢复</h2><p>备份使用独立口令通过 Argon2id 派生密钥，并以 AES-256-GCM 加密。备份口令不会保存，请务必妥善保管。</p><label>备份口令（至少 12 个字符）<input type="password" value={backupPassword} onChange={e=>setBackupPassword(e.target.value)} placeholder="设置独立的备份口令" minLength={12}/></label><div className="backup-actions"><button className="primary" disabled={backupBusy||backupPassword.length<12} onClick={exportBackup}>导出加密备份</button><button className="secondary" disabled={backupBusy} onClick={inspectBackup}>预览备份信息</button></div>
      {inspectInfo&&<div className="backup-inspect"><div><small>格式</small><b>{inspectInfo.format} v{inspectInfo.version}</b></div><div><small>导出时间</small><b>{inspectInfo.exportedAt?new Date(inspectInfo.exportedAt).toLocaleString():"未知（旧版备份）"}</b></div><div><small>记录数</small><b>{inspectInfo.entryCount==null?"未知（旧版备份）":inspectInfo.entryCount}</b></div><div><small>分类列表</small><b>{(inspectInfo.version??1)>=2?"包含":"不包含（旧版备份）"}</b></div></div>}
      <div className="backup-divider"/>
      <label>恢复口令<input type="password" value={restorePassword} onChange={e=>setRestorePassword(e.target.value)} placeholder="输入创建备份时使用的口令"/></label><button className="secondary" disabled={backupBusy||restorePassword.length<12} onClick={importBackup}>选择备份文件并恢复</button>{error&&<div className="error">{error}</div>}<small>恢复会替换当前密码库中的全部记录；已有的分类会保留，备份里缺少的分类会补建。恢复前请先备份当前数据。备份文件可迁移到其他设备，恢复后的记录使用当前保险箱主密码重新加密。预览只读取文件头元数据，不会解密内容。</small>
      {backupMeta&&!!backupMeta.history?.length&&<div className="backup-history"><small>最近导出</small>{backupMeta.history.map((h,i)=><div key={i} className="backup-history-item"><b>{h.file.split(/[\\/]/).pop()}</b><span>{new Date(h.exportedAt).toLocaleString()} · {h.count} 条</span></div>)}</div>}</div>
     <div className="notice"><ShieldAlert size={19}/><div><b>安全提醒</b><p>请妥善保管主密码。忘记主密码时，当前版本没有密码找回或万能解锁机制；请定期创建加密备份，并妥善保管备份口令。复制的内容会在 30 秒后尝试自动清理。</p></div></div></>}
    {tab==="security"&&<SecurityPage health={health} entries={entries} onOpenEntry={jumpTo} onOpenRule={openRule}/>}
   </div>
  </main>
  {showForm&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setShowForm(false)}}><div className="modal"><div className="modal-head"><div><h2>{editing?"编辑密码":"添加密码"}</h2><p>记录会在本地加密后保存。</p></div><button className="icon-button" onClick={()=>setShowForm(false)}><X/></button></div>
   <EntryForm initial={editing} categories={cats} onSave={save} onCancel={()=>setShowForm(false)}/></div></div>}
  {csvInfo&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setCsvInfo(null)}}><div className="modal"><div className="modal-head"><div><h2>导入 CSV</h2><p>确认导入前不会写库；CSV 里的行内容不会经过界面进程。</p></div><button className="icon-button" onClick={()=>setCsvInfo(null)}><X/></button></div>
   <div className="entry-form">
    <div className="csv-summary">
     <div><small>识别画像</small><b>{{chrome:"Chrome / Edge 导出",bitwarden:"Bitwarden 导出",generic:"通用表头"}[csvInfo.profile as string]||csvInfo.profile}</b></div>
     <div><small>数据行</small><b>{csvInfo.total}</b></div>
     <div><small>将导入</small><b>{csvInfo.willImport}</b></div>
     <div><small>跳过重复</small><b>{csvInfo.duplicateCount}</b></div>
     <div><small>跳过行</small><b>{csvInfo.skippedCount}</b></div>
     <div><small>将补建分类</small><b>{csvInfo.categoriesCount}</b></div>
     {!!csvInfo.warnings&&<div><small>验证码无法解析</small><b>{csvInfo.warnings} 行按无验证码导入</b></div>}
    </div>
    <small>导入永远是追加，不会修改或删除已有记录；与现有记录完全一致的行会跳过。文件里的内容是明文，确认导入成功后请删除源文件。</small>
    {error&&<div className="error">{error}</div>}
    <div className="modal-actions"><button type="button" className="secondary" onClick={()=>setCsvInfo(null)}>取消</button><button className="primary" disabled={csvBusy} onClick={csvRun}>{csvBusy?"正在导入…":"确认导入"}</button></div>
   </div></div></div>}
  {deletingCat&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setDeletingCat(null)}}><div className="modal"><div className="modal-head"><div><h2>删除分类「{deletingCat.name}」</h2><p>删除不可撤销。该分类下的记录会迁移到目标分类。</p></div><button className="icon-button" onClick={()=>setDeletingCat(null)}><X/></button></div><div className="entry-form"><label>迁移记录到<select value={deleteMoveTo} onChange={e=>setDeleteMoveTo(e.target.value)}>{cats.filter(c=>c.name!==deletingCat.name).map(c=><option key={c.name}>{c.name}</option>)}</select></label>{error&&<div className="error">{error}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={()=>setDeletingCat(null)}>取消</button><button type="button" className="secondary danger" onClick={doDeleteCat}><Trash2 size={15}/>删除并迁移</button></div></div></div></div>}
   {pwDialog&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setPwDialog(false)}}>
<div className="modal">
<div className="modal-head">
<div>
<h2>修改主密码</h2>
<p>需要验证当前主密码，修改后立即生效。</p>
</div>
<button className="icon-button" onClick={()=>setPwDialog(false)}>
<X/>
</button>
</div>
<MasterPasswordDialog onDone={()=>{setPwDialog(false);notify("主密码已修改");}} onCancel={()=>setPwDialog(false)}/>
</div>
</div>}
  {toastNode}
 </div>
}
function EntryForm({initial,categories,onSave,onCancel}:{initial:Entry|null;categories:Category[];onSave:(v:Partial<Entry>)=>void;onCancel:()=>void}){
 const catNames=categories.map(c=>c.name);
 const [v,setV]=useState<Partial<Entry>>(initial||{title:"",username:"",password:"",url:"",category:catNames[0]||"网站",notes:"",favorite:false,tags:[]});
 const [visible,setVisible]=useState(false); const [err,setErr]=useState("");
 const [tagInput,setTagInput]=useState("");
 // 两步验证（可选）：输入框里可以填 otpauth:// 链接或 Base32 密钥。totp 是解析后的设置；
 // 输入框里的文本与已解析设置的密钥相同时不再解析，这样编辑已有记录时，链接带来的算法、位数、周期不会丢。
 const [totp,setTotp]=useState<TotpConfig|undefined>(initial?.totp);
 const [totpText,setTotpText]=useState(initial?.totp?.secret||"");
 const [totpVisible,setTotpVisible]=useState(false); const [totpErr,setTotpErr]=useState("");
 const [saving,setSaving]=useState(false);
 // 用生成器填入 20 位强密码，并显示明文方便确认；想隐藏可再点眼睛按钮。
 const fillGenerated=async()=>{const p=await window.safeVault.generate({length:20,symbols:true});set("password",p);setVisible(true);};
 const set=(k:keyof Entry,val:any)=>setV(p=>({...p,[k]:val}));
 const addTag=()=>{const t=tagInput.trim().slice(0,40);setTagInput("");if(!t)return;const cur=v.tags||[];if(cur.length>=8){setErr("最多 8 个标签。");return;}if(cur.includes(t)){setErr("标签已存在。");return;}setErr("");set("tags",[...cur,t]);};
 const removeTag=(t:string)=>set("tags",(v.tags||[]).filter(x=>x!==t));
 // 解析输入框里的内容。链接带有发行方和账户名，名称还空着时用它们填上（随返回值带出）。
 async function applyTotpText():Promise<{config:TotpConfig|undefined;name:string}>{
  const text=totpText.trim();
  setTotpErr("");
  if(!text){setTotp(undefined);return {config:undefined,name:""};}
  if(totp&&text===totp.secret)return {config:totp,name:""};
  const parsed=await window.safeVault.totpParse(text);
  setTotp(parsed);setTotpText(parsed.secret);
  const name=parsed.issuer?(parsed.accountName?`${parsed.issuer}（${parsed.accountName}）`:parsed.issuer):parsed.accountName;
  return {config:parsed,name};
 }
 async function submit(e:React.FormEvent){
  e.preventDefault();
  setSaving(true);setErr("");
  try{
   // 保存前先解析一遍：粘贴后直接点保存时，离开输入框触发的解析可能还没完成。
   const {config,name}=await applyTotpText();
   if(name&&!v.title?.trim())set("title",name);
   const next={...v,totp:config,title:v.title?.trim()?v.title:(name||v.title)};
   if(!next.title?.trim()||!next.password){setErr("名称和密码为必填项。");return;}
   onSave(next);
  }catch(e:any){setTotpErr(e.message||"无法识别验证码密钥。");}
  finally{setSaving(false);}
 }
 return <form className="entry-form" onSubmit={submit}>
  <label>名称 <input autoFocus value={v.title||""} onChange={e=>set("title",e.target.value)} placeholder="例如：Google"/></label>
  <div className="form-grid"><label>分类<div className="cat-select"><CategoryTile {...(categories.find(c=>c.name===v.category)??ORPHAN_STYLE)} size={18}/><select value={v.category||catNames[0]||"网站"} onChange={e=>set("category",e.target.value)}>{(v.category&&!catNames.includes(v.category)?[v.category]:[]).concat(catNames).map(c=><option key={c}>{c}</option>)}</select></div></label><label>网址<input value={v.url||""} onChange={e=>set("url",e.target.value)} placeholder="https://example.com"/></label></div>
  <label>用户名 / 邮箱<input value={v.username||""} onChange={e=>set("username",e.target.value)} placeholder="登录账号"/></label>
  <label>密码<div className="password-input"><input type={visible?"text":"password"} value={v.password||""} onChange={e=>set("password",e.target.value)} placeholder="输入密码"/><button type="button" className="generate" title="用生成器换一个强密码（20 位，含特殊字符）" onClick={fillGenerated}><RefreshCw size={17}/></button><button type="button" onClick={()=>setVisible(!visible)}>{visible?<EyeOff size={17}/>:<Eye size={17}/>}</button></div><PasswordHint password={v.password||""} username={v.username||""}/></label>
  <label>两步验证（可选）
   <div className="password-input totp-input">
    <input type={totpVisible?"text":"password"} value={totpText} autoComplete="off" spellCheck={false} onChange={e=>setTotpText(e.target.value)} onBlur={()=>{applyTotpText().catch(e=>setTotpErr(e.message||"无法识别验证码密钥。"));}} onKeyDown={e=>{if(e.key==="Enter"){e.preventDefault();applyTotpText().catch(e=>setTotpErr(e.message||"无法识别验证码密钥。"));}}} placeholder="粘贴 otpauth:// 链接，或输入验证码密钥"/>
    {totpText&&<button type="button" className="totp-clear" title="移除验证码" onClick={()=>{setTotpText("");setTotp(undefined);setTotpErr("");}}><X size={16}/></button>}
    <button type="button" title={totpVisible?"隐藏密钥":"显示密钥"} onClick={()=>setTotpVisible(!totpVisible)}>{totpVisible?<EyeOff size={17}/>:<Eye size={17}/>}</button>
   </div>
   {totpErr?<div className="totp-status warn"><ShieldAlert size={14}/>{totpErr}</div>:totp?<div className="totp-status ok"><ShieldCheck size={14}/>已设置：{totp.algorithm} · {totp.digits} 位 · 每 {totp.period} 秒更新</div>:null}
  </label>
  <label>标签<div className="tag-editor">{(v.tags||[]).map(t=><button key={t} type="button" className="tag-chip static removable" title="点击移除标签" onClick={()=>removeTag(t)}>#{t}<X size={12}/></button>)}<input value={tagInput} onChange={e=>setTagInput(e.target.value)} onKeyDown={e=>{if(e.key==="Enter"||e.key===","){e.preventDefault();addTag();}}} placeholder={(v.tags||[]).length?"再添加一个标签（回车确认）":"添加标签，如：工作 / 邮箱（回车确认）"} maxLength={40}/></div></label>
  <label>备注<textarea value={v.notes||""} onChange={e=>set("notes",e.target.value)} rows={3} placeholder="可选备注"/></label>
  <label className="check-option"><input type="checkbox" checked={!!v.favorite} onChange={e=>set("favorite",e.target.checked)}/>加入收藏</label>
  {err&&<div className="error">{err}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={onCancel}>取消</button><button className="primary" disabled={saving}>保存密码</button></div>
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
// 带分类颜色的图标块，用在记录行、分类卡片和表单的分类下拉框旁。
function CategoryTile({icon,color,size=20}:{icon:CategoryIcon;color:CategoryColor;size?:number}){
 const I=ICON_COMPONENTS[icon];
 return <span className="entry-logo cat-logo" style={catVars(color)}><I size={size}/></span>;
}
// 分类的“外观”面板：点选图标或颜色立即保存。可选项直接读随应用打包的 category-style.json，和主进程的校验用同一份。
function CategoryStylePanel({category,onPick,onDone}:{category:Category;onPick:(name:string,patch:Partial<Pick<Category,"icon"|"color">>)=>void;onDone:()=>void}){
 return <div className="category-style-panel">
  <div className="style-row"><small>图标</small><div className="icon-grid">{categoryStyle.icons.map(id=>{const I=ICON_COMPONENTS[id as CategoryIcon];return <button type="button" key={id} data-icon={id} title={id} aria-label={`图标 ${id}`} aria-pressed={category.icon===id} onClick={()=>onPick(category.name,{icon:id as CategoryIcon})}><I size={18}/></button>;})}</div></div>
  <div className="style-row"><small>颜色</small><div className="color-grid">{categoryStyle.colors.map(c=><button type="button" key={c} data-color={c} title={c} aria-label={`颜色 ${c}`} aria-pressed={category.color===c} style={catVars(c as CategoryColor)} onClick={()=>onPick(category.name,{color:c as CategoryColor})}/>)}</div></div>
  <div className="style-actions"><span>点选即生效</span><button type="button" className="secondary" onClick={onDone}>完成</button></div>
 </div>;
}
// 修改主密码：当前、新、确认三个输入。蒙着眼输新主密码容易把自己锁在外面，所以带显隐按钮。
// 这里的实时提示只是界面上的提醒，最终以主进程的校验为准。
function MasterPasswordDialog({onDone,onCancel}:{onDone:()=>void;onCancel:()=>void}){
 const [current,setCurrent]=useState(""); const [next,setNext]=useState(""); const [confirmPw,setConfirmPw]=useState("");
 const [visible,setVisible]=useState(false); const [err,setErr]=useState(""); const [busy,setBusy]=useState(false);
 const weakNext=useMemo(()=>next?checkPassword(next,{commonPasswords:COMMON_PASSWORDS}).includes("common"):false,[next]);
 const problem=next.length<12?"新主密码至少需要 12 个字符":weakNext?"新主密码属于常见或容易被猜到的密码，请换一个":next===current?"新主密码不能与当前主密码相同":next!==confirmPw?"两次输入的新主密码不一致":"";
 const submit=async(e:React.FormEvent)=>{e.preventDefault();if(!current||problem||busy)return;setErr("");setBusy(true);try{await window.safeVault.changeMasterPassword(current,next);onDone();}catch(e:any){setErr(e.message||"修改失败，请重试");}finally{setBusy(false);}};
 return <form className="entry-form" onSubmit={submit}>
  <label>当前主密码<input autoFocus type={visible?"text":"password"} value={current} onChange={e=>{setErr("");setCurrent(e.target.value);}} autoComplete="off" placeholder="输入现在使用的主密码"/></label>
  <label>新主密码<div className="password-input"><input type={visible?"text":"password"} value={next} onChange={e=>{setErr("");setNext(e.target.value);}} autoComplete="new-password" placeholder="至少 12 个字符"/><button type="button" title={visible?"隐藏密码":"显示密码"} onClick={()=>setVisible(!visible)}>{visible?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>
  <label>确认新主密码<input type={visible?"text":"password"} value={confirmPw} onChange={e=>{setErr("");setConfirmPw(e.target.value);}} autoComplete="new-password" placeholder="再输入一次新主密码"/></label>
  {next&&problem&&<div className="pw-hint warn"><ShieldAlert size={14}/>{problem}</div>}
  <p className="form-note">主密码无法找回，请记牢新主密码。修改立即生效，已导出的备份文件不受影响，仍用各自的备份口令。</p>
  {err&&<div className="error">{err}</div>}<div className="modal-actions"><button type="button" className="secondary" onClick={onCancel}>取消</button><button className="primary" disabled={!current||!!problem||busy}>{busy?"正在修改…":"确认修改"}</button></div>
 </form>;
}
export default App;
