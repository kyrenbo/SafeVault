import {Trash2,Undo2} from "lucide-react";

type Props={items:TrashItem[];cats:Category[];onRestore:(id:string)=>void;onDestroy:(id:string)=>void;onEmpty:()=>void};
const DAY=24*60*60*1000;

// 回收站页：只展示主进程给的摘要（名称、用户名、分类、删除时间），不接触密码。
// 还原、彻底删除、清空都由 App 执行后重新取列表。
export function TrashPage({items,cats,onRestore,onDestroy,onEmpty}:Props){
  const now=Date.now();
  return <>
    <div className="page-heading"><div><div className="eyebrow">RECYCLE BIN</div><h1>回收站</h1><p>删除的记录在这里保留 30 天，期间可以还原；到期后自动彻底删除。加密备份不包含回收站里的记录。</p></div>
      {items.length>0&&<div className="heading-actions"><button className="secondary danger" onClick={onEmpty}><Trash2 size={16}/>清空回收站</button></div>}</div>
    {items.length===0?<div className="trash-empty"><Trash2 size={28}/><b>回收站是空的</b><span>删除的记录会出现在这里，保留 30 天。</span></div>
    :<div className="trash-list">{items.map(t=>{const cat=cats.find(c=>c.name===t.category),color=cat?.color??"grey",days=Math.ceil((t.expiresAt-now)/DAY);
      return <div className="trash-row" key={t.id} data-id={t.id}>
        <div className="trash-info"><b>{t.title}</b><span><i className="trash-cat" style={{background:`var(--cat-${color}-soft)`,color:`var(--cat-${color}-strong)`}}>{cat?.name??t.category}</i>{t.username&&<em>{t.username}</em>}<span>删除于 {new Date(t.deletedAt).toLocaleDateString("zh-CN")} · {days>0?`还有 ${days} 天彻底删除`:"即将彻底删除"}</span></span></div>
        <div className="trash-actions"><button className="secondary" onClick={()=>onRestore(t.id)}><Undo2 size={15}/>还原</button><button className="secondary danger" onClick={()=>onDestroy(t.id)}><Trash2 size={15}/>彻底删除</button></div>
      </div>;})}</div>}
  </>;
}
