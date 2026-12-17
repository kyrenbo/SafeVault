import {useEffect,useState} from "react";
import {Copy,Eye,EyeOff} from "lucide-react";

// 详情面板里的两步验证码。每秒向主进程要一次当前验证码：密钥的解码和计算都在主进程，这里只拿到数字。
// 面板按记录 id 挂载，切换记录或锁定时整个卸载，轮询随之停止，验证码不会留在界面上。
export function TotpField({id,config,onCopied}:{id:string;config:TotpConfig;onCopied:()=>void}){
 const [state,setState]=useState<{code:string;remainingSeconds:number}|null>(null);
 const [error,setError]=useState("");
 const [visible,setVisible]=useState(false);
 useEffect(()=>{
  let stopped=false,timer=0;
  const tick=async()=>{
   try{const s=await window.safeVault.totpCode(id);if(!stopped){setState(s);setError("");}}
   catch(e:any){if(!stopped)setError(e.message||"无法生成验证码。");}
   if(!stopped)timer=window.setTimeout(tick,1000);
  };
  tick();
  return ()=>{stopped=true;clearTimeout(timer);};
 },[id]);
 const circumference=2*Math.PI*9;
 const fraction=state?state.remainingSeconds/config.period:0;
 const digits=state?state.code:"";
 const grouped=digits.length===8?`${digits.slice(0,4)} ${digits.slice(4)}`:`${digits.slice(0,3)} ${digits.slice(3)}`;
 return <div className="detail-field totp-field">
  <small>验证码</small>
  <div className="totp-row">
   <svg className={`totp-ring ${state&&state.remainingSeconds<=5?"low":""}`} width="22" height="22" viewBox="0 0 22 22" aria-hidden="true"><circle className="track" cx="11" cy="11" r="9"/><circle className="left" cx="11" cy="11" r="9" strokeDasharray={circumference} strokeDashoffset={circumference*(1-fraction)}/></svg>
   <b className="totp-code" title={state?`验证码将在 ${state.remainingSeconds} 秒后更新`:undefined}>{error?<span className="totp-error">{error}</span>:grouped}</b>
   {state&&!error&&<button type="button" title="复制验证码" onClick={()=>{window.safeVault.copy(state.code).then(onCopied);}}><Copy size={14}/></button>}
  </div>
  <div className="totp-key"><b className={visible?"revealed":"masked"}>{visible?config.secret:"••••••••••••"}</b><button type="button" title={visible?"隐藏密钥":"显示密钥"} onClick={()=>setVisible(!visible)}>{visible?<EyeOff size={14}/>:<Eye size={14}/>}</button></div>
 </div>;
}
