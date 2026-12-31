import { FormEvent, useMemo, useState } from "react";
import { AlertTriangle, Eye, EyeOff, FolderOpen, KeyRound, ShieldAlert, X } from "lucide-react";
import { checkPassword, parsePasswordList } from "./security/password-health";
import commonPasswordText from "./data/common-passwords.txt?raw";

const COMMON_PASSWORDS = parsePasswordList(commonPasswordText);

export type RecoveryStatus = { needsRecovery: true; reason: string; kind: string; dataDir: string };

type Props = {
  status: RecoveryStatus;
  onRecovered: () => void;
  toast: (message: string) => void;
};

// 数据库打不开时的恢复页。用户是在数据出问题、心里着急的时候看到它的：
// 先说清楚发生了什么、哪些没有丢，再给一条走得通的路。
// 类名沿用项目里已有的（auth-card / modal-backdrop / modal-head / password-input / pw-hint / notice），
// 只有 recovery-* 是本页新增的。
export default function RecoveryScreen({ status, onRecovered, toast }: Props) {
  const [dialogOpen, setDialogOpen] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [backupPassword, setBackupPassword] = useState("");
  const [backupFile, setBackupFile] = useState<string | null>(null);
  const [showNew, setShowNew] = useState(false);
  const [showBackup, setShowBackup] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // 新主密码的实时提示，规则与「修改主密码」对话框相同：至少 12 个字符、不是常见密码、两次输入一致。
  // 这里只是为了即时反馈；主进程在真正动文件之前会用同一份规则模块和字典再校验一遍，那才是把关的那道。
  const weakNew = useMemo(() => newPassword ? checkPassword(newPassword, { commonPasswords: COMMON_PASSWORDS }).includes("common") : false, [newPassword]);
  const newHint = !newPassword ? ""
    : newPassword.length < 12 ? "新主密码至少需要 12 个字符"
    : weakNew ? "新主密码属于常见或容易被猜到的密码，请换一个"
    : confirmPassword && confirmPassword !== newPassword ? "两次输入的新主密码不一致" : "";
  const fileName = backupFile ? backupFile.split(/[\\/]/).pop() : "";

  async function pickBackup() {
    setError("");
    const r = await window.safeVault.recoveryPickBackup();
    if (!r.canceled && r.file) setBackupFile(r.file);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (newHint) { setError(newHint); return; }
    if (!backupFile) { setError("请先选择备份文件。"); return; }
    setBusy(true);
    setError("");
    try {
      const r = await window.safeVault.recoveryRun(newPassword, backupPassword, backupFile);
      toast(`已从备份恢复 ${r.count} 条记录。原来的数据库文件已另存保留。`);
      onRecovered();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function closeDialog() {
    setDialogOpen(false);
    // 关掉对话框时清空已输入的内容：主密码和备份口令不该留在界面状态里。
    setNewPassword(""); setConfirmPassword(""); setBackupPassword(""); setError("");
  }

  return (
    <>
      <main className="auth-wrap">
        <div className="auth-card recovery-card">
          <div className="brand-mark recovery-mark"><ShieldAlert size={30} /></div>
          <div className="eyebrow">RECOVERY NEEDED</div>
          <h1>数据库无法打开</h1>
          <p className="recovery-lead">{status.reason}</p>

          <div className="recovery-facts">
            <p><strong>你的数据还在原来的文件里。</strong>SafeVault 不会覆盖、修复或删除它。</p>
            <p><strong>如果之前导出过加密备份，记录可以找回来。</strong>备份文件是独立加密的，恢复它不需要原数据库能打开。</p>
            <p><strong>没有备份的话，这个窗口帮不上忙。</strong>请不要删除或改名数据目录里的任何文件。</p>
          </div>

          <div className="recovery-path">
            <span>数据目录</span>
            <code>{status.dataDir}</code>
            <button type="button" className="secondary" onClick={() => window.safeVault.recoveryOpenFolder()}>
              <FolderOpen size={15} /> 打开数据文件夹
            </button>
          </div>

          <button type="button" className="primary wide" onClick={() => setDialogOpen(true)}>
            <KeyRound size={16} /> 从备份恢复
          </button>

          <div className="auth-foot"><AlertTriangle size={14} /> 恢复之前，原数据库文件会先另存一份</div>
        </div>
      </main>

      {dialogOpen && (
        <div className="modal-backdrop" onMouseDown={e => { if (e.target === e.currentTarget && !busy) closeDialog(); }}>
          <div className="modal recovery-dialog">
            <div className="modal-head">
              <div>
                <h2>从备份恢复</h2>
                <p>先确认备份能解开，再另存损坏的文件，最后用新主密码重建保险箱。前两步出错时，什么都不会改动。</p>
              </div>
              <button type="button" className="icon-button" onClick={closeDialog} disabled={busy} aria-label="关闭"><X size={17} /></button>
            </div>

            <form className="entry-form" onSubmit={submit}>
            <label>备份文件
              <span className="recovery-pick">
                <button type="button" className="secondary" onClick={pickBackup} disabled={busy}>选择备份…</button>
                <span className="recovery-filename" title={backupFile || ""}>{fileName || "尚未选择"}</span>
              </span>
            </label>

            <label>备份口令
              <div className="password-input">
                <input type={showBackup ? "text" : "password"} value={backupPassword} onChange={e => setBackupPassword(e.target.value)} placeholder="导出这份备份时设的口令" autoComplete="off" disabled={busy} />
                <button type="button" onClick={() => setShowBackup(v => !v)} aria-label={showBackup ? "隐藏备份口令" : "显示备份口令"}>{showBackup ? <EyeOff size={17} /> : <Eye size={17} />}</button>
              </div>
            </label>

            <label>新的主密码
              <div className="password-input">
                <input type={showNew ? "text" : "password"} value={newPassword} onChange={e => setNewPassword(e.target.value)} placeholder="至少 12 个字符" autoComplete="new-password" disabled={busy} />
                <button type="button" onClick={() => setShowNew(v => !v)} aria-label={showNew ? "隐藏主密码" : "显示主密码"}>{showNew ? <EyeOff size={17} /> : <Eye size={17} />}</button>
              </div>
            </label>

            <label>再次输入新主密码
              <input type={showNew ? "text" : "password"} value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} placeholder="再次输入新主密码" autoComplete="new-password" disabled={busy} />
            </label>

            {newHint && <div className="pw-hint warn"><ShieldAlert size={14} />{newHint}</div>}

            <p className="form-note">恢复后能找回来的只有备份里有的内容：记录和分类列表。原数据库里的回收站、备份历史、分类的外观设置不会带过来，它们留在另存的那份文件里。</p>

            {error && <div className="error">{error}</div>}

            <div className="modal-actions">
              <button type="button" className="secondary" onClick={closeDialog} disabled={busy}>取消</button>
              <button type="submit" className="primary" disabled={busy || !backupFile || !!newHint}>{busy ? "恢复中…" : "开始恢复"}</button>
            </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
