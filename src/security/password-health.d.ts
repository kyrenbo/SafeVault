// password-health.mjs 的类型声明。实现是纯 ESM，渲染进程和 node:test 共用同一份代码。
export type RuleId = "common" | "short" | "similar-username" | "low-entropy" | "reused" | "stale";
export interface HealthRule { id: RuleId; title: string; desc: string; severity: "high" | "medium" | "low"; weight: number; hits: string[]; pointsLost: number; }
/** perEntry 里每条参与检查的记录都有一项，没有命中的记录对应空数组。 */
export interface HealthReport { score: number; rules: HealthRule[]; reusedGroups: { ids: string[] }[]; perEntry: Record<string, RuleId[]>; checkedAt: number; checkedCount: number; unknownAge: number; }
export function parsePasswordList(text: string): Set<string>;
export function checkPassword(password: string, options: { commonPasswords: Iterable<string>; username?: string }): Exclude<RuleId, "reused" | "stale">[];
export function analyze(entries: readonly Entry[], options?: { commonPasswords?: Iterable<string>; now?: number }): HealthReport;
