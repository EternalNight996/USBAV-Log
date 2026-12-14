export type Sev = "low" | "medium" | "high" | "critical";

export function rank(sev: string | undefined | null): number {
  switch ((sev ?? "").toLowerCase()) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
      return 2;
    case "low":
      return 1;
    default:
      return 0;
  }
}

export function maxSev(threats: { severity: string }[] | undefined | null): Sev | null {
  if (!threats || threats.length === 0) return null;
  let best = 0;
  let name: Sev = "low";
  for (const t of threats) {
    const r = rank(t.severity);
    if (r > best) {
      best = r;
      name = (t.severity?.toLowerCase() as Sev) ?? "low";
    }
  }
  return best > 0 ? name : null;
}

/** 卡片/横幅的告警级别文案 */
export function alertLabel(sev: Sev | null): { text: string; cls: string } {
  switch (sev) {
    case "critical":
    case "high":
      return { text: "发现威胁", cls: "threat" };
    case "medium":
      return { text: "发现可疑", cls: "warn" };
    case "low":
      return { text: "发现提示", cls: "info" };
    default:
      return { text: "", cls: "" };
  }
}
