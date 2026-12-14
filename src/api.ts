import { invoke } from "@tauri-apps/api/core";
import type {
  ActiveRow,
  DeviceRow,
  EventRow,
  DeepScanStatus,
  EngineInfo,
  EvidenceOutcome,
  ExportOutcome,
  AuditRow,
  HistoryQuery,
  ApprovalRow,
  QuarantineRow,
  QuarantineInfo,
  ScanLive,
  RenameResult,
  UserRow,
  UserView,
  Overview,
  ScanSummary,
  StationRow,
  VolumeProbe,
} from "./types";

export const api = {
  overview: () => invoke<Overview>("get_overview"),
  stations: () => invoke<StationRow[]>("list_stations"),
  deleteStation: (code: string) => invoke<void>("delete_station", { code }),
  saveStation: (p: {
    code: string;
    nameZh: string;
    nameEn: string;
    enabled: boolean;
    sort: number;
    note: string;
  }) =>
    invoke<void>("save_station", {
      code: p.code,
      nameZh: p.nameZh,
      nameEn: p.nameEn,
      enabled: p.enabled,
      sort: p.sort,
      note: p.note,
    }),
  setStation: (code: string) => invoke<void>("set_station", { code }),
  devices: (limit = 200) => invoke<DeviceRow[]>("list_devices", { limit }),
  events: (limit = 200) => invoke<EventRow[]>("list_events", { limit }),
  active: () => invoke<ActiveRow[]>("list_active"),
  probeVolumes: () => invoke<VolumeProbe[]>("probe_volumes"),
  startScan: (eventId: number) => invoke<void>("start_scan", { eventId }),
  lastScan: () => invoke<ScanSummary | null>("last_scan"),
  exportXlsx: (limit = 1000) =>
    invoke<ExportOutcome>("export_events_xlsx", { limit }),
  renameVolume: (eventId: number) => invoke<string>("rename_volume", { eventId }),
  queryHistory: (query: HistoryQuery) => invoke<EventRow[]>("query_history", { query }),
  listAudit: (limit = 200) => invoke<AuditRow[]>("list_audit", { limit }),
  releaseEvent: (eventId: number, note?: string) => invoke<void>("release_event", { eventId, note }),
  addException: (threatId: number, kind?: string, note?: string) =>
    invoke<string>("add_exception", { threatId, kind, note }),
  exportEvidence: (eventId: number) =>
    invoke<EvidenceOutcome>("export_evidence", { eventId }),
  latestScan: (eventId: number) =>
    invoke<ScanSummary | null>("latest_scan", { eventId }),
  whoami: () => invoke<UserView | null>("whoami"),
  login: (username: string, pin: string) =>
    invoke<UserView>("login", { username, pin }),
  logout: () => invoke<void>("logout"),
  listUsers: () => invoke<UserRow[]>("list_users"),
  createUser: (username: string, displayName: string, role: string, pin: string) =>
    invoke<void>("create_user", { username, displayName, role, pin }),
  resetPin: (username: string, newPin: string) =>
    invoke<void>("reset_pin", { username, newPin }),
  setUserEnabled: (username: string, enabled: boolean) =>
    invoke<void>("set_user_enabled", { username, enabled }),
  requestDelete: (eventId: number, note?: string) =>
    invoke<number>("request_delete", { eventId, note }),
  listApprovals: () => invoke<ApprovalRow[]>("list_approvals"),
  decideApproval: (approvalId: number, approve: boolean, note?: string) =>
    invoke<void>("decide_approval", { approvalId, approve, note }),
  listDeleted: () => invoke<EventRow[]>("list_deleted"),
  quarantineThreat: (threatId: number) =>
    invoke<QuarantineRow>("quarantine_threat", { threatId }),
  listQuarantine: () => invoke<QuarantineRow[]>("list_quarantine"),
  restoreQuarantine: (id: number, note?: string) =>
    invoke<void>("restore_quarantine", { id, note }),
  purgeQuarantine: (id: number) => invoke<void>("purge_quarantine", { id }),
  defenderClean: (eventId: number) => invoke<string>("defender_clean", { eventId }),
  quarantineInfo: () => invoke<QuarantineInfo>("quarantine_info"),
  renameAll: () => invoke<RenameResult[]>("rename_all_volumes"),
  runtimeMode: () => invoke<string>("runtime_mode"),
  submitCommand: (cmd: string, arg?: number) =>
    invoke<string>("submit_command", { cmd, arg }),
  cancelScan: (eventId: number) => invoke<number>("cancel_scan", { eventId }),
  forceRepaint: () => invoke<void>("force_repaint"),
  focusMain: () => invoke<void>("focus_main"),
  deleteThreats: (eventId: number) => invoke<string>("delete_threats", { eventId }),
  importHashlist: (path: string, source?: string) =>
    invoke<{ added: number; skipped: number; invalid: number; total: number }>("import_hashlist", {
      path,
      source,
    }),
  clearHashlist: () => invoke<number>("clear_hashlist"),
  hashlistCount: () => invoke<number>("hashlist_count"),
  scanLive: () => invoke<ScanLive | null>("scan_live"),
  engineStatus: () => invoke<EngineInfo[]>("engine_status"),
  defenderDeepScan: (eventId: number) =>
    invoke<number>("defender_deep_scan", { eventId }),
  deepScanStatus: () => invoke<DeepScanStatus | null>("deep_scan_status"),
  deepScanStop: () => invoke<void>("deep_scan_stop"),
  closeGuard: () => invoke<boolean>("close_guard_enabled"),
  confirmQuit: (pin: string) => invoke<void>("confirm_quit", { pin }),
  requestRestore: (quarantineId: number, note?: string) =>
    invoke<number>("request_restore", { quarantineId, note }),
};

export function fmtBytes(n: number | null | undefined): string {
  if (!n || n <= 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v >= 100 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export const VERDICT_LABEL: Record<string, string> = {
  pending: "待处理",
  clean: "安全",
  threat: "发现威胁",
  isolated: "已隔离",
  interrupted: "中断",
  blocked: "禁止使用",
  released: "已放行",
};
export const REASON_CN: Record<string, string> = {
  device_removed: "用户拔出",
  device_arrived: "运行中插入",
  startup_present: "启动时已插着",
  app_exit: "程序退出闭合",
  watch_end: "监听结束闭合",
  reconcile_missing: "异常退出对账",
  cli_scan: "命令行扫描",
};