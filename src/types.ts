export interface Overview {
  station_code: string;
  station_name: string;
  db_path: string;
  device_count: number;
  event_count: number;
  active_count: number;
  today_events: number;
  engine: string;
  version: string;
  hostname: string;
}

export interface StationRow {
  code: string;
  name_zh: string;
  name_en: string;
  enabled: boolean;
  sort: number;
  note: string;
  device_count: number;
}

export interface DeviceRow {
  id: number;
  usb_no: string;
  station_code: string;
  vendor: string;
  model: string;
  disk_serial: string;
  capacity_bytes: number;
  first_seen_at: string;
  last_seen_at: string;
  visit_count: number;
  clone_flag: boolean;
  status: string;
  last_drive: string;
  last_verdict: string;
}

export interface EventRow {
  id: number;
  event_no: string;
  usb_no: string;
  visit_seq: number;
  station_code: string;
  station_name: string;
  drive_letter: string;
  volume_label: string;
  fs_type: string;
  read_only: boolean;
  mounted_at: string;
  unmounted_at: string | null;
  unmount_reason: string;
  verdict: string;
  hostname: string;
  win_account: string;
  simulated: boolean;
}

export interface VolumeProbe {
  drive: string;
  drive_type: number;
  drive_type_name: string;
  volume_label: string;
  volume_serial: string;
  fs_type: string;
  total_bytes: number;
  free_bytes: number;
  vendor: string;
  product: string;
  disk_serial: string;
  bus_type: number;
  is_usb: boolean;
  is_removable: boolean;
  read_only: boolean;
  fingerprint: string;
}

export interface ActiveRow {
  drive: string;
  event_id: number;
  usb_no: string;
  event_no: string;
  volume_label: string;
  station_code: string;
  station_name: string;
  mounted_at: string;
  verdict: string;
  threats: number;
  engines: string;
  fs_type: string;
  max_severity: number;
  simulated: boolean;
}

export interface UsbInserted {
  drive: string;
  usb_no: string;
  event_no: string;
  event_id: number;
  visit_seq: number;
  station_code: string;
  station_name: string;
  vendor: string;
  product: string;
  capacity_bytes: number;
  volume_label: string;
  fs_type: string;
  read_only: boolean;
  is_new_device: boolean;
  at: string;
}
export interface ScanProgress {
  event_id: number;
  phase: "enumerating" | "scanning" | "done" | string;
  total_files: number;
  done_files: number;
  total_bytes: number;
  done_bytes: number;
  current: string;
  threats: number;
  percent: number;
  elapsed_ms: number;
}

export interface ThreatView {
  id: number;
  path: string;
  name: string;
  severity: string;
  action: string;
  engine: string;
  note: string;
}

export interface ScanSummary {
  event_id: number;
  usb_no: string;
  verdict: string;
  total_files: number;
  total_bytes: number;
  threats: ThreatView[];
  engines: string[];
  engine_errors: string[];
  suppressed: number;
  elapsed_ms: number;
}
export interface ExportOutcome {
  path: string;
  bytes: number;
  rows: number;
}

export interface EvidenceOutcome {
  path: string;
  sha256: string;
  bytes: number;
  threats: number;
}
export interface AuditRow {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
}

export interface HistoryQuery {
  keyword?: string;
  from?: string;
  to?: string;
  verdict?: string;
  station?: string;
  limit?: number;
}
export interface UserView {
  username: string;
  display_name: string;
  role: "operator" | "auditor" | "admin";
}

export interface UserRow {
  id: number;
  username: string;
  display_name: string;
  role: string;
  enabled: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface ApprovalRow {
  id: number;
  kind: string;
  target_id: number;
  event_no: string;
  usb_no: string;
  requested_by: string;
  requested_at: string;
  status: string;
  note: string;
  decided_by: string | null;
  target_desc: string;
}
export interface QuarantineRow {
  id: number;
  threat_id: number | null;
  event_id: number | null;
  usb_no: string;
  orig_path: string;
  orig_abs: string;
  stored_path: string;
  sha256: string;
  size: number;
  at: string;
  actor: string;
  action: string;
  encrypted: boolean;
  restored_at: string | null;
  restored_by: string | null;
  note: string;
}
export interface QuarantineInfo {
  retained: number;
  used_bytes: number;
  retention_days: number;
  max_bytes: number;
}
export interface RenameResult {
  event_id: number;
  drive: string;
  usb_no: string;
  label: string;
  ok: boolean;
  error: string;
}
export interface ScanLive {
  job_id: number;
  event_id: number;
  percent: number;
  current: string;
  status: string;
  files_done: number;
  files_total: number;
  threats: number;
  error: string;
}
export interface EngineInfo {
  id: string;
  label: string;
  available: boolean;
  detail: string;
}
export interface DeepScanStatus {
  job_id: number;
  event_id: number;
  running: boolean;
  cancelled: boolean;
  done: boolean;
  elapsed_ms: number;
  hits: number;
  message: string;
  tail: string;
}