import {
  useCallback,
  useEffect,
  useMemo,
  useState,
} from 'react'

import type { LucideIcon } from 'lucide-react'

import {
  AlertTriangle,
  ArrowRight,
  Building2,
  CheckCircle2,
  ChevronRight,
  Cpu,
  HardDrive,
  History,
  KeyRound,
  LayoutDashboard,
  Menu,
  Monitor,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
  Layers3,
} from 'lucide-react'

// ==================================================
// TYPES
// ==================================================

type View = 'overview' | 'laboratories' | 'machines' | 'profiles' | 'enrollment'

type Readiness = string | null
type Connectivity = 'online' | 'stale' | 'offline' | 'not_yet_connected'

interface HealthResponse {
  service: string
  status: string
  database: string
}

interface Overview {
  labs: number
  machines: number
  profiles: number
  check_runs: number
}

interface Lab {
  lab_id: string
  name: string
  created_at_unix_seconds: number
  archived_at_unix_seconds: number | null
}

interface Machine {
  machine_id: string
  lab_id: string | null
  hostname: string
  operating_system: string
  architecture: string
  logical_cpu_count: number
  total_memory_bytes: number
  first_seen_unix_seconds: number
  last_seen_unix_seconds: number
  decommissioned_at_unix_seconds: number | null
}

interface Profile {
  profile_id: string
  version: number
  name: string
  created_at_unix_seconds: number
}

interface ProfileDefinition {
  id: string
  name: string
  version: number
  checks: Array<Record<string, unknown> & { id: string; name: string; required: boolean; type: string }>
}

interface MachineReadiness {
  machine_id: string
  hostname: string
  operating_system: string
  readiness: Readiness
  latest_run_id: string | null
  latest_profile_name: string | null
  latest_generated_at_unix_seconds: number | null
  connectivity_status: Connectivity
  last_agent_seen_unix_seconds: number | null
  latest_received_at_unix_seconds: number | null
  diagnostic_stale: boolean
  agent_version: string | null
  agent_capabilities: string[]
}

interface LabReadiness {
  lab_id: string
  lab_name: string
  total_machines: number
  ready: number
  needs_attention: number
  blocked: number
  unknown: number
  not_yet_checked: number
  stale: number
  stale_diagnostics: number
  offline: number
  not_yet_connected: number
  machines: MachineReadiness[]
}

interface MachineRow extends Machine {
  lab_name: string | null
  readiness: Readiness
  latest_run_id: string | null
  latest_profile_name: string | null
  latest_generated_at_unix_seconds: number | null
  connectivity_status: Connectivity | null
  last_agent_seen_unix_seconds: number | null
  agent_version: string | null
}

interface PendingEnrollment {
  pending_machine_id: string
  hostname: string
  operating_system: string
  architecture: string
  logical_cpu_count: number
  total_memory_bytes: number
  status: string
  requested_at_unix_seconds: number
  expires_at_unix_seconds: number
  assigned_lab_id: string | null
}

interface EnrollmentCode {
  code_id: string
  created_at_unix_seconds: number
  expires_at_unix_seconds: number
  consumed_at_unix_seconds: number | null
  revoked_at_unix_seconds: number | null
}

interface RunSummary {
  run_id: string
  machine_id: string
  profile_id: string
  profile_version: number
  profile_name: string
  readiness: string
  generated_at_unix_seconds: number
  received_at_unix_seconds: number
}

interface ScanJob {
  job_id: string
  machine_id: string | null
  profile_id: string
  profile_version: number
  status: string
  attempt_count: number
  max_attempts: number
  created_at_unix_seconds: number
  lease_expires_at_unix_seconds: number | null
  completed_at_unix_seconds: number | null
  last_error: string | null
}

interface ReportTrendPoint {
  utc_day: string
  ready: number
  needs_attention: number
  blocked: number
  unknown: number
  total_reports: number
}

interface CheckResult {
  result_id: number
  check_id: string
  check_name: string
  required: boolean
  status: string
  expected: string
  observed: string
  message: string
}

interface RunDetail {
  run: RunSummary
  results: CheckResult[]
}

// ==================================================
// API CLIENT
// ==================================================

async function api<T>(
  path: string,
  signal?: AbortSignal,
): Promise<T> {
  const response = await fetch(path, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      'X-Benchcheck-Request': '1',
    },
    credentials: 'same-origin',
    signal,
  })

  let payload: unknown = null

  try {
    payload = await response.json()
  } catch {
    payload = null
  }

  if (!response.ok) {
    let message = response.statusText || 'Request failed'

    if (
      payload !== null &&
      typeof payload === 'object' &&
      'error' in payload
    ) {
      message = String(
        (payload as { error: unknown }).error,
      )
    }

    throw new Error(`HTTP ${response.status}: ${message}`)
  }

  return payload as T
}

async function mutateApi<T>(
  path: string,
  method: 'POST' | 'PUT' | 'DELETE',
  body?: unknown,
): Promise<T> {
  const response = await fetch(path, {
    method,
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Benchcheck-Request': '1',
    },
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  let payload: unknown = null
  try { payload = await response.json() } catch { payload = null }
  if (!response.ok) {
    const message = payload && typeof payload === 'object' && 'error' in payload
      ? String((payload as { error: unknown }).error)
      : response.statusText || 'Request failed'
    throw new Error(`HTTP ${response.status}: ${message}`)
  }
  return payload as T
}

// ==================================================
interface DashboardSnapshot {
  health: HealthResponse
  overview: Overview
  labs: Lab[]
  machines: Machine[]
  profiles: Profile[]
  labSummaries: LabReadiness[]
  readinessIndex: Record<string, MachineReadiness>
}

async function fetchDashboardSnapshot(
  signal?: AbortSignal,
): Promise<DashboardSnapshot> {
  const [
    health,
    overview,
    labs,
    machines,
    profiles,
  ] = await Promise.all([
    api<HealthResponse>('/health', signal),
    api<Overview>('/api/v1/overview', signal),
    api<Lab[]>('/api/v1/labs', signal),
    api<Machine[]>('/api/v1/machines', signal),
    api<Profile[]>('/api/v1/profiles', signal),
  ])

  const labSummaries = await Promise.all(
    labs.map((lab) =>
      api<LabReadiness>(
        `/api/v1/labs/${encodeURIComponent(lab.lab_id)}/readiness`,
        signal,
      ),
    ),
  )

  const readinessIndex: Record<string, MachineReadiness> = {}

  for (const summary of labSummaries) {
    for (const machine of summary.machines) {
      readinessIndex[machine.machine_id] = machine
    }
  }

  return {
    health,
    overview,
    labs,
    machines,
    profiles,
    labSummaries,
    readinessIndex,
  }
}
// FORMATTERS
// ==================================================

function formatDate(value?: number | null): string {
  if (!value) return 'Not available'

  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(value * 1000))
}

function formatBytes(value: number): string {
  if (!value || value <= 0) return '—'

  const gib = value / (1024 ** 3)

  return `${gib.toFixed(gib >= 100 ? 0 : 1)} GB`
}



function machineStatus(machine: MachineRow): string {
  if (machine.decommissioned_at_unix_seconds !== null) return 'decommissioned'
  if (machine.readiness) return machine.readiness
  return machine.lab_id ? 'not_checked' : 'unassigned'
}

// ==================================================
// STATUS BADGE
// ==================================================

function StatusBadge({ status }: { status: string | null }) {
  const normalized = (status ?? 'not_checked').toLowerCase()

  const config: Record<string, { label: string; className: string; dot: string }> = {
    ready: {
      label: 'Ready',
      className: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
      dot: 'bg-emerald-500',
    },
    needs_attention: {
      label: 'Needs attention',
      className: 'bg-amber-50 text-amber-800 ring-amber-200',
      dot: 'bg-amber-500',
    },
    blocked: {
      label: 'Blocked',
      className: 'bg-rose-50 text-rose-700 ring-rose-200',
      dot: 'bg-rose-500',
    },
    unknown: {
      label: 'Unknown',
      className: 'bg-slate-100 text-slate-600 ring-slate-200',
      dot: 'bg-slate-400',
    },
    not_checked: {
      label: 'Not checked',
      className: 'bg-slate-100 text-slate-600 ring-slate-200',
      dot: 'bg-slate-400',
    },
    online: { label: 'Online', className: 'bg-emerald-50 text-emerald-700 ring-emerald-200', dot: 'bg-emerald-500' },
    stale: { label: 'Stale contact', className: 'bg-amber-50 text-amber-800 ring-amber-200', dot: 'bg-amber-500' },
    offline: { label: 'Offline', className: 'bg-rose-50 text-rose-700 ring-rose-200', dot: 'bg-rose-500' },
    not_yet_connected: { label: 'Never connected', className: 'bg-slate-100 text-slate-600 ring-slate-200', dot: 'bg-slate-400' },
    decommissioned: { label: 'Decommissioned', className: 'bg-slate-200 text-slate-700 ring-slate-300', dot: 'bg-slate-500' },
    queued: { label: 'Queued', className: 'bg-sky-50 text-sky-700 ring-sky-200', dot: 'bg-sky-500' },
    leased: { label: 'Running', className: 'bg-indigo-50 text-indigo-700 ring-indigo-200', dot: 'bg-indigo-500' },
    completed: { label: 'Completed', className: 'bg-emerald-50 text-emerald-700 ring-emerald-200', dot: 'bg-emerald-500' },
    cancelled: { label: 'Cancelled', className: 'bg-slate-100 text-slate-600 ring-slate-200', dot: 'bg-slate-400' },
    failed: { label: 'Failed', className: 'bg-rose-50 text-rose-700 ring-rose-200', dot: 'bg-rose-500' },
    unassigned: {
      label: 'Unassigned',
      className: 'bg-violet-50 text-violet-700 ring-violet-200',
      dot: 'bg-violet-500',
    },
    pass: {
      label: 'Pass',
      className: 'bg-emerald-50 text-emerald-700 ring-emerald-200',
      dot: 'bg-emerald-500',
    },
    warn: {
      label: 'Warning',
      className: 'bg-amber-50 text-amber-800 ring-amber-200',
      dot: 'bg-amber-500',
    },
    fail: {
      label: 'Fail',
      className: 'bg-rose-50 text-rose-700 ring-rose-200',
      dot: 'bg-rose-500',
    },
    error: {
      label: 'Error',
      className: 'bg-rose-50 text-rose-700 ring-rose-200',
      dot: 'bg-rose-500',
    },
  }

  const item = config[normalized] ?? config.unknown

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold ring-1 ring-inset ${item.className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${item.dot}`} />
      {item.label}
    </span>
  )
}

// ==================================================
// SMALL COMPONENTS
// ==================================================

function SectionHeading({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow?: string
  title: string
  description?: string
  action?: React.ReactNode
}) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        {eyebrow && (
          <p className="mb-1 text-[11px] font-bold uppercase tracking-[0.16em] text-indigo-600">
            {eyebrow}
          </p>
        )}
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-[28px]">
          {title}
        </h1>
        {description && (
          <p className="mt-1.5 text-sm text-slate-500">
            {description}
          </p>
        )}
      </div>
      {action}
    </div>
  )
}

function EmptyState({
  icon: Icon,
  title,
  description,
}: {
  icon: LucideIcon
  title: string
  description: string
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      <div className="flex h-10 w-10 items-center justify-center border border-[#d7d9d0] bg-[#f4f3ed] text-[#728273]">
        <Icon size={19} strokeWidth={1.7} />
      </div>
      <h3 className="mt-4 text-[13px] font-semibold text-[#39453d]">
        {title}
      </h3>
      <p className="mt-1 max-w-sm text-[11px] leading-5 text-[#899087]">
        {description}
      </p>
    </div>
  )
}
function HealthIndicator({
  health,
}: {
  health: HealthResponse | null
}) {
  const connected = health?.status === 'healthy'
    && health?.database === 'connected'

  return (
    <span className="inline-flex items-center gap-2 text-[10px] font-semibold uppercase tracking-[0.08em] text-[#657267]">
      <span className={`h-2 w-2 rounded-full ${connected ? 'bg-[#438366]' : 'bg-[#b34b42]'}`} />
      {connected ? 'Central connected' : 'Central unavailable'}
    </span>
  )
}


// ==================================================

function MachineTable({
  machines,
  onSelect,
  profiles = [],
  onQueueScan,
  compact = false,
}: {
  machines: MachineRow[]
  onSelect: (machineId: string) => void
  profiles?: Profile[]
  onQueueScan?: (machineId: string, profile: Profile) => Promise<void>
  compact?: boolean
}) {
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')
  const [scanMessages, setScanMessages] = useState<Record<string, string>>({})

  const filtered = useMemo(() => {
    const search = query.trim().toLowerCase()

    return machines.filter((machine) => {
      const matchesSearch =
        !search ||
        machine.hostname.toLowerCase().includes(search) ||
        machine.operating_system.toLowerCase().includes(search) ||
        (machine.lab_name ?? '').toLowerCase().includes(search)

      const matchesStatus =
        statusFilter === 'all' ||
        machineStatus(machine) === statusFilter

      return matchesSearch && matchesStatus
    })
  }, [machines, query, statusFilter])

  const visible = compact ? filtered.slice(0, 6) : filtered

  return (
    <div>
      {!compact && (
        <div className="mb-4 flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" size={17} />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search hostname, OS or laboratory..."
              className="h-10 w-full rounded-lg border border-slate-200 bg-white pl-10 pr-3 text-sm outline-none transition focus:border-indigo-400 focus:ring-2 focus:ring-indigo-100"
            />
          </div>
          <select
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
            className="h-10 rounded-lg border border-slate-200 bg-white px-3 text-sm text-slate-700 outline-none focus:border-indigo-400"
            aria-label="Filter machines by readiness"
          >
            <option value="all">All statuses</option>
            <option value="ready">Ready</option>
            <option value="needs_attention">Needs attention</option>
            <option value="blocked">Blocked</option>
            <option value="unknown">Unknown</option>
            <option value="not_checked">Not checked</option>
            <option value="unassigned">Unassigned</option>
          </select>
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full min-w-[650px] text-left">
          <thead>
            <tr className="border-b border-slate-100 text-[11px] uppercase tracking-wider text-slate-400">
              <th className="px-4 py-3 font-semibold">Workstation</th>
              <th className="px-4 py-3 font-semibold">Laboratory</th>
              <th className="px-4 py-3 font-semibold">Operating system</th>
              <th className="px-4 py-3 font-semibold">Agent</th>
              <th className="px-4 py-3 font-semibold">Connectivity</th>
              <th className="px-4 py-3 font-semibold">Diagnostic readiness</th>
              <th className="px-4 py-3 font-semibold">Last verified</th>
              <th className="px-4 py-3" />
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {visible.map((machine) => (
              <tr
                key={machine.machine_id}
                className="group transition hover:bg-slate-50"
              >
                <td className="px-4 py-3.5">
                  <button
                    onClick={() => onSelect(machine.machine_id)}
                    className="flex items-center gap-3 text-left"
                  >
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-100 text-slate-600">
                      <Monitor size={17} />
                    </span>
                    <span>
                      <span className="block text-sm font-semibold text-slate-800">
                        {machine.hostname}
                      </span>
                      <span className="mt-0.5 block text-[11px] text-slate-400">
                        {machine.architecture}
                      </span>
                    </span>
                  </button>
                </td>
                <td className="px-4 py-3.5 text-sm text-slate-600">
                  {machine.lab_name ?? 'Not assigned'}
                </td>
                <td className="px-4 py-3.5 text-sm capitalize text-slate-600">
                  {machine.operating_system}
                </td>
                <td className="px-4 py-3.5 text-xs text-slate-500">
                  {machine.agent_version ?? 'Not reported'}
                </td>
                <td className="px-4 py-3.5">
                  <StatusBadge status={machine.connectivity_status ?? 'not_yet_connected'} />
                </td>
                <td className="px-4 py-3.5">
                  <StatusBadge status={machineStatus(machine)} />
                </td>
                <td className="px-4 py-3.5 text-xs text-slate-500">
                  {formatDate(machine.latest_generated_at_unix_seconds)}
                </td>
                <td className="px-4 py-3.5">
                  <button
                    onClick={() => onSelect(machine.machine_id)}
                    className="rounded-lg p-2 text-slate-400 transition hover:bg-indigo-50 hover:text-indigo-600"
                    aria-label={`View ${machine.hostname} details`}
                  >
                    <ChevronRight size={17} />
                  </button>
                </td>
                {!compact && onQueueScan && <td className="px-4 py-3.5">
                  <label className="sr-only" htmlFor={`scan-profile-${machine.machine_id}`}>Profile for {machine.hostname}</label>
                  <select id={`scan-profile-${machine.machine_id}`} defaultValue="" disabled={machine.decommissioned_at_unix_seconds !== null} className="mb-1 h-8 max-w-36 rounded border border-slate-200 px-1 text-xs disabled:bg-slate-100 disabled:text-slate-400" onChange={(event) => { const selected = profiles.find((profile) => `${profile.profile_id}:${profile.version}` === event.target.value); if (selected) { setScanMessages((current) => ({ ...current, [machine.machine_id]: 'Queueing…' })); void onQueueScan(machine.machine_id, selected).then(() => setScanMessages((current) => ({ ...current, [machine.machine_id]: 'Scan queued' }))).catch((cause: unknown) => setScanMessages((current) => ({ ...current, [machine.machine_id]: cause instanceof Error ? cause.message : 'Queue failed' }))) } }}>
                    <option value="">{machine.decommissioned_at_unix_seconds !== null ? 'Decommissioned' : 'Queue scan…'}</option>{profiles.map((profile) => <option key={`${profile.profile_id}:${profile.version}`} value={`${profile.profile_id}:${profile.version}`}>{profile.name} v{profile.version}</option>)}
                  </select>
                  {scanMessages[machine.machine_id] && <p role="status" className="max-w-36 text-[10px] text-slate-500">{scanMessages[machine.machine_id]}</p>}
                </td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {visible.length === 0 && (
        <EmptyState
          icon={Monitor}
          title="No matching workstations"
          description="Try changing your search or status filter."
        />
      )}

      {compact && filtered.length > visible.length && (
        <p className="border-t border-slate-100 px-4 py-3 text-xs text-slate-500">
          Showing {visible.length} of {filtered.length} workstations
        </p>
      )}
    </div>
  )
}

// ==================================================
// OVERVIEW PAGE
// ==================================================

function OverviewPage({
  overview,
  machines,
  labs,
  labSummaries,
  referenceNow,
  onSelectMachine,
}: {
  overview: Overview | null
  machines: MachineRow[]
  labs: Lab[]
  labSummaries: LabReadiness[]
  referenceNow: number | null
  onSelectMachine: (id: string) => void
}) {
  const [exportError, setExportError] = useState<string | null>(null)
  const [exporting, setExporting] = useState(false)
  const counts = useMemo(() => ({
    ready: machines.filter((machine) => machine.readiness === 'ready').length,
    attention: machines.filter((machine) => machine.readiness === 'needs_attention').length,
    blocked: machines.filter((machine) => machine.readiness === 'blocked').length,
    unknown: machines.filter((machine) => machine.readiness === 'unknown').length,
    notChecked: machines.filter(
      (machine) => machine.lab_id !== null && !machine.readiness,
    ).length,
    unassigned: machines.filter((machine) => machine.lab_id === null).length,
  }), [machines])

  const recentMachines = useMemo(
    () => [...machines].sort(
      (a, b) =>
        (b.latest_generated_at_unix_seconds ?? 0) -
        (a.latest_generated_at_unix_seconds ?? 0),
    ),
    [machines],
  )

  const latestMachine = recentMachines.find(
    (machine) => machine.latest_generated_at_unix_seconds != null,
  )

  const latestTimestamp = latestMachine?.latest_generated_at_unix_seconds
  const latestVerified = latestTimestamp
    ? new Date(latestTimestamp * 1000).toLocaleString('en-IN', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
    : 'No verification recorded'

  const snapshotDate = referenceNow
    ? new Date(referenceNow).toLocaleString('en-IN', {
        day: '2-digit',
        month: 'short',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
    : 'Waiting for data'

  const checkedCount = machines.filter(
    (machine) => machine.readiness !== null,
  ).length

  const readyPercentage = machines.length > 0
    ? Math.round((counts.ready / machines.length) * 100)
    : 0

  const statusItems = [
    {
      label: 'Ready',
      value: counts.ready,
      note: 'Required checks passed',
      marker: 'bg-[#32745b]',
      valueClass: 'text-[#245f49]',
    },
    {
      label: 'Needs attention',
      value: counts.attention,
      note: 'Review recommended',
      marker: 'bg-[#b47b34]',
      valueClass: 'text-[#946126]',
    },
    {
      label: 'Blocked',
      value: counts.blocked,
      note: 'Required checks failed',
      marker: 'bg-[#b34b42]',
      valueClass: 'text-[#a13f38]',
    },
    {
      label: 'Unknown',
      value: counts.unknown,
      note: 'Evidence inconclusive',
      marker: 'bg-[#77828a]',
      valueClass: 'text-[#53616a]',
    },
    {
      label: 'Not checked',
      value: counts.notChecked,
      note: 'No recorded verification',
      marker: 'bg-[#a3a49a]',
      valueClass: 'text-[#62675f]',
    },
    {
      label: 'Unassigned',
      value: counts.unassigned,
      note: 'No lab assigned',
      marker: 'bg-[#647f80]',
      valueClass: 'text-[#496767]',
    },
  ]

  async function exportReports() {
    setExporting(true)
    setExportError(null)
    try {
      const response = await fetch('/api/v1/reports/export.csv', {
        headers: { 'X-Benchcheck-Request': '1' },
        credentials: 'same-origin',
      })
      if (!response.ok) throw new Error(`Export failed (HTTP ${response.status}).`)
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = 'benchcheck-reports.csv'
      link.click()
      URL.revokeObjectURL(url)
    } catch (cause) {
      setExportError(cause instanceof Error ? cause.message : 'Could not export reports.')
    } finally {
      setExporting(false)
    }
  }

  return (
    <div className="space-y-8">
      <section className="flex flex-col justify-between gap-5 border-b border-[#d7d9d0] pb-6 sm:flex-row sm:items-end">
        <div>
          <p className="text-[10px] font-bold uppercase tracking-[0.2em] text-[#6d8066]">
            Operations / Readiness
          </p>
          <h1 className="mt-2 text-[30px] font-semibold tracking-[-0.045em] text-[#202923] sm:text-[34px]">
            Laboratory readiness
          </h1>
          <p className="mt-2 max-w-xl text-[13px] leading-6 text-[#68716a]">
            Current workstation condition, based on the latest recorded diagnostic evidence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <div>
            <button type="button" disabled={exporting} onClick={() => void exportReports()} className="rounded-md border border-[#c7cdc2] bg-white px-3 py-2 text-xs font-semibold text-[#34453a] hover:bg-[#f4f5f0] disabled:opacity-50">
              {exporting ? 'Preparing CSV…' : 'Export report history'}
            </button>
            {exportError && <p role="alert" className="mt-1 max-w-48 text-xs text-rose-700">{exportError}</p>}
          </div>
        <div className="min-w-[180px] border-l-2 border-[#9eb36c] pl-4">
          <p className="text-[9px] font-bold uppercase tracking-[0.16em] text-[#899087]">
            Data snapshot
          </p>
          <p className="mt-1 text-[12px] font-medium text-[#39453d]">
            {snapshotDate}
          </p>
          <p className="mt-2 text-[10px] text-[#899087]">
            Latest check: {latestVerified}
          </p>
        </div>
        </div>
      </section>

      <ReportTrendPanel />

      <section aria-label="Readiness summary">
        <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
          <div>
            <p className="text-[10px] font-bold uppercase tracking-[0.16em] text-[#7a8278]">
              Readiness register
            </p>
            <p className="mt-1 text-[12px] text-[#737a72]">
              {checkedCount} of {machines.length} workstations have recorded results
            </p>
          </div>
          <p className="text-[11px] font-semibold tabular-nums text-[#4a594d]">
            {readyPercentage}% ready
          </p>
        </div>

        <div className="grid grid-cols-2 border-l border-t border-[#d7d9d0] sm:grid-cols-3 xl:grid-cols-6">
          {statusItems.map((item) => (
            <div
              key={item.label}
              className="min-h-[112px] border-b border-r border-[#d7d9d0] bg-[#faf9f5] px-4 py-4 sm:px-5"
            >
              <div className="flex items-center gap-2">
                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${item.marker}`} />
                <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-[#69736a]">
                  {item.label}
                </span>
              </div>
              <p className={`mt-3 text-[30px] font-semibold leading-none tracking-[-0.04em] tabular-nums ${item.valueClass}`}>
                {item.value.toString().padStart(2, '0')}
              </p>
              <p className="mt-2 text-[10px] text-[#8b9189]">
                {item.note}
              </p>
            </div>
          ))}
        </div>
      </section>

      <div className="grid gap-9 xl:grid-cols-[minmax(0,1.65fr)_minmax(280px,0.78fr)]">
        <section className="min-w-0">
          <div className="mb-4 flex flex-wrap items-end justify-between gap-3 border-b border-[#d7d9d0] pb-3">
            <div>
              <p className="text-[10px] font-bold uppercase tracking-[0.16em] text-[#7a8278]">
                Inventory / 01
              </p>
              <h2 className="mt-1 text-[19px] font-semibold tracking-[-0.025em] text-[#202923]">
                Workstation register
              </h2>
              <p className="mt-1 text-[11px] text-[#7c847c]">
                Select a workstation to inspect checks and historical comparisons.
              </p>
            </div>
            <span className="font-mono text-[11px] text-[#737a72]">
              {machines.length.toString().padStart(2, '0')} MACHINES
            </span>
          </div>

          {machines.length > 0 ? (
            <MachineTable
              machines={recentMachines}
              onSelect={onSelectMachine}
              compact
            />
          ) : (
            <div className="border-b border-[#d7d9d0] py-12 text-center">
              <Monitor size={22} className="mx-auto text-[#8b9589]" />
              <p className="mt-3 text-[13px] font-semibold text-[#39453d]">
                No workstations registered
              </p>
              <p className="mt-1 text-[11px] text-[#899087]">
                Connected laboratory computers will appear here.
              </p>
            </div>
          )}

          <div className="mt-7 border-t border-[#d7d9d0] pt-4">
            <div className="flex flex-wrap items-end justify-between gap-2">
              <div>
                <p className="text-[10px] font-bold uppercase tracking-[0.16em] text-[#7a8278]">
                  Coverage / 02
                </p>
                <h2 className="mt-1 text-[16px] font-semibold text-[#202923]">
                  Laboratory allocation
                </h2>
              </div>
              <span className="font-mono text-[10px] text-[#7c847c]">
                {labs.length.toString().padStart(2, '0')} LABS
              </span>
            </div>

            {labs.length > 0 ? (
              <div className="mt-2">
                {labs.map((lab) => {
                  const summary = labSummaries.find(
                    (item) => item.lab_id === lab.lab_id,
                  )
                  const total = summary?.total_machines ?? 0
                  const ready = summary?.ready ?? 0
                  const percentage = total > 0
                    ? Math.round((ready / total) * 100)
                    : 0
                  const needsReview = (summary?.needs_attention ?? 0)
                    + (summary?.blocked ?? 0)
                    + (summary?.unknown ?? 0)
                    + (summary?.not_yet_checked ?? 0)

                  return (
                    <div
                      key={lab.lab_id}
                      className="grid grid-cols-[minmax(0,1fr)_auto] gap-4 border-b border-[#e0e1da] py-4"
                    >
                      <div className="min-w-0">
                        <p className="truncate text-[13px] font-semibold text-[#29362f]">
                          {lab.name}
                        </p>
                        <p className="mt-1 text-[10px] text-[#838b82]">
                          {total} assigned · {needsReview} require review
                        </p>
                        <div className="mt-3 h-[4px] w-full bg-[#e5e6de]">
                          <div
                            className="h-full bg-[#47765b]"
                            style={{ width: `${percentage}%` }}
                          />
                        </div>
                      </div>
                      <div className="text-right">
                        <p className="text-[16px] font-semibold tabular-nums text-[#2b5941]">
                          {ready}/{total}
                        </p>
                        <p className="mt-1 text-[9px] uppercase tracking-[0.08em] text-[#899087]">
                          Ready
                        </p>
                      </div>
                    </div>
                  )
                })}
              </div>
            ) : (
              <p className="border-b border-[#e0e1da] py-6 text-[12px] text-[#838b82]">
                No laboratories have been registered.
              </p>
            )}
          </div>
        </section>

        <aside className="space-y-8">
          <section className="border-t-2 border-[#344f3e] pt-3">
            <p className="text-[10px] font-bold uppercase tracking-[0.16em] text-[#7a8278]">
              Central records / 03
            </p>
            <h2 className="mt-1 text-[17px] font-semibold tracking-[-0.02em] text-[#202923]">
              Diagnostic archive
            </h2>

            <dl className="mt-4">
              <div className="flex items-center justify-between border-b border-[#dfe0d8] py-3">
                <dt className="text-[11px] text-[#727b72]">
                  Published profiles
                </dt>
                <dd className="text-[15px] font-semibold tabular-nums text-[#29362f]">
                  {overview?.profiles ?? 0}
                </dd>
              </div>
              <div className="flex items-center justify-between border-b border-[#dfe0d8] py-3">
                <dt className="text-[11px] text-[#727b72]">
                  Reports stored
                </dt>
                <dd className="text-[15px] font-semibold tabular-nums text-[#29362f]">
                  {overview?.check_runs ?? 0}
                </dd>
              </div>
              <div className="flex items-center justify-between border-b border-[#dfe0d8] py-3">
                <dt className="text-[11px] text-[#727b72]">
                  Verified machines
                </dt>
                <dd className="text-[15px] font-semibold tabular-nums text-[#29362f]">
                  {checkedCount}
                </dd>
              </div>
            </dl>
          </section>

          <section className="border-t-2 border-[#b47b34] pt-3">
            <p className="text-[10px] font-bold uppercase tracking-[0.16em] text-[#7a8278]">
              Follow-up / 04
            </p>
            <h2 className="mt-1 text-[17px] font-semibold tracking-[-0.02em] text-[#202923]">
              Attention required
            </h2>

            {counts.attention + counts.blocked + counts.unknown + counts.notChecked + counts.unassigned > 0 ? (
              <div className="mt-4 space-y-3">
                {counts.blocked > 0 && (
                  <div className="flex items-start gap-3">
                    <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-[#b34b42]" />
                    <p className="text-[11px] leading-5 text-[#606960]">
                      <strong className="font-semibold text-[#a13f38]">{counts.blocked}</strong>
                      {' '}workstations are blocked by required checks.
                    </p>
                  </div>
                )}
                {counts.attention > 0 && (
                  <div className="flex items-start gap-3">
                    <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-[#b47b34]" />
                    <p className="text-[11px] leading-5 text-[#606960]">
                      <strong className="font-semibold text-[#946126]">{counts.attention}</strong>
                      {' '}workstations need attention.
                    </p>
                  </div>
                )}
                {counts.unknown + counts.notChecked > 0 && (
                  <div className="flex items-start gap-3">
                    <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-[#77828a]" />
                    <p className="text-[11px] leading-5 text-[#606960]">
                      <strong className="font-semibold text-[#53616a]">
                        {counts.unknown + counts.notChecked}
                      </strong>
                      {' '}workstations lack conclusive verification.
                    </p>
                  </div>
                )}
                {counts.unassigned > 0 && (
                  <div className="flex items-start gap-3">
                    <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-[#647f80]" />
                    <p className="text-[11px] leading-5 text-[#606960]">
                      <strong className="font-semibold text-[#496767]">{counts.unassigned}</strong>
                      {' '}workstations are not assigned to a laboratory.
                    </p>
                  </div>
                )}
              </div>
            ) : (
              <p className="mt-3 text-[12px] leading-6 text-[#68766b]">
                No outstanding readiness issues are recorded in the current snapshot.
              </p>
            )}
          </section>
        </aside>
      </div>
    </div>
  )
}

function ReportTrendPanel() {
  const [points, setPoints] = useState<ReportTrendPoint[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      const to = Math.floor(Date.now() / 1000)
      void api<ReportTrendPoint[]>(`/api/v1/reports/trends?from_unix_seconds=${to - 29 * 86400}&to_unix_seconds=${to}`, controller.signal)
        .then(setPoints)
        .catch((cause: unknown) => {
          if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Could not load report trends.')
        })
    }, 0)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [])

  return (
    <section className="rounded-xl border border-[#d7d9d0] bg-[#faf9f5] p-4 sm:p-5" aria-labelledby="report-trend-title">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h2 id="report-trend-title" className="text-sm font-semibold text-[#202923]">Diagnostic outcomes over 30 days</h2>
          <p className="mt-1 text-xs text-[#68716a]">Daily report counts by recorded readiness. Counts are reports, not unique machines.</p>
        </div>
        {points && <p className="text-xs text-slate-500">{points.reduce((sum, point) => sum + point.total_reports, 0)} reports</p>}
      </div>
      {error && <p role="alert" className="mt-3 rounded-lg bg-rose-50 p-3 text-xs text-rose-700">{error}</p>}
      {points === null && !error && <p className="mt-4 text-sm text-slate-500">Loading report history…</p>}
      {points?.length === 0 && <p className="mt-4 text-sm text-slate-500">No reports were recorded in this period.</p>}
      {points && points.length > 0 && <div className="mt-4 space-y-2">
        {points.map((point) => <div key={point.utc_day} className="grid grid-cols-[6.5rem_1fr_5rem] items-center gap-3 text-xs">
          <span className="text-slate-600">{point.utc_day}</span>
          <div className="flex h-3 overflow-hidden rounded bg-slate-200" role="img" aria-label={`${point.utc_day}: ${point.ready} ready, ${point.needs_attention} needs attention, ${point.blocked} blocked, ${point.unknown} unknown reports`}>
            {point.ready > 0 && <span className="bg-emerald-500" style={{ width: `${(point.ready / point.total_reports) * 100}%` }} />}
            {point.needs_attention > 0 && <span className="bg-amber-500" style={{ width: `${(point.needs_attention / point.total_reports) * 100}%` }} />}
            {point.blocked > 0 && <span className="bg-rose-500" style={{ width: `${(point.blocked / point.total_reports) * 100}%` }} />}
            {point.unknown > 0 && <span className="bg-slate-500" style={{ width: `${(point.unknown / point.total_reports) * 100}%` }} />}
          </div>
          <span className="text-right tabular-nums text-slate-500">{point.total_reports} reports</span>
        </div>)}
        <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-slate-200 pt-3 text-[11px] text-slate-600">
          <span><span className="text-emerald-600">●</span> Ready</span><span><span className="text-amber-600">●</span> Needs attention</span><span><span className="text-rose-600">●</span> Blocked</span><span><span className="text-slate-600">●</span> Unknown</span>
        </div>
      </div>}
    </section>
  )
}


// ==================================================

function LaboratoriesPage({
  labs,
  summaries,
  profiles,
  onAssignProfile,
  onQueueLabScan,
  onCreated,
  onRename,
  onArchive,
}: {
  labs: Lab[]
  summaries: LabReadiness[]
  profiles: Profile[]
  onAssignProfile: (labId: string, profile: Profile) => Promise<void>
  onQueueLabScan: (labId: string, profile: Profile) => Promise<void>
  onCreated: () => void
  onRename: (labId: string, name: string) => Promise<void>
  onArchive: (labId: string) => Promise<void>
}) {
  const [name, setName] = useState('')
  const [formError, setFormError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [selectedScanProfiles, setSelectedScanProfiles] = useState<Record<string, string>>({})
  const [scanNotices, setScanNotices] = useState<Record<string, string>>({})
  const [editingLabId, setEditingLabId] = useState<string | null>(null)
  const [editingName, setEditingName] = useState('')
  const [lifecycleBusy, setLifecycleBusy] = useState(false)

  async function createLab(event: React.FormEvent) {
    event.preventDefault()
    setSaving(true)
    setFormError(null)
    try {
      await mutateApi('/api/v1/labs', 'POST', { name })
      setName('')
      onCreated()
    } catch (cause) {
      setFormError(cause instanceof Error ? cause.message : 'Could not create laboratory.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <div>
      <SectionHeading
        eyebrow="Infrastructure"
        title="Laboratories"
        description="Readiness summaries for registered computer laboratories."
      />

      <form onSubmit={createLab} className="mb-5 flex flex-col gap-2 rounded-xl border border-slate-200 bg-white p-4 sm:flex-row">
        <label className="sr-only" htmlFor="new-lab-name">Laboratory name</label>
        <input id="new-lab-name" required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} placeholder="New laboratory name" className="h-10 flex-1 rounded-lg border border-slate-200 px-3 text-sm" />
        <button disabled={saving} className="rounded-lg bg-[#243b31] px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">{saving ? 'Creating…' : 'Create laboratory'}</button>
        {formError && <p role="alert" className="w-full text-sm text-rose-700">{formError}</p>}
      </form>

      {labs.length === 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white">
          <EmptyState
            icon={Building2}
            title="No laboratories found"
            description="Create a laboratory through the central server API before assigning workstations."
          />
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          {labs.map((lab) => {
            const summary = summaries.find((s) => s.lab_id === lab.lab_id)
            const total = summary?.total_machines ?? 0

            return (
              <section key={lab.lab_id} className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm shadow-slate-200/40">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
                      <Building2 size={21} />
                    </div>
                    <div>
                      {editingLabId === lab.lab_id ? <form className="flex gap-2" onSubmit={(event) => {
                        event.preventDefault()
                        setLifecycleBusy(true)
                        void onRename(lab.lab_id, editingName).then(() => setEditingLabId(null)).catch((cause: unknown) => setFormError(cause instanceof Error ? cause.message : 'Could not rename laboratory.')).finally(() => setLifecycleBusy(false))
                      }}>
                        <label className="sr-only" htmlFor={`rename-lab-${lab.lab_id}`}>Laboratory name</label>
                        <input id={`rename-lab-${lab.lab_id}`} required maxLength={100} value={editingName} onChange={(event) => setEditingName(event.target.value)} className="h-8 rounded border border-slate-300 px-2 text-sm" />
                        <button disabled={lifecycleBusy} className="text-xs font-semibold text-emerald-700">Save</button>
                        <button type="button" onClick={() => setEditingLabId(null)} className="text-xs text-slate-500">Cancel</button>
                      </form> : <h2 className="font-semibold text-slate-900">{lab.name}</h2>}
                      <p className="mt-0.5 text-xs text-slate-500">
                        Registered {formatDate(lab.created_at_unix_seconds)}
                      </p>
                    </div>
                  </div>
                  <span className="rounded-lg bg-slate-100 px-2.5 py-1 text-xs font-semibold text-slate-600">
                    {total} machines
                  </span>
                </div>

                <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-3">
                  <div className="rounded-lg bg-emerald-50 p-3">
                    <p className="text-xs text-emerald-700">Ready</p>
                    <p className="mt-1 text-2xl font-bold text-emerald-800">{summary?.ready ?? 0}</p>
                  </div>
                  <div className="rounded-lg bg-amber-50 p-3">
                    <p className="text-xs text-amber-700">Attention</p>
                    <p className="mt-1 text-2xl font-bold text-amber-800">{summary?.needs_attention ?? 0}</p>
                  </div>
                  <div className="rounded-lg bg-rose-50 p-3">
                    <p className="text-xs text-rose-700">Blocked</p>
                    <p className="mt-1 text-2xl font-bold text-rose-800">{summary?.blocked ?? 0}</p>
                  </div>
                </div>

                <div className="mt-4 flex flex-wrap gap-x-4 gap-y-2 border-t border-slate-100 pt-3 text-xs text-slate-500">
                  <span>{summary?.unknown ?? 0} unknown</span>
                  <span>{summary?.not_yet_checked ?? 0} not checked</span>
                  <span>{summary?.offline ?? 0} offline</span>
                  <span>{summary?.stale ?? 0} stale contact</span>
                  <span>{summary?.stale_diagnostics ?? 0} stale diagnostics</span>
                </div>

                {profiles.length > 0 && <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-3">
                  <label htmlFor={`assign-${lab.lab_id}`} className="text-xs font-medium text-slate-600">Assign diagnostic profile</label>
                  <select id={`assign-${lab.lab_id}`} disabled={lab.archived_at_unix_seconds !== null} defaultValue="" className="h-9 rounded-md border border-slate-200 px-2 text-xs disabled:bg-slate-100" onChange={(event) => { const profile = profiles.find((candidate) => `${candidate.profile_id}:${candidate.version}` === event.target.value); if (profile) void onAssignProfile(lab.lab_id, profile) }}>
                    <option value="">Select profile…</option>{profiles.map((profile) => <option key={`${profile.profile_id}:${profile.version}`} value={`${profile.profile_id}:${profile.version}`}>{profile.name} v{profile.version}</option>)}
                  </select>
                  <label htmlFor={`scan-lab-${lab.lab_id}`} className="ml-3 text-xs font-medium text-slate-600">Queue lab scan</label>
                  <select id={`scan-lab-${lab.lab_id}`} disabled={lab.archived_at_unix_seconds !== null} value={selectedScanProfiles[lab.lab_id] ?? ''} className="h-9 rounded-md border border-slate-200 px-2 text-xs disabled:bg-slate-100" onChange={(event) => setSelectedScanProfiles((current) => ({ ...current, [lab.lab_id]: event.target.value }))}>
                    <option value="">Select profile…</option>{profiles.map((profile) => <option key={`${profile.profile_id}:${profile.version}`} value={`${profile.profile_id}:${profile.version}`}>{profile.name} v{profile.version}</option>)}
                  </select>
                  <button disabled={lab.archived_at_unix_seconds !== null || !selectedScanProfiles[lab.lab_id]} className="rounded-md border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 disabled:opacity-40" onClick={() => {
                    const selected = profiles.find((profile) => `${profile.profile_id}:${profile.version}` === selectedScanProfiles[lab.lab_id])
                    if (selected) void onQueueLabScan(lab.lab_id, selected).then(() => setScanNotices((current) => ({ ...current, [lab.lab_id]: 'Scan jobs queued for this laboratory.' }))).catch((cause: unknown) => setScanNotices((current) => ({ ...current, [lab.lab_id]: cause instanceof Error ? cause.message : 'Could not queue laboratory scans.' })))
                  }}>Queue scans</button>
                  {scanNotices[lab.lab_id] && <span role="status" className="text-xs text-slate-500">{scanNotices[lab.lab_id]}</span>}
                </div>}

                <p className="mt-3 break-all text-[10px] text-slate-400">
                  ID: {lab.lab_id}
                </p>
                <div className="mt-3 flex gap-3 border-t border-slate-100 pt-3">
                  {lab.archived_at_unix_seconds === null ? <>
                    <button type="button" onClick={() => { setEditingLabId(lab.lab_id); setEditingName(lab.name); setFormError(null) }} className="text-xs font-semibold text-slate-600 hover:text-slate-900">Rename</button>
                    <button type="button" disabled={lifecycleBusy} onClick={() => {
                      if (!window.confirm(`Archive ${lab.name}? New enrollments and scans will stop; existing machines and reports remain.`)) return
                      setLifecycleBusy(true)
                      void onArchive(lab.lab_id).catch((cause: unknown) => setFormError(cause instanceof Error ? cause.message : 'Could not archive laboratory.')).finally(() => setLifecycleBusy(false))
                    }} className="text-xs font-semibold text-rose-700 disabled:opacity-50">Archive laboratory</button>
                  </> : <span className="text-xs font-semibold text-slate-600">Archived</span>}
                </div>
              </section>
            )
          })}
        </div>
      )}
    </div>
  )
}

function EnrollmentPage({ labs, onChanged }: { labs: Lab[]; onChanged: () => void }) {
  const [codes, setCodes] = useState<EnrollmentCode[]>([])
  const [pending, setPending] = useState<PendingEnrollment[]>([])
  const [expires, setExpires] = useState(1800)
  const [oneTimeCode, setOneTimeCode] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [selectedLabs, setSelectedLabs] = useState<Record<string, string>>({})

  const refresh = useCallback(async () => {
    try {
      const [nextCodes, nextPending] = await Promise.all([
        api<EnrollmentCode[]>('/api/v1/enrollment-codes'),
        api<PendingEnrollment[]>('/api/v1/enrollments/pending'),
      ])
      setCodes(nextCodes)
      setPending(nextPending)
      setError(null)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to load enrollment requests.')
    }
  }, [])

  useEffect(() => {
    const timer = window.setTimeout(() => { void refresh() }, 0)
    return () => window.clearTimeout(timer)
  }, [refresh])

  async function createCode(event: React.FormEvent) {
    event.preventDefault()
    setError(null)
    try {
      const created = await mutateApi<{ code: string }>('/api/v1/enrollment-codes', 'POST', { expires_in_seconds: expires })
      setOneTimeCode(created.code)
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not create enrollment code.')
    }
  }

  async function decide(item: PendingEnrollment, decision: 'approve' | 'reject', labId?: string) {
    if (decision === 'reject' && !window.confirm(`Reject enrollment for ${item.hostname}?`)) return
    if (decision === 'approve' && !labId) {
      setError('Choose a laboratory before approving this workstation.')
      return
    }
    setBusyId(item.pending_machine_id)
    setError(null)
    try {
      await mutateApi(`/api/v1/enrollments/pending/${encodeURIComponent(item.pending_machine_id)}/${decision}`, 'POST', decision === 'approve' ? { assigned_lab_id: labId } : undefined)
      await refresh()
      onChanged()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : `Could not ${decision} enrollment.`)
    } finally {
      setBusyId(null)
    }
  }

  async function revoke(codeId: string) {
    if (!window.confirm('Revoke this unused enrollment code?')) return
    try {
      await mutateApi(`/api/v1/enrollment-codes/${encodeURIComponent(codeId)}`, 'DELETE')
      await refresh()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not revoke enrollment code.')
    }
  }

  return (
    <div className="space-y-7">
      <SectionHeading eyebrow="Secure onboarding" title="Agent enrollment" description="Pairing codes are shown once. Workstations remain pending until an administrator assigns a lab and approves them." />
      {error && <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">{error}</p>}
      <section className="rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="font-semibold text-slate-900">Create one-time pairing code</h2>
        <form onSubmit={createCode} className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-end">
          <label className="text-xs font-medium text-slate-600">Expires in
            <select value={expires} onChange={(event) => setExpires(Number(event.target.value))} className="mt-1 block h-10 rounded-lg border border-slate-200 px-3 text-sm">
              <option value={900}>15 minutes</option><option value={1800}>30 minutes</option><option value={3600}>1 hour</option><option value={86400}>24 hours</option>
            </select>
          </label>
          <button className="h-10 rounded-lg bg-[#243b31] px-4 text-sm font-semibold text-white">Generate pairing code</button>
        </form>
        {oneTimeCode && <div className="mt-4 rounded-lg border border-amber-300 bg-amber-50 p-4" role="status">
          <p className="text-sm font-semibold text-amber-950">Copy this code now. It will not be shown again.</p>
          <code className="mt-2 block break-all text-lg tracking-wider text-amber-950">{oneTimeCode}</code>
          <button onClick={() => void navigator.clipboard?.writeText(oneTimeCode)} className="mt-3 rounded-md border border-amber-500 px-3 py-1.5 text-xs font-semibold text-amber-900">Copy code</button>
          <button onClick={() => setOneTimeCode(null)} className="ml-2 rounded-md border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700">Dismiss</button>
        </div>}
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="font-semibold text-slate-900">Pending workstation requests</h2>
        {pending.length === 0 ? <p className="py-8 text-center text-sm text-slate-500">No workstations are waiting for approval.</p> : <div className="mt-4 divide-y divide-slate-100">
          {pending.map((item) => <div key={item.pending_machine_id} className="flex flex-col gap-3 py-4 lg:flex-row lg:items-center lg:justify-between">
            <div><p className="font-semibold text-slate-900">{item.hostname}</p><p className="mt-1 text-xs text-slate-500">{item.operating_system} · {item.architecture} · {item.logical_cpu_count} CPUs · {formatBytes(item.total_memory_bytes)}</p><p className="mt-1 text-xs text-slate-500">Requested {formatDate(item.requested_at_unix_seconds)} · {item.status}</p></div>
            {item.status === 'pending' && <div className="flex flex-wrap items-center gap-2">
              <label className="sr-only" htmlFor={`lab-${item.pending_machine_id}`}>Assign laboratory</label>
              <select id={`lab-${item.pending_machine_id}`} value={selectedLabs[item.pending_machine_id] ?? ''} className="h-9 rounded-md border border-slate-200 px-2 text-sm" onChange={(event) => setSelectedLabs((current) => ({ ...current, [item.pending_machine_id]: event.target.value }))}><option value="">Choose laboratory</option>{labs.map((lab) => <option key={lab.lab_id} value={lab.lab_id}>{lab.name}</option>)}</select>
              <button disabled={busyId === item.pending_machine_id} onClick={() => void decide(item, 'approve', selectedLabs[item.pending_machine_id])} className="rounded-md bg-emerald-700 px-3 py-2 text-xs font-semibold text-white disabled:opacity-50">Approve</button>
              <button disabled={busyId === item.pending_machine_id} onClick={() => void decide(item, 'reject')} className="rounded-md border border-rose-300 px-3 py-2 text-xs font-semibold text-rose-700 disabled:opacity-50">Reject</button>
            </div>}
          </div>)}
        </div>}
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="font-semibold text-slate-900">Pairing code history</h2>
        {codes.length === 0 ? <p className="py-6 text-sm text-slate-500">No pairing codes have been created.</p> : <div className="mt-3 divide-y divide-slate-100">{codes.map((code) => <div key={code.code_id} className="flex items-center justify-between gap-3 py-3 text-xs"><span><span className="font-mono text-slate-600">{code.code_id}</span><span className="ml-3 text-slate-500">Expires {formatDate(code.expires_at_unix_seconds)}</span><span className="ml-2 text-slate-500">{code.consumed_at_unix_seconds ? 'Consumed' : code.revoked_at_unix_seconds ? 'Revoked' : 'Unused'}</span></span>{!code.consumed_at_unix_seconds && !code.revoked_at_unix_seconds && <button onClick={() => void revoke(code.code_id)} className="font-semibold text-rose-700">Revoke</button>}</div>)}</div>}
      </section>
    </div>
  )
}

// ==================================================
// MACHINES PAGE
// ==================================================

function MachinesPage({
  machines,
  profiles,
  onSelectMachine,
  onQueueScan,
}: {
  machines: MachineRow[]
  profiles: Profile[]
  onSelectMachine: (id: string) => void
  onQueueScan: (machineId: string, profile: Profile) => Promise<void>
}) {
  return (
    <div>
      <SectionHeading
        eyebrow="Workstation inventory"
        title="Machines"
        description="Registered computers and their latest recorded readiness."
      />

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white p-4 shadow-sm shadow-slate-200/40 sm:p-5">
        <div className="mb-4 flex items-center justify-between gap-3">
          <p className="text-sm font-semibold text-slate-800">
            Registered workstations
          </p>
          <span className="rounded-lg bg-slate-100 px-2.5 py-1.5 text-xs font-semibold text-slate-600">
            {machines.length} total
          </span>
        </div>
        <MachineTable
          machines={machines}
          onSelect={onSelectMachine}
          profiles={profiles}
          onQueueScan={onQueueScan}
        />
      </section>
    </div>
  )
}

// ==================================================
// PROFILES PAGE
// ==================================================

function ProfilesPage({ profiles, onCreated }: { profiles: Profile[]; onCreated: () => void }) {
  const [id, setId] = useState('')
  const [name, setName] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [versionDraft, setVersionDraft] = useState<ProfileDefinition | null>(null)
  const [versionText, setVersionText] = useState('')
  const [versionError, setVersionError] = useState<string | null>(null)
  const [versionSaving, setVersionSaving] = useState(false)

  async function createProfile(event: React.FormEvent) {
    event.preventDefault()
    setSaving(true)
    setError(null)
    try {
      await mutateApi('/api/v1/profiles', 'POST', {
        id,
        name,
        version: 1,
        checks: [{ id: 'python_available', name: 'Python available', required: true, type: 'python_available' }],
      })
      setId('')
      setName('')
      onCreated()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not create profile.')
    } finally {
      setSaving(false)
    }
  }

  async function startVersion(profile: Profile) {
    setVersionError(null)
    try {
      const definition = await api<ProfileDefinition>(`/api/v1/profiles/${encodeURIComponent(profile.profile_id)}/${profile.version}`)
      const next = { ...definition, version: profile.version + 1 }
      setVersionDraft(next)
      setVersionText(JSON.stringify(next, null, 2))
    } catch (cause) {
      setVersionError(cause instanceof Error ? cause.message : 'Could not load the profile definition.')
    }
  }

  async function saveVersion(event: React.FormEvent) {
    event.preventDefault()
    if (!versionDraft) return
    setVersionSaving(true)
    setVersionError(null)
    try {
      const parsed: unknown = JSON.parse(versionText)
      if (!parsed || typeof parsed !== 'object' || !('id' in parsed) || !('version' in parsed) || !('checks' in parsed)) {
        throw new Error('Profile JSON must include id, version, name, and checks.')
      }
      await mutateApi(`/api/v1/profiles/${encodeURIComponent(versionDraft.id)}/versions`, 'POST', parsed)
      setVersionDraft(null)
      setVersionText('')
      onCreated()
    } catch (cause) {
      setVersionError(cause instanceof Error ? cause.message : 'Could not save the profile version.')
    } finally {
      setVersionSaving(false)
    }
  }

  return (
    <div>
      <SectionHeading
        eyebrow="Diagnostic configuration"
        title="Readiness profiles"
        description="Registered definitions used to evaluate workstation requirements."
      />

      <form onSubmit={createProfile} className="mb-5 grid gap-2 rounded-xl border border-slate-200 bg-white p-4 sm:grid-cols-[1fr_1fr_auto]">
        <label className="sr-only" htmlFor="profile-id">Profile ID</label>
        <input id="profile-id" required maxLength={64} value={id} onChange={(event) => setId(event.target.value)} placeholder="Profile ID" className="h-10 rounded-lg border border-slate-200 px-3 text-sm" />
        <label className="sr-only" htmlFor="profile-name">Profile name</label>
        <input id="profile-name" required maxLength={120} value={name} onChange={(event) => setName(event.target.value)} placeholder="Profile name" className="h-10 rounded-lg border border-slate-200 px-3 text-sm" />
        <button disabled={saving} className="rounded-lg bg-[#243b31] px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">{saving ? 'Creating…' : 'Create Python profile'}</button>
        {error && <p role="alert" className="text-sm text-rose-700 sm:col-span-3">{error}</p>}
        <p className="text-xs text-slate-500 sm:col-span-3">Creates an immutable version 1 profile with one supported typed Python availability check.</p>
      </form>

      {versionDraft && <form onSubmit={saveVersion} className="mb-5 rounded-xl border border-indigo-200 bg-indigo-50/50 p-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Edit {versionDraft.name} as version {versionDraft.version}</h2>
            <p className="mt-1 text-xs text-slate-600">Versions are immutable. Edit the typed JSON definition; Central validates check IDs, thresholds, and supported parameters before saving.</p>
          </div>
          <button type="button" onClick={() => setVersionDraft(null)} className="text-xs font-semibold text-slate-600">Close</button>
        </div>
        <label className="sr-only" htmlFor="profile-version-json">Profile JSON definition</label>
        <textarea id="profile-version-json" required rows={15} spellCheck={false} value={versionText} onChange={(event) => setVersionText(event.target.value)} className="mt-3 w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs leading-5" />
        {versionError && <p role="alert" className="mt-2 text-sm text-rose-700">{versionError}</p>}
        <button disabled={versionSaving} className="mt-3 rounded-lg bg-[#243b31] px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">{versionSaving ? 'Saving…' : `Publish version ${versionDraft.version}`}</button>
      </form>}

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm shadow-slate-200/40">
        {profiles.length === 0 ? (
          <EmptyState
            icon={Layers3}
            title="No profiles registered"
            description="Register a readiness profile through the central API."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] text-left">
              <thead>
                <tr className="border-b border-slate-100 text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="px-5 py-3 font-semibold">Profile</th>
                  <th className="px-5 py-3 font-semibold">Profile ID</th>
                  <th className="px-5 py-3 font-semibold">Version</th>
                  <th className="px-5 py-3 font-semibold">Registered</th>
                  <th className="px-5 py-3 font-semibold">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {profiles.map((profile) => (
                  <tr key={`${profile.profile_id}-${profile.version}`} className="hover:bg-slate-50">
                    <td className="px-5 py-4">
                      <div className="flex items-center gap-3">
                        <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-violet-50 text-violet-600">
                          <Layers3 size={18} />
                        </span>
                        <span className="text-sm font-semibold text-slate-800">{profile.name}</span>
                      </div>
                    </td>
                    <td className="px-5 py-4 font-mono text-xs text-slate-500">{profile.profile_id}</td>
                    <td className="px-5 py-4">
                      <span className="rounded-md bg-indigo-50 px-2 py-1 text-xs font-semibold text-indigo-700">
                        v{profile.version}
                      </span>
                    </td>
                    <td className="px-5 py-4 text-xs text-slate-500">
                      {formatDate(profile.created_at_unix_seconds)}
                    </td>
                    <td className="px-5 py-4">
                      {!profiles.some((candidate) => candidate.profile_id === profile.profile_id && candidate.version > profile.version) && <button type="button" onClick={() => void startVersion(profile)} className="text-xs font-semibold text-indigo-700 hover:text-indigo-900">Edit as new version</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="mt-4 flex items-start gap-3 rounded-xl border border-indigo-100 bg-indigo-50/70 p-4">
        <ShieldCheck className="mt-0.5 shrink-0 text-indigo-600" size={19} />
        <div>
          <p className="text-sm font-semibold text-indigo-900">Profile integrity</p>
          <p className="mt-1 text-xs leading-5 text-indigo-800/80">
            Reports are validated against the exact registered profile ID and version before they are stored.
          </p>
        </div>
      </div>
    </div>
  )
}

// ==================================================
// MACHINE DETAILS DRAWER
// ==================================================

// ==================================================
// HISTORICAL REPORT COMPARISON
// ==================================================

type ComparisonState =
  | {
      key: string
      kind: 'loaded'
      current: RunDetail
      previous: RunDetail
    }
  | {
      key: string
      kind: 'error'
      error: string
    }

function RunComparison({ runs }: { runs: RunSummary[] }) {
  const latestId = runs[0]?.run_id
  const previousId = runs[1]?.run_id

  const comparisonKey =
    latestId && previousId ? `${latestId}:${previousId}` : null

  const [state, setState] = useState<ComparisonState | null>(null)

  useEffect(() => {
    if (!latestId || !previousId || !comparisonKey) return

    const requestKey = comparisonKey

    const controller = new AbortController()

    async function loadComparison() {
      try {
        const [current, previous] = await Promise.all([
          api<RunDetail>(
            `/api/v1/runs/${encodeURIComponent(latestId)}`,
            controller.signal,
          ),
          api<RunDetail>(
            `/api/v1/runs/${encodeURIComponent(previousId)}`,
            controller.signal,
          ),
        ])

        if (!controller.signal.aborted) {
          setState({
            key: requestKey,
            kind: 'loaded',
            current,
            previous,
          })
        }
      } catch (cause) {
        if (!controller.signal.aborted) {
          setState({
            key: requestKey,
            kind: 'error',
            error: cause instanceof Error
              ? cause.message
              : 'Could not compare diagnostic reports.',
          })
        }
      }
    }

    void loadComparison()

    return () => controller.abort()
  }, [latestId, previousId, comparisonKey])

  if (!comparisonKey) {
    return (
      <section className="mt-5 rounded-xl border border-dashed border-slate-300 bg-slate-50 p-4">
        <div className="flex items-start gap-3">
          <History className="mt-0.5 text-slate-400" size={19} />
          <div>
            <p className="text-sm font-semibold text-slate-700">
              Historical comparison
            </p>
            <p className="mt-1 text-xs leading-5 text-slate-500">
              A second diagnostic report is required before BENCHCHECK can compare changes.
            </p>
          </div>
        </div>
      </section>
    )
  }

  const activeState =
    state?.key === comparisonKey ? state : null

  if (!activeState) {
    return (
      <section className="mt-5 rounded-xl border border-slate-200 bg-white p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-700">
          <RefreshCw className="animate-spin text-indigo-600" size={17} />
          Comparing the two latest reports...
        </div>
      </section>
    )
  }

  if (activeState.kind === 'error') {
    return (
      <section className="mt-5 rounded-xl border border-rose-200 bg-rose-50 p-4">
        <p className="text-sm font-semibold text-rose-800">
          Historical comparison unavailable
        </p>
        <p className="mt-1 break-words text-xs text-rose-700">
          {activeState.error}
        </p>
      </section>
    )
  }

  const { current, previous } = activeState

  const previousById = new Map(
    previous.results.map((item) => [item.check_id, item]),
  )

  const pairs = current.results.flatMap((item) => {
    const old = previousById.get(item.check_id)

    if (!old) return []

    return [{
      current: item,
      previous: old,
      statusChanged: item.status !== old.status,
      observedChanged: item.observed !== old.observed,
    }]
  })

  const changed = pairs.filter(
    (item) => item.statusChanged || item.observedChanged,
  )

  const statusChanges = pairs.filter((item) => item.statusChanged)
  const measurementChanges = pairs.filter((item) => item.observedChanged)
  const unchanged = pairs.length - changed.length

  const readinessChanged =
    current.run.readiness !== previous.run.readiness

  const checkSetsDiffer =
    pairs.length !== current.results.length ||
    pairs.length !== previous.results.length

  return (
    <section className="mt-6 overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm shadow-slate-200/30">
      <div className="border-b border-slate-100 px-4 py-4 sm:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <History size={19} className="text-indigo-600" />
            <div>
              <h3 className="font-semibold text-slate-900">
                Historical comparison
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Latest report versus previous report
              </p>
            </div>
          </div>
          <span className="rounded-lg bg-indigo-50 px-2.5 py-1.5 text-xs font-semibold text-indigo-700">
            {pairs.length} matching checks
          </span>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          {[previous, current].map((report, index) => (
            <div
              key={report.run.run_id}
              className={`rounded-lg border p-3 ${
                index === 0
                  ? 'border-slate-200'
                  : 'border-indigo-100 bg-indigo-50/40'
              }`}
            >
              <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                {index === 0 ? 'Previous run' : 'Latest run'}
              </p>
              <div className="mt-2">
                <StatusBadge status={report.run.readiness} />
              </div>
              <p className="mt-2 text-xs text-slate-600">
                {formatDate(report.run.generated_at_unix_seconds)}
              </p>
              <p className="mt-1 break-all font-mono text-[9px] text-slate-400">
                {report.run.run_id}
              </p>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-3 divide-x divide-slate-100 border-b border-slate-100">
        <div className="px-3 py-4 text-center">
          <p className="text-xl font-bold text-slate-900">
            {measurementChanges.length}
          </p>
          <p className="mt-1 text-[10px] text-slate-500 sm:text-xs">
            Changed readings
          </p>
        </div>
        <div className="px-3 py-4 text-center">
          <p className={`text-xl font-bold ${
            statusChanges.length > 0 ? 'text-amber-600' : 'text-emerald-600'
          }`}>
            {statusChanges.length}
          </p>
          <p className="mt-1 text-[10px] text-slate-500 sm:text-xs">
            Status changes
          </p>
        </div>
        <div className="px-3 py-4 text-center">
          <p className="text-xl font-bold text-slate-900">{unchanged}</p>
          <p className="mt-1 text-[10px] text-slate-500 sm:text-xs">
            Unchanged checks
          </p>
        </div>
      </div>

      <div className="p-4 sm:p-5">
        <div className={`mb-4 flex items-start gap-2 rounded-lg p-3 ${
          readinessChanged
            ? 'bg-amber-50 text-amber-800'
            : 'bg-emerald-50 text-emerald-800'
        }`}>
          {readinessChanged
            ? <AlertTriangle size={17} className="mt-0.5 shrink-0" />
            : <CheckCircle2 size={17} className="mt-0.5 shrink-0" />
          }
          <div>
            <p className="text-xs font-semibold">
              {readinessChanged
                ? `Readiness changed: ${previous.run.readiness} → ${current.run.readiness}`
                : `Overall readiness unchanged: ${current.run.readiness.toUpperCase()}`
              }
            </p>
            <p className="mt-1 text-[11px] leading-5 opacity-80">
              {statusChanges.length === 0
                ? 'No individual diagnostic status transitions were detected.'
                : `${statusChanges.length} diagnostic status transition(s) require review.`
              }
            </p>
          </div>
        </div>

        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-sm font-semibold text-slate-900">
            Changed diagnostic checks
          </h4>
          <span className="text-[10px] text-slate-400">
            Values shown exactly as reported by the agent
          </span>
        </div>

        {changed.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-5 text-center">
            <CheckCircle2 className="mx-auto text-emerald-600" size={23} />
            <p className="mt-2 text-sm font-semibold text-slate-800">
              No changes detected
            </p>
            <p className="mt-1 text-xs text-slate-500">
              All matching diagnostic statuses and observed values are unchanged.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {changed.map((item) => (
              <div
                key={item.current.check_id}
                className="rounded-lg border border-slate-200 p-3 sm:p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <p className="text-sm font-semibold text-slate-800">
                      {item.current.check_name}
                    </p>
                    <p className="mt-1 text-[10px] text-slate-400">
                      {item.current.required ? 'Required check' : 'Optional check'}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={item.previous.status} />
                    <ArrowRight size={13} className="text-slate-400" />
                    <StatusBadge status={item.current.status} />
                  </div>
                </div>

                {item.observedChanged && (
                  <div className="mt-3 grid gap-2 sm:grid-cols-2">
                    <div className="rounded-lg bg-slate-50 p-3">
                      <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
                        Previous observed
                      </p>
                      <p className="mt-1 break-words text-xs leading-5 text-slate-700">
                        {item.previous.observed || '—'}
                      </p>
                    </div>
                    <div className="rounded-lg bg-indigo-50/60 p-3">
                      <p className="text-[10px] font-bold uppercase tracking-wider text-indigo-500">
                        Current observed
                      </p>
                      <p className="mt-1 break-words text-xs leading-5 text-slate-800">
                        {item.current.observed || '—'}
                      </p>
                    </div>
                  </div>
                )}

                {item.statusChanged && (
                  <div className="mt-3 rounded-lg bg-amber-50 p-3 text-xs text-amber-800">
                    Diagnostic status changed from {item.previous.status} to {item.current.status}.
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {checkSetsDiffer && (
          <p className="mt-4 rounded-lg bg-amber-50 p-3 text-xs leading-5 text-amber-800">
            The reports contain different check sets. Only matching check IDs
            are compared; new or removed checks require separate review.
          </p>
        )}

        <p className="mt-4 text-[10px] leading-5 text-slate-400">
          A changed measurement is not automatically an improvement or regression.
          BENCHCHECK reports the evidence; profile requirements determine readiness.
        </p>
      </div>
    </section>
  )
}
function MachineDrawer({
  machine,
  latest,
  runs,
  loading,
  error,
  selectedRunId,
  runDetail,
  runLoading,
  runError,
  onClose,
  onSelectRun,
  onBackToRuns,
  onRevokeCredentials,
  onDecommission,
  onCancelScanJob,
}: {
  machine: MachineRow | undefined
  latest: MachineReadiness | null
  runs: RunSummary[]
  loading: boolean
  error: string | null
  selectedRunId: string | null
  runDetail: RunDetail | null
  runLoading: boolean
  runError: string | null
  onClose: () => void
  onSelectRun: (id: string) => void
  onBackToRuns: () => void
  onRevokeCredentials: (machineId: string) => Promise<void>
  onDecommission: (machineId: string) => Promise<void>
  onCancelScanJob: (jobId: string) => Promise<void>
}) {
  const [revokingCredentials, setRevokingCredentials] = useState(false)
  const [decommissioning, setDecommissioning] = useState(false)
  const [credentialNotice, setCredentialNotice] = useState<string | null>(null)
  const [jobs, setJobs] = useState<ScanJob[] | null>(null)
  const jobsLoading = jobs === null
  const [jobsError, setJobsError] = useState<string | null>(null)
  const [cancellingJobId, setCancellingJobId] = useState<string | null>(null)
  const machineId = machine?.machine_id
  const refreshJobs = useCallback(async (signal?: AbortSignal) => {
    if (!machineId) return
    try {
      const result = await api<ScanJob[]>(`/api/v1/machines/${encodeURIComponent(machineId)}/scan-jobs`, signal)
      setJobs(result)
      setJobsError(null)
    } catch (cause) {
      if (!signal?.aborted) setJobsError(cause instanceof Error ? cause.message : 'Could not load scan jobs.')
    }
  }, [machineId])
  useEffect(() => {
    if (!machineId) return
    const controller = new AbortController()
    const timer = window.setTimeout(() => { void refreshJobs(controller.signal) }, 0)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [machineId, refreshJobs])
  if (!machine) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <button
        className="absolute inset-0 bg-slate-950/40 backdrop-blur-[2px]"
        onClick={onClose}
        aria-label="Close workstation details"
      />

      <aside
        role="dialog"
        aria-modal="true"
        aria-label={`Details for ${machine.hostname}`}
        className="relative z-10 flex h-full w-full max-w-[600px] flex-col overflow-hidden bg-white shadow-2xl"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4">
          <div className="flex items-center gap-3">
            {selectedRunId && (
              <button
                onClick={onBackToRuns}
                className="rounded-lg p-2 text-slate-500 hover:bg-slate-100"
                aria-label="Back to machine history"
              >
                <ArrowRight className="rotate-180" size={18} />
              </button>
            )}
            <div>
              <p className="text-[10px] font-bold uppercase tracking-[0.14em] text-indigo-600">
                {selectedRunId ? 'Diagnostic report' : 'Workstation details'}
              </p>
              <h2 className="text-lg font-bold text-slate-900">
                {machine.hostname}
              </h2>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-2 text-slate-500 hover:bg-slate-100"
            aria-label="Close details"
          >
            <X size={19} />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5">
          {selectedRunId ? (
            <div>
              {runLoading && (
                <p className="py-8 text-center text-sm text-slate-500">Loading diagnostic report...</p>
              )}

              {runError && (
                <p className="rounded-lg bg-rose-50 p-4 text-sm text-rose-700">{runError}</p>
              )}

              {runDetail && (
                <div>
                  <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <StatusBadge status={runDetail.run.readiness} />
                      <span className="text-xs text-slate-500">
                        {formatDate(runDetail.run.generated_at_unix_seconds)}
                      </span>
                    </div>
                    <p className="mt-3 font-semibold text-slate-900">{runDetail.run.profile_name}</p>
                    <p className="mt-1 break-all font-mono text-[10px] text-slate-400">
                      Run ID: {runDetail.run.run_id}
                    </p>
                  </div>

                  <div className="mb-3 mt-6 flex items-center justify-between">
                    <h3 className="font-semibold text-slate-900">Individual checks</h3>
                    <span className="text-xs text-slate-500">{runDetail.results.length} checks</span>
                  </div>

                  <div className="space-y-3">
                    {runDetail.results.map((result) => (
                      <div key={result.result_id} className="rounded-xl border border-slate-200 p-4">
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div>
                            <p className="text-sm font-semibold text-slate-800">{result.check_name}</p>
                            <p className="mt-1 text-[11px] text-slate-400">
                              {result.required ? 'Required check' : 'Optional check'}
                            </p>
                          </div>
                          <StatusBadge status={result.status} />
                        </div>

                        <div className="mt-3 grid gap-3 sm:grid-cols-2">
                          <div className="rounded-lg bg-slate-50 p-3">
                            <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Expected</p>
                            <p className="mt-1 break-words text-xs leading-5 text-slate-700">{result.expected || '—'}</p>
                          </div>
                          <div className="rounded-lg bg-slate-50 p-3">
                            <p className="text-[10px] font-bold uppercase tracking-wider text-slate-400">Observed</p>
                            <p className="mt-1 break-words text-xs leading-5 text-slate-700">{result.observed || '—'}</p>
                          </div>
                        </div>

                        {result.message && (
                          <p className="mt-3 text-xs leading-5 text-slate-500">{result.message}</p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="space-y-5">
              {loading && (
                <p className="py-6 text-center text-sm text-slate-500">
                  Loading workstation information...
                </p>
              )}

              {error && (
                <p className="rounded-lg bg-rose-50 p-4 text-sm text-rose-700">{error}</p>
              )}

              {!loading && !error && (
                <>
                  <section className="rounded-xl border border-slate-200 p-4">
                    <div className="flex items-center justify-between gap-3">
                      <div>
                        <p className="text-xs text-slate-500">Latest readiness</p>
                        <div className="mt-2">
                          <StatusBadge status={latest?.readiness ?? machine.readiness ?? 'not_checked'} />
                        </div>
                      </div>
                      <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-50 text-indigo-600">
                        <Monitor size={21} />
                      </span>
                    </div>
                    <p className="mt-4 text-sm font-medium text-slate-800">
                      {latest?.latest_profile_name ?? machine.latest_profile_name ?? 'No diagnostic profile recorded'}
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      Last verified: {formatDate(latest?.latest_generated_at_unix_seconds ?? machine.latest_generated_at_unix_seconds)}
                    </p>
                  </section>

                  <section>
                    <h3 className="mb-3 font-semibold text-slate-900">Hardware and system</h3>
                    <div className="grid grid-cols-2 gap-3">
                      <div className="rounded-lg bg-slate-50 p-3">
                        <div className="flex items-center gap-2 text-slate-400">
                          <Cpu size={15} />
                          <span className="text-xs">Logical CPUs</span>
                        </div>
                        <p className="mt-2 text-lg font-semibold text-slate-800">{machine.logical_cpu_count}</p>
                      </div>
                      <div className="rounded-lg bg-slate-50 p-3">
                        <div className="flex items-center gap-2 text-slate-400">
                          <HardDrive size={15} />
                          <span className="text-xs">Total memory</span>
                        </div>
                        <p className="mt-2 text-lg font-semibold text-slate-800">{formatBytes(machine.total_memory_bytes)}</p>
                      </div>
                      <div className="rounded-lg bg-slate-50 p-3">
                        <p className="text-xs text-slate-400">Operating system</p>
                        <p className="mt-2 text-sm font-semibold capitalize text-slate-800">{machine.operating_system}</p>
                      </div>
                      <div className="rounded-lg bg-slate-50 p-3">
                        <p className="text-xs text-slate-400">Architecture</p>
                        <p className="mt-2 text-sm font-semibold text-slate-800">{machine.architecture}</p>
                      </div>
                    </div>
                    <div className="mt-3 rounded-lg border border-slate-200 p-3">
                      <p className="text-xs text-slate-500">Assigned laboratory</p>
                      <p className="mt-1 text-sm font-semibold text-slate-800">
                        {machine.lab_name ?? 'Not assigned'}
                      </p>
                    </div>
                    <div className="mt-3 border-t border-slate-100 pt-3">
                      <button
                        type="button"
                        disabled={revokingCredentials}
                        onClick={() => {
                          if (!window.confirm(`Revoke all active Agent credentials for ${machine.hostname}? The Agent will stop authenticating until it is re-enrolled or reissued a credential.`)) return
                          setRevokingCredentials(true)
                          setCredentialNotice(null)
                          void onRevokeCredentials(machine.machine_id)
                            .then(() => setCredentialNotice('Active Agent credentials revoked.'))
                            .catch((cause: unknown) => setCredentialNotice(cause instanceof Error ? cause.message : 'Credential revocation failed.'))
                            .finally(() => setRevokingCredentials(false))
                        }}
                        className="rounded-md border border-rose-200 px-3 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                      >
                        {revokingCredentials ? 'Revoking…' : 'Revoke Agent credentials'}
                      </button>
                      {credentialNotice && <p role="status" className="mt-2 text-xs text-slate-600">{credentialNotice}</p>}
                      <button
                        type="button"
                        disabled={decommissioning || machine.decommissioned_at_unix_seconds !== null}
                        onClick={() => {
                          if (!window.confirm(`Decommission ${machine.hostname}? Agent credentials will be revoked, queued scans cancelled, and historical reports retained.`)) return
                          setDecommissioning(true)
                          setCredentialNotice(null)
                          void onDecommission(machine.machine_id)
                            .then(() => setCredentialNotice('Workstation decommissioned; history retained.'))
                            .catch((cause: unknown) => setCredentialNotice(cause instanceof Error ? cause.message : 'Decommission failed.'))
                            .finally(() => setDecommissioning(false))
                        }}
                        className="mt-2 rounded-md border border-rose-200 px-3 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                      >
                        {decommissioning ? 'Decommissioning…' : machine.decommissioned_at_unix_seconds === null ? 'Decommission workstation' : 'Decommissioned'}
                      </button>
                    </div>
                  </section>

                  <section>
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="font-semibold text-slate-900">Scan jobs</h3>
                      <button type="button" onClick={() => void refreshJobs()} className="text-xs font-semibold text-indigo-700">Refresh</button>
                    </div>
                    {jobsLoading && <p className="py-3 text-sm text-slate-500">Loading scan jobs…</p>}
                    {jobsError && <p role="alert" className="rounded-lg bg-rose-50 p-3 text-xs text-rose-700">{jobsError}</p>}
                    {!jobsLoading && !jobsError && jobs?.length === 0 && <p className="rounded-lg bg-slate-50 p-3 text-xs text-slate-500">No scan jobs have been queued.</p>}
                    <div className="space-y-2">
                      {jobs?.slice(0, 20).map((job) => <div key={job.job_id} className="rounded-lg border border-slate-200 p-3">
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2"><StatusBadge status={job.status} /><span className="text-xs font-medium text-slate-700">{job.profile_id} v{job.profile_version}</span></div>
                            <p className="mt-1 text-[11px] text-slate-500">Attempt {job.attempt_count}/{job.max_attempts} · queued {formatDate(job.created_at_unix_seconds)}</p>
                            {job.lease_expires_at_unix_seconds !== null && <p className="mt-1 text-[11px] text-slate-500">Lease expires {formatDate(job.lease_expires_at_unix_seconds)}</p>}
                            {job.last_error && <p className="mt-1 text-[11px] text-rose-700">{job.last_error}</p>}
                          </div>
                          {['queued', 'leased'].includes(job.status) && <button type="button" disabled={cancellingJobId === job.job_id} onClick={() => {
                            if (!window.confirm(`Cancel this ${job.status} scan job?`)) return
                            setCancellingJobId(job.job_id)
                            void onCancelScanJob(job.job_id).then(() => refreshJobs()).catch((cause: unknown) => setJobsError(cause instanceof Error ? cause.message : 'Could not cancel the scan job.')).finally(() => setCancellingJobId(null))
                          }} className="shrink-0 text-xs font-semibold text-rose-700 disabled:opacity-50">{cancellingJobId === job.job_id ? 'Cancelling…' : 'Cancel'}</button>}
                        </div>
                      </div>)}
                    </div>
                    {jobs && jobs.length > 20 && <p className="mt-2 text-xs text-slate-500">Showing the 20 most recent of {jobs.length} jobs.</p>}
                  </section>

                  <section>
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="font-semibold text-slate-900">Diagnostic history</h3>
                      <span className="text-xs text-slate-500">{runs.length} runs</span>
                    </div>

                    {runs.length === 0 ? (
                      <div className="rounded-lg bg-slate-50">
                        <EmptyState
                          icon={History}
                          title="No diagnostic history"
                          description="A report will appear here after the agent uploads one."
                        />
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {runs.map((run) => (
                          <button
                            key={run.run_id}
                            onClick={() => onSelectRun(run.run_id)}
                            className="flex w-full items-center justify-between gap-3 rounded-lg border border-slate-200 p-3 text-left transition hover:border-indigo-200 hover:bg-indigo-50/40"
                          >
                            <span className="min-w-0">
                              <span className="block truncate text-sm font-semibold text-slate-800">{run.profile_name}</span>
                              <span className="mt-1 block text-xs text-slate-500">{formatDate(run.generated_at_unix_seconds)}</span>
                            </span>
                            <span className="flex shrink-0 items-center gap-2">
                              <StatusBadge status={run.readiness} />
                              <ChevronRight size={15} className="text-slate-400" />
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </section>

                  <RunComparison runs={runs} />

                  <div className="break-all border-t border-slate-100 pt-4 text-[10px] text-slate-400">
                    Machine ID: {machine.machine_id}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </aside>
    </div>
  )
}

// ==================================================
// MAIN APPLICATION
// ==================================================

const navigation: {
  id: View
  label: string
  icon: LucideIcon
  group: string
}[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard, group: 'OPERATIONS' },
  { id: 'machines', label: 'Workstations', icon: Monitor, group: 'OPERATIONS' },
  { id: 'laboratories', label: 'Laboratories', icon: Building2, group: 'OPERATIONS' },
  { id: 'profiles', label: 'Diagnostic profiles', icon: Layers3, group: 'CONFIGURATION' },
  { id: 'enrollment', label: 'Agent enrollment', icon: KeyRound, group: 'CONFIGURATION' },
]

const viewTitles: Record<View, { title: string; subtitle: string }> = {
  overview: {
    title: 'Operations overview',
    subtitle: 'Current readiness across registered laboratory workstations.',
  },
  laboratories: {
    title: 'Laboratories',
    subtitle: 'Laboratory assignments and readiness summaries.',
  },
  machines: {
    title: 'Workstations',
    subtitle: 'Registered computers and their latest diagnostic evidence.',
  },
  profiles: {
    title: 'Diagnostic profiles',
    subtitle: 'Approved sets of checks used to verify practical readiness.',
  },
  enrollment: {
    title: 'Agent enrollment',
    subtitle: 'Pair workstations and review enrollment requests.',
  },
}
function App() {
  const [activeView, setActiveView] = useState<View>('overview')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)

  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [overview, setOverview] = useState<Overview | null>(null)
  const [labs, setLabs] = useState<Lab[]>([])
  const [machines, setMachines] = useState<Machine[]>([])
  const [profiles, setProfiles] = useState<Profile[]>([])
  const [labSummaries, setLabSummaries] = useState<LabReadiness[]>([])
  const [readinessIndex, setReadinessIndex] = useState<Record<string, MachineReadiness>>({})
  const [referenceNow, setReferenceNow] = useState<number | null>(null)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [selectedMachineId, setSelectedMachineId] = useState<string | null>(null)
  const [machineLatest, setMachineLatest] = useState<MachineReadiness | null>(null)
  const [machineRuns, setMachineRuns] = useState<RunSummary[]>([])
  const [machineLoading, setMachineLoading] = useState(false)
  const [machineError, setMachineError] = useState<string | null>(null)

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null)
  const [runDetail, setRunDetail] = useState<RunDetail | null>(null)
  const [runLoading, setRunLoading] = useState(false)
  const [runError, setRunError] = useState<string | null>(null)

  const applyDashboardSnapshot = useCallback((snapshot: DashboardSnapshot) => {
    setHealth(snapshot.health)
    setOverview(snapshot.overview)
    setLabs(snapshot.labs)
    setMachines(snapshot.machines)
    setProfiles(snapshot.profiles)
    setLabSummaries(snapshot.labSummaries)
    setReadinessIndex(snapshot.readinessIndex)
    setReferenceNow(Date.now())
  }, [])

  const loadDashboard = useCallback(async () => {
    try {
      const snapshot = await fetchDashboardSnapshot()
      applyDashboardSnapshot(snapshot)
      setError(null)
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : 'Unable to load BENCHCHECK data.',
      )
      setHealth(null)
    } finally {
      setLoading(false)
    }
  }, [applyDashboardSnapshot])

  useEffect(() => {
    const controller = new AbortController()
    let active = true

    async function initializeDashboard() {
      try {
        const snapshot = await fetchDashboardSnapshot(controller.signal)

        if (!active) return

        applyDashboardSnapshot(snapshot)
        setError(null)
      } catch (cause) {
        if (!active) return

        setError(
          cause instanceof Error
            ? cause.message
            : 'Unable to load BENCHCHECK data.',
        )
        setHealth(null)
      } finally {
        if (active) setLoading(false)
      }
    }

    void initializeDashboard()

    return () => {
      active = false
      controller.abort()
    }
  }, [applyDashboardSnapshot])
  const machineRows = useMemo<MachineRow[]>(() => {
    return machines.map((machine) => {
      const readiness = readinessIndex[machine.machine_id]
      const lab = labs.find((item) => item.lab_id === machine.lab_id)

      return {
        ...machine,
        lab_name: lab?.name ?? null,
        readiness: readiness?.readiness ?? null,
        latest_run_id: readiness?.latest_run_id ?? null,
        latest_profile_name: readiness?.latest_profile_name ?? null,
        latest_generated_at_unix_seconds:
          readiness?.latest_generated_at_unix_seconds ?? null,
        connectivity_status: readiness?.connectivity_status ?? null,
        last_agent_seen_unix_seconds: readiness?.last_agent_seen_unix_seconds ?? null,
        agent_version: readiness?.agent_version ?? null,
      }
    })
  }, [machines, readinessIndex, labs])

  const selectedMachine = machineRows.find(
    (machine) => machine.machine_id === selectedMachineId,
  )

  const openMachine = useCallback((id: string) => {
    setSelectedRunId(null)
    setRunDetail(null)
    setSelectedMachineId(id)
  }, [])

  const closeMachine = useCallback(() => {
    setSelectedMachineId(null)
    setSelectedRunId(null)
    setRunDetail(null)
    setMachineLatest(null)
    setMachineRuns([])
  }, [])

  useEffect(() => {
    if (!selectedMachineId) return

    const controller = new AbortController()

    async function loadMachineDetails() {
      setMachineLoading(true)
      setMachineError(null)
      setMachineLatest(null)
      setMachineRuns([])

      try {
        const [latest, runs] = await Promise.all([
          api<MachineReadiness>(
            `/api/v1/machines/${encodeURIComponent(selectedMachineId!)}/latest`,
            controller.signal,
          ),
          api<RunSummary[]>(
            `/api/v1/machines/${encodeURIComponent(selectedMachineId!)}/runs`,
            controller.signal,
          ),
        ])

        setMachineLatest(latest)
        setMachineRuns(runs)
      } catch (cause) {
        if (!controller.signal.aborted) {
          setMachineError(
            cause instanceof Error ? cause.message : 'Unable to load machine details.',
          )
        }
      } finally {
        if (!controller.signal.aborted) {
          setMachineLoading(false)
        }
      }
    }

    void loadMachineDetails()

    return () => controller.abort()
  }, [selectedMachineId])

  useEffect(() => {
    if (!selectedRunId) return

    const controller = new AbortController()

    async function loadRun() {
      setRunLoading(true)
      setRunError(null)
      setRunDetail(null)

      try {
        const detail = await api<RunDetail>(
          `/api/v1/runs/${encodeURIComponent(selectedRunId!)}`,
          controller.signal,
        )
        setRunDetail(detail)
      } catch (cause) {
        if (!controller.signal.aborted) {
          setRunError(
            cause instanceof Error ? cause.message : 'Unable to load report.',
          )
        }
      } finally {
        if (!controller.signal.aborted) {
          setRunLoading(false)
        }
      }
    }

    void loadRun()

    return () => controller.abort()
  }, [selectedRunId])

  const handleNavigate = (view: View) => {
    setActiveView(view)
    setMobileNavOpen(false)
  }

  const queueScan = async (machineId: string, profile: Profile) => {
    try {
      await mutateApi(`/api/v1/machines/${encodeURIComponent(machineId)}/scan-jobs`, 'POST', {
        profile_id: profile.profile_id,
        profile_version: profile.version,
      })
      await loadDashboard()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not queue diagnostic scan.')
      throw cause
    }
  }

  const assignProfile = async (labId: string, profile: Profile) => {
    try {
      await mutateApi(`/api/v1/labs/${encodeURIComponent(labId)}/profile`, 'PUT', {
        profile_id: profile.profile_id,
        version: profile.version,
      })
      await loadDashboard()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not assign profile.')
      throw cause
    }
  }

  const revokeCredentials = async (machineId: string) => {
    await mutateApi(`/api/v1/machines/${encodeURIComponent(machineId)}/credentials/revoke`, 'POST')
  }

  const decommissionMachine = async (machineId: string) => {
    await mutateApi(`/api/v1/machines/${encodeURIComponent(machineId)}/decommission`, 'POST')
    await loadDashboard()
  }

  const renameLab = async (labId: string, name: string) => {
    await mutateApi(`/api/v1/labs/${encodeURIComponent(labId)}`, 'PUT', { name })
    await loadDashboard()
  }

  const archiveLab = async (labId: string) => {
    await mutateApi(`/api/v1/labs/${encodeURIComponent(labId)}/archive`, 'POST')
    await loadDashboard()
  }

  const cancelScanJob = async (jobId: string) => {
    await mutateApi(`/api/v1/scan-jobs/${encodeURIComponent(jobId)}/cancel`, 'POST')
  }

  const queueLabScan = async (labId: string, profile: Profile) => {
    try {
      await mutateApi(`/api/v1/labs/${encodeURIComponent(labId)}/scan-jobs`, 'POST', {
        profile_id: profile.profile_id,
        profile_version: profile.version,
      })
      await loadDashboard()
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not queue laboratory scans.')
      throw cause
    }
  }

  const page = viewTitles[activeView]

  return (
    <div className="min-h-screen bg-[#f4f3ed] text-[#202923]">
      {mobileNavOpen && (
        <button
          className="fixed inset-0 z-30 bg-[#172b25]/50 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-[238px] flex-col border-r border-[#2b4038] bg-[#192d27] text-[#f3f3eb] transition-transform duration-200 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        } lg:translate-x-0`}
      >
        <div className="flex h-[76px] items-center gap-3 border-b border-white/10 px-5">
          <div className="flex h-9 w-9 items-center justify-center border border-[#d4df8b]/40 bg-[#d4df8b] text-[#20332b]">
            <ShieldCheck size={21} strokeWidth={2} />
          </div>

          <div className="min-w-0">
            <p className="text-[15px] font-bold tracking-[0.08em] text-white">
              BENCHCHECK
            </p>
            <p className="mt-0.5 text-[8px] font-semibold tracking-[0.2em] text-[#a7b3a9]">
              LAB SYSTEMS / CENTRAL
            </p>
          </div>

          <button
            onClick={() => setMobileNavOpen(false)}
            className="ml-auto rounded-sm p-1 text-[#a7b3a9] hover:bg-white/10 lg:hidden"
            aria-label="Close menu"
          >
            <X size={17} />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-6">
          {navigation.map((item, index) => {
            const Icon = item.icon
            const active = activeView === item.id
            const showGroup = index === 0
              || navigation[index - 1].group !== item.group

            return (
              <div key={item.id}>
                {showGroup && (
                  <p className={`${index === 0 ? '' : 'mt-7'} mb-2 px-3 text-[9px] font-bold tracking-[0.18em] text-[#819187]`}>
                    {item.group}
                  </p>
                )}

                <button
                  onClick={() => handleNavigate(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`group relative flex min-h-[42px] w-full items-center gap-3 px-3 text-left text-[12px] font-medium transition-colors duration-150 ${
                    active
                      ? 'bg-[#30483e] text-[#e0e9a8]'
                      : 'text-[#b4c0b6] hover:bg-white/[0.06] hover:text-white'
                  }`}
                >
                  {active && (
                    <span className="absolute bottom-2 left-0 top-2 w-[2px] bg-[#d4df8b]" />
                  )}

                  <Icon
                    size={16}
                    strokeWidth={active ? 2.1 : 1.7}
                    className={active ? 'text-[#d4df8b]' : 'text-[#8e9e92] group-hover:text-[#c9d4c9]'}
                  />
                  <span>{item.label}</span>
                </button>
              </div>
            )
          })}
        </nav>

        <div className="border-t border-white/10 px-4 py-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[10px] font-semibold text-[#d5ddd4]">
              Central service
            </span>
            <HealthIndicator health={health} />
          </div>

          <div className="mt-3 border-t border-white/10 pt-3">
            <p className="text-[8px] font-bold tracking-[0.16em] text-[#819187]">
              LOCAL INSTANCE
            </p>
            <p className="mt-1 font-mono text-[10px] text-[#c2cec4]">
              127.0.0.1:8080
            </p>
          </div>

          <p className="mt-4 text-[8px] tracking-[0.1em] text-[#718278]">
            BENCHCHECK / DEVELOPMENT
          </p>
        </div>
      </aside>

      <div className="min-h-screen lg:pl-[238px]">
        <header className="sticky top-0 z-20 flex min-h-[68px] items-center justify-between gap-3 border-b border-[#d7d9d0] bg-[#faf9f5] px-4 sm:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="border border-[#d7d9d0] p-2 text-[#48554b] hover:bg-[#efefe7] lg:hidden"
              aria-label="Open navigation"
            >
              <Menu size={17} />
            </button>

            <div className="min-w-0">
              <p className="text-[9px] font-bold uppercase tracking-[0.17em] text-[#899087]">
                BENCHCHECK / CENTRAL
              </p>
              <p className="mt-1 truncate text-[13px] font-semibold text-[#303c34]">
                {page.title}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3 sm:gap-5">
            <div className="hidden sm:block">
              <HealthIndicator health={health} />
            </div>

            <button
              onClick={() => {
                setLoading(true)
                setError(null)
                void loadDashboard()
              }}
              disabled={loading}
              className="flex h-9 items-center gap-2 border border-[#cfd3c8] bg-[#faf9f5] px-3 text-[11px] font-semibold text-[#465348] transition-colors hover:bg-[#efefe7] disabled:opacity-50"
            >
              <RefreshCw
                size={13}
                className={loading ? 'animate-spin' : ''}
              />
              <span>Synchronize</span>
            </button>
          </div>
        </header>

        <main className="mx-auto max-w-[1600px] px-4 py-7 sm:px-7 sm:py-8 xl:px-9">
          {error && (
            <div className="mb-6 flex flex-col gap-3 border-l-[3px] border-[#b34b42] bg-[#f8eeeb] px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <AlertTriangle className="mt-0.5 shrink-0 text-[#a13f38]" size={17} />
                <div>
                  <p className="text-[12px] font-semibold text-[#843d36]">
                    Central data could not be refreshed
                  </p>
                  <p className="mt-1 break-words text-[11px] text-[#9a5b53]">
                    {error}
                  </p>
                </div>
              </div>

              <button
                onClick={() => {
                  setLoading(true)
                  setError(null)
                  void loadDashboard()
                }}
                className="border border-[#d9b9b2] px-3 py-2 text-[10px] font-semibold text-[#843d36] hover:bg-[#f3e3df]"
              >
                Retry
              </button>
            </div>
          )}

          {loading && !overview ? (
            <div className="border-y border-[#d7d9d0] py-16 text-center">
              <RefreshCw
                className="mx-auto animate-spin text-[#53765d]"
                size={22}
              />
              <p className="mt-4 text-[13px] font-semibold text-[#39453d]">
                Connecting to Central
              </p>
              <p className="mt-1 text-[11px] text-[#899087]">
                Loading laboratory and workstation records.
              </p>
            </div>
          ) : (
            <>
              {activeView === 'overview' && (
                <OverviewPage
                  overview={overview}
                  machines={machineRows}
                  labs={labs}
                  labSummaries={labSummaries}
                  referenceNow={referenceNow}
                  onSelectMachine={openMachine}
                />
              )}

              {activeView === 'laboratories' && (
                <LaboratoriesPage
                  labs={labs}
                  summaries={labSummaries}
                  profiles={profiles}
                  onAssignProfile={assignProfile}
                  onQueueLabScan={queueLabScan}
                  onCreated={() => void loadDashboard()}
                  onRename={renameLab}
                  onArchive={archiveLab}
                />
              )}

              {activeView === 'machines' && (
                <MachinesPage
                  machines={machineRows}
                  profiles={profiles}
                  onSelectMachine={openMachine}
                  onQueueScan={queueScan}
                />
              )}

              {activeView === 'profiles' && (
                <ProfilesPage profiles={profiles} onCreated={() => void loadDashboard()} />
              )}

              {activeView === 'enrollment' && (
                <EnrollmentPage labs={labs} onChanged={() => void loadDashboard()} />
              )}
            </>
          )}

          <footer className="mt-12 flex flex-col justify-between gap-2 border-t border-[#d7d9d0] py-4 text-[9px] tracking-[0.04em] text-[#899087] sm:flex-row">
            <span>BENCHCHECK / COMPUTER LABORATORY READINESS</span>
            <span>LOCAL-FIRST · EVIDENCE-BASED DIAGNOSTICS</span>
          </footer>
        </main>
      </div>

      {selectedMachineId && (
        <MachineDrawer
          machine={selectedMachine}
          latest={machineLatest}
          runs={machineRuns}
          loading={machineLoading}
          error={machineError}
          selectedRunId={selectedRunId}
          runDetail={runDetail}
          runLoading={runLoading}
          runError={runError}
          onClose={closeMachine}
          onSelectRun={setSelectedRunId}
          onBackToRuns={() => {
            setSelectedRunId(null)
            setRunDetail(null)
          }}
          onRevokeCredentials={revokeCredentials}
          onDecommission={decommissionMachine}
          onCancelScanJob={cancelScanJob}
        />
      )}
    </div>
  )}

export default App
