import {
  useCallback,
  useEffect,
  useMemo,
  useState,
} from 'react'

import type { LucideIcon } from 'lucide-react'

import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Building2,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Cpu,
  HardDrive,
  History,
  LayoutDashboard,
  Menu,
  Monitor,
  RefreshCw,
  Search,
  ShieldCheck,
  X,
  Wifi,
  WifiOff,
  Layers3,
} from 'lucide-react'

import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

// ==================================================
// TYPES
// ==================================================

type View = 'overview' | 'laboratories' | 'machines' | 'profiles'

type Readiness =
  | 'ready'
  | 'needs_attention'
  | 'blocked'
  | 'unknown'
  | null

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
}

interface Profile {
  profile_id: string
  version: number
  name: string
  created_at_unix_seconds: number
}

interface MachineReadiness {
  machine_id: string
  hostname: string
  operating_system: string
  readiness: Readiness
  latest_run_id: string | null
  latest_profile_name: string | null
  latest_generated_at_unix_seconds: number | null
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
  machines: MachineReadiness[]
}

interface MachineRow extends Machine {
  lab_name: string | null
  readiness: Readiness
  latest_run_id: string | null
  latest_profile_name: string | null
  latest_generated_at_unix_seconds: number | null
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
    },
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

function formatShortDate(value: Date): string {
  return new Intl.DateTimeFormat('en-IN', {
    day: '2-digit',
    month: 'short',
  }).format(value)
}

function machineStatus(machine: MachineRow): string {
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

function MetricCard({
  label,
  value,
  caption,
  icon: Icon,
  iconClass,
}: {
  label: string
  value: string | number
  caption: string
  icon: LucideIcon
  iconClass: string
}) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm shadow-slate-200/40">
      <div className="flex items-center justify-between">
        <p className="text-sm font-medium text-slate-500">{label}</p>
        <div className={`flex h-10 w-10 items-center justify-center rounded-lg ${iconClass}`}>
          <Icon size={19} />
        </div>
      </div>
      <p className="mt-3 text-3xl font-bold tracking-tight text-slate-900">
        {value}
      </p>
      <p className="mt-1 text-xs text-slate-500">{caption}</p>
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
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-slate-100 text-slate-400">
        <Icon size={22} />
      </div>
      <p className="font-semibold text-slate-700">{title}</p>
      <p className="mt-1 max-w-sm text-sm text-slate-500">{description}</p>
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
    <span className={`inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-xs font-semibold ${
      connected
        ? 'bg-emerald-50 text-emerald-700'
        : 'bg-rose-50 text-rose-700'
    }`}>
      {connected ? <Wifi size={14} /> : <WifiOff size={14} />}
      {connected ? 'API connected' : 'API unavailable'}
    </span>
  )
}

// ==================================================
// MACHINE TABLE
// ==================================================

function MachineTable({
  machines,
  onSelect,
  compact = false,
}: {
  machines: MachineRow[]
  onSelect: (machineId: string) => void
  compact?: boolean
}) {
  const [query, setQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState('all')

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
              <th className="px-4 py-3 font-semibold">Latest readiness</th>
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
  const counts = useMemo(() => ({
    ready: machines.filter((m) => m.readiness === 'ready').length,
    attention: machines.filter((m) => m.readiness === 'needs_attention').length,
    blocked: machines.filter((m) => m.readiness === 'blocked').length,
    unknown: machines.filter((m) => m.readiness === 'unknown').length,
    notChecked: machines.filter((m) => m.lab_id !== null && !m.readiness).length,
    unassigned: machines.filter((m) => m.lab_id === null).length,
  }), [machines])

  const readinessData = [
    { name: 'Ready', value: counts.ready, color: '#10b981' },
    { name: 'Needs attention', value: counts.attention, color: '#f59e0b' },
    { name: 'Blocked', value: counts.blocked, color: '#f43f5e' },
    { name: 'Unknown', value: counts.unknown, color: '#94a3b8' },
    { name: 'Not checked', value: counts.notChecked, color: '#cbd5e1' },
    { name: 'Unassigned', value: counts.unassigned, color: '#8b5cf6' },
  ].filter((item) => item.value > 0)

  const activityData = useMemo(() => {
    if (referenceNow === null) return []

    const now = new Date(referenceNow)
    const days: { date: Date; key: string; machines: number }[] = []

    for (let offset = 6; offset >= 0; offset -= 1) {
      const date = new Date(now)
      date.setHours(0, 0, 0, 0)
      date.setDate(date.getDate() - offset)

      const key = [
        date.getFullYear(),
        date.getMonth(),
        date.getDate(),
      ].join('-')

      const machinesOnDate = machines.filter((machine) => {
        const timestamp = machine.latest_generated_at_unix_seconds
        if (!timestamp) return false

        const generated = new Date(timestamp * 1000)
        const generatedKey = [
          generated.getFullYear(),
          generated.getMonth(),
          generated.getDate(),
        ].join('-')

        return generatedKey === key
      }).length

      days.push({
        date,
        key,
        machines: machinesOnDate,
      })
    }

    return days.map((item) => ({
      date: formatShortDate(item.date),
      machines: item.machines,
    }))
  }, [machines, referenceNow])

  const recentMachines = useMemo(
    () => [...machines].sort(
      (a, b) =>
        (b.latest_generated_at_unix_seconds ?? 0) -
        (a.latest_generated_at_unix_seconds ?? 0),
    ),
    [machines],
  )

  return (
    <div className="space-y-6">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Laboratories"
          value={overview?.labs ?? '—'}
          caption="Registered laboratories"
          icon={Building2}
          iconClass="bg-indigo-50 text-indigo-600"
        />
        <MetricCard
          label="Workstations"
          value={overview?.machines ?? '—'}
          caption="Registered computers"
          icon={Monitor}
          iconClass="bg-sky-50 text-sky-600"
        />
        <MetricCard
          label="Readiness profiles"
          value={overview?.profiles ?? '—'}
          caption="Available diagnostic profiles"
          icon={Layers3}
          iconClass="bg-violet-50 text-violet-600"
        />
        <MetricCard
          label="Diagnostic runs"
          value={overview?.check_runs ?? '—'}
          caption="Reports stored centrally"
          icon={Activity}
          iconClass="bg-emerald-50 text-emerald-600"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-[1.1fr_1.9fr]">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm shadow-slate-200/40">
          <div className="mb-2">
            <h2 className="font-semibold text-slate-900">Readiness distribution</h2>
            <p className="mt-1 text-xs text-slate-500">
              Latest recorded status of assigned workstations
            </p>
          </div>

          {readinessData.length > 0 ? (
            <>
              <div className="relative h-[220px]">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={readinessData}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={62}
                      outerRadius={88}
                      paddingAngle={3}
                      stroke="none"
                    >
                      {readinessData.map((item) => (
                        <Cell key={item.name} fill={item.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        borderRadius: 10,
                        border: '1px solid #e2e8f0',
                        fontSize: 12,
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-3xl font-bold text-slate-900">
                    {machines.length}
                  </span>
                  <span className="text-xs text-slate-500">Workstations</span>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-x-4 gap-y-2">
                {readinessData.map((item) => (
                  <div key={item.name} className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-xs text-slate-600">
                      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
                      {item.name}
                    </span>
                    <span className="text-xs font-semibold text-slate-800">{item.value}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <EmptyState
              icon={CircleHelp}
              title="No readiness data yet"
              description="Workstations will appear here after they are assigned to a laboratory."
            />
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm shadow-slate-200/40">
          <div className="mb-4">
            <h2 className="font-semibold text-slate-900">Latest verification dates</h2>
            <p className="mt-1 text-xs text-slate-500">
              Workstations grouped by the date of their latest recorded check
            </p>
          </div>
          <div className="h-[250px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={activityData} margin={{ top: 10, right: 8, left: -18, bottom: 0 }}>
                <CartesianGrid stroke="#eef1f6" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="date"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: '#f8fafc' }}
                  contentStyle={{
                    borderRadius: 10,
                    border: '1px solid #e2e8f0',
                    fontSize: 12,
                  }}
                />
                <Bar
                  dataKey="machines"
                  name="Latest checks"
                  fill="#536fe8"
                  radius={[5, 5, 0, 0]}
                  maxBarSize={38}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="mt-1 text-[11px] text-slate-400">
            This chart counts each workstation's latest run, not every historical run.
          </p>
        </section>
      </div>

      <section className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm shadow-slate-200/40">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 px-5 py-4">
          <div>
            <h2 className="font-semibold text-slate-900">Workstation readiness</h2>
            <p className="mt-1 text-xs text-slate-500">
              Latest available verification for registered computers
            </p>
          </div>
          <span className="rounded-lg bg-slate-100 px-2.5 py-1.5 text-xs font-medium text-slate-600">
            {machines.length} total
          </span>
        </div>
        <MachineTable
          machines={recentMachines}
          onSelect={onSelectMachine}
          compact
        />
      </section>

      <section>
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="font-semibold text-slate-900">Laboratory snapshot</h2>
            <p className="mt-1 text-xs text-slate-500">
              Current readiness summary by laboratory
            </p>
          </div>
        </div>

        {labs.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white">
            <EmptyState
              icon={Building2}
              title="No laboratories registered"
              description="Registered labs will appear here."
            />
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {labs.slice(0, 6).map((lab) => {
              const summary = labSummaries.find(
                (item) => item.lab_id === lab.lab_id,
              )

              const total = summary?.total_machines ?? 0
              const ready = summary?.ready ?? 0
              const percentage = total > 0
                ? Math.round((ready / total) * 100)
                : 0

              return (
                <div key={lab.lab_id} className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm shadow-slate-200/40">
                  <div className="flex items-start justify-between">
                    <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-indigo-50 text-indigo-600">
                      <Building2 size={19} />
                    </span>
                    <span className="text-xs font-semibold text-slate-500">
                      {total} machines
                    </span>
                  </div>
                  <h3 className="mt-3 font-semibold text-slate-900">{lab.name}</h3>
                  <div className="mt-3 flex items-center justify-between text-xs">
                    <span className="text-slate-500">Ready workstations</span>
                    <span className="font-semibold text-emerald-700">{ready}/{total}</span>
                  </div>
                  <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-100">
                    <div
                      className="h-full rounded-full bg-emerald-500 transition-all"
                      style={{ width: `${percentage}%` }}
                    />
                  </div>
                  <p className="mt-2 text-right text-[11px] text-slate-400">
                    {total > 0 ? `${percentage}% ready` : 'No assigned machines'}
                  </p>
                </div>
              )
            })}
          </div>
        )}
      </section>
    </div>
  )
}

// ==================================================
// LABORATORY PAGE
// ==================================================

function LaboratoriesPage({
  labs,
  summaries,
}: {
  labs: Lab[]
  summaries: LabReadiness[]
}) {
  return (
    <div>
      <SectionHeading
        eyebrow="Infrastructure"
        title="Laboratories"
        description="Readiness summaries for registered computer laboratories."
      />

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
                      <h2 className="font-semibold text-slate-900">{lab.name}</h2>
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
                </div>

                <p className="mt-3 break-all text-[10px] text-slate-400">
                  ID: {lab.lab_id}
                </p>
              </section>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ==================================================
// MACHINES PAGE
// ==================================================

function MachinesPage({
  machines,
  onSelectMachine,
}: {
  machines: MachineRow[]
  onSelectMachine: (id: string) => void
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
        />
      </section>
    </div>
  )
}

// ==================================================
// PROFILES PAGE
// ==================================================

function ProfilesPage({ profiles }: { profiles: Profile[] }) {
  return (
    <div>
      <SectionHeading
        eyebrow="Diagnostic configuration"
        title="Readiness profiles"
        description="Registered definitions used to evaluate workstation requirements."
      />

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
}) {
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

const navigation: { id: View; label: string; icon: LucideIcon }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'laboratories', label: 'Laboratories', icon: Building2 },
  { id: 'machines', label: 'Machines', icon: Monitor },
  { id: 'profiles', label: 'Readiness profiles', icon: Layers3 },
]

const viewTitles: Record<View, { title: string; subtitle: string }> = {
  overview: {
    title: 'Overview',
    subtitle: 'A live view of your computer laboratory readiness.',
  },
  laboratories: {
    title: 'Laboratories',
    subtitle: 'Manage visibility into registered laboratory readiness.',
  },
  machines: {
    title: 'Machines',
    subtitle: 'Inspect workstation inventory and latest verification.',
  },
  profiles: {
    title: 'Readiness profiles',
    subtitle: 'Review the diagnostic profiles registered in BENCHCHECK.',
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

  const page = viewTitles[activeView]

  return (
    <div className="min-h-screen bg-[#f5f7fb] text-slate-800">
      {mobileNavOpen && (
        <button
          className="fixed inset-0 z-30 bg-slate-950/40 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation"
        />
      )}

      <aside className={`fixed inset-y-0 left-0 z-40 flex w-[250px] flex-col bg-[#17243b] text-white transition-transform duration-200 ${
        mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
      } lg:translate-x-0`}>
        <div className="flex h-[76px] items-center gap-3 border-b border-white/10 px-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500">
            <ShieldCheck size={23} strokeWidth={2.2} />
          </div>
          <div>
            <p className="text-[17px] font-extrabold tracking-[0.08em]">BENCHCHECK</p>
            <p className="text-[9px] font-semibold tracking-[0.2em] text-slate-400">LAB READINESS PLATFORM</p>
          </div>
          <button
            onClick={() => setMobileNavOpen(false)}
            className="ml-auto rounded-md p-1 text-slate-400 hover:bg-white/10 lg:hidden"
            aria-label="Close menu"
          >
            <X size={18} />
          </button>
        </div>

        <div className="px-4 pt-7">
          <p className="mb-3 px-3 text-[10px] font-bold uppercase tracking-[0.17em] text-slate-500">
            Workspace
          </p>
          <nav className="space-y-1">
            {navigation.map((item) => {
              const Icon = item.icon
              const active = activeView === item.id

              return (
                <button
                  key={item.id}
                  onClick={() => handleNavigate(item.id)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition ${
                    active
                      ? 'bg-indigo-500/20 text-white'
                      : 'text-slate-400 hover:bg-white/5 hover:text-white'
                  }`}
                >
                  <Icon size={18} className={active ? 'text-indigo-300' : 'text-slate-500'} />
                  <span>{item.label}</span>
                  {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-indigo-300" />}
                </button>
              )
            })}
          </nav>
        </div>

        <div className="mt-auto border-t border-white/10 p-4">
          <div className="rounded-xl border border-white/10 bg-white/[0.04] p-3">
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              <span className="text-xs font-semibold text-slate-200">Local instance</span>
            </div>
            <p className="mt-2 text-[10px] leading-5 text-slate-500">
              Connected through the local BENCHCHECK API.
            </p>
            <p className="mt-2 break-all font-mono text-[9px] text-slate-500">
              127.0.0.1:8080
            </p>
          </div>
          <p className="mt-4 text-center text-[10px] text-slate-600">
            BENCHCHECK · Development build
          </p>
        </div>
      </aside>

      <div className="min-h-screen lg:pl-[250px]">
        <header className="sticky top-0 z-20 flex h-[76px] items-center justify-between gap-3 border-b border-slate-200 bg-white/95 px-4 backdrop-blur sm:px-7">
          <div className="flex min-w-0 items-center gap-3">
            <button
              onClick={() => setMobileNavOpen(true)}
              className="rounded-lg border border-slate-200 p-2 text-slate-600 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu size={19} />
            </button>
            <div className="min-w-0">
              <p className="truncate text-sm font-bold text-slate-900">{page.title}</p>
              <p className="hidden truncate text-xs text-slate-400 sm:block">
                {page.subtitle}
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2 sm:gap-3">
            <HealthIndicator health={health} />
            <button
              onClick={() => { setLoading(true); setError(null); void loadDashboard() }}
              disabled={loading}
              className="flex h-9 items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 text-xs font-semibold text-slate-600 transition hover:bg-slate-50 disabled:opacity-50"
            >
              <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          </div>
        </header>

        <main className="mx-auto max-w-[1500px] px-4 py-7 sm:px-7 lg:px-9">
          {error && (
            <div className="mb-6 flex flex-col gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <AlertTriangle className="mt-0.5 shrink-0 text-rose-600" size={19} />
                <div>
                  <p className="text-sm font-semibold text-rose-800">Unable to load central server data</p>
                  <p className="mt-1 break-words text-xs text-rose-700">{error}</p>
                </div>
              </div>
              <button
                onClick={() => { setLoading(true); setError(null); void loadDashboard() }}
                className="rounded-lg border border-rose-200 bg-white px-3 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-100"
              >
                Retry connection
              </button>
            </div>
          )}

          {loading && !overview ? (
            <div className="rounded-xl border border-slate-200 bg-white p-10 text-center">
              <RefreshCw className="mx-auto animate-spin text-indigo-600" size={24} />
              <p className="mt-3 text-sm font-semibold text-slate-700">Connecting to BENCHCHECK Central</p>
              <p className="mt-1 text-xs text-slate-400">Loading laboratory, machine and profile data...</p>
            </div>
          ) : (
            <>
              {activeView === 'overview' && (
                <div className="mb-6">
                  <SectionHeading
                    eyebrow="Central monitoring"
                    title="Laboratory overview"
                    description="A live view of your computer laboratory readiness."
                  />
                  <OverviewPage
                    overview={overview}
                    machines={machineRows}
                    labs={labs}
                    labSummaries={labSummaries}
                    referenceNow={referenceNow}
                    onSelectMachine={openMachine}
                  />
                </div>
              )}

              {activeView === 'laboratories' && (
                <LaboratoriesPage
                  labs={labs}
                  summaries={labSummaries}
                />
              )}

              {activeView === 'machines' && (
                <MachinesPage
                  machines={machineRows}
                  onSelectMachine={openMachine}
                />
              )}

              {activeView === 'profiles' && (
                <ProfilesPage profiles={profiles} />
              )}
            </>
          )}

          <footer className="mt-10 flex flex-col justify-between gap-2 border-t border-slate-200 py-5 text-[11px] text-slate-400 sm:flex-row">
            <span>BENCHCHECK · Computer laboratory readiness</span>
            <span>Evidence-based diagnostics · Local development</span>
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
        />
      )}
    </div>
  )
}

export default App