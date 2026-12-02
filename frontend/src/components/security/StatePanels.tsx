import type { ReactNode } from 'react'
import { AlertCircle, Inbox, Info, Loader2, ShieldCheck } from 'lucide-react'

export function BackendEnforcementBanner({ context }: { context?: string }) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-cyan-500/25 bg-cyan-950/25 px-4 py-3 text-xs text-cyan-100">
      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" />
      <div>
        <span className="font-semibold text-cyan-200">
          Zero Trust Presentation Layer Only:
        </span>{' '}
        All authentication, session validation, role checks, and PEP/PDP authorization decisions
        are enforced strictly by FastAPI.
        {context ? ` ${context}` : ''}
      </div>
    </div>
  )
}

export function SimulatedPostureBanner() {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-xs text-amber-100">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
      <div>
        <span className="font-semibold text-amber-200">
          Simulated Device Posture Model:
        </span>{' '}
        Device compliance states (COMPLIANT, NON_COMPLIANT, UNKNOWN) are server-controlled
        laboratory simulations—not live endpoint agent telemetry.
      </div>
    </div>
  )
}

export function LoadingState({ message = 'Loading live FastAPI security telemetry…' }: { message?: string }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-900/50 px-6 py-12 text-center">
      <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
      <p className="mt-3 text-sm font-medium text-slate-200">{message}</p>
    </div>
  )
}

export function ErrorState({
  title = 'Failed to retrieve security records',
  message,
  onRetry,
}: {
  title?: string
  message: string
  onRetry?: () => void
}) {
  return (
    <div className="flex flex-col items-start justify-between gap-4 rounded-xl border border-rose-500/35 bg-rose-950/25 px-5 py-4 sm:flex-row sm:items-center">
      <div className="flex items-start gap-3">
        <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
        <div>
          <p className="text-sm font-semibold text-rose-200">{title}</p>
          <p className="mt-0.5 text-xs text-rose-300/90">{message}</p>
        </div>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="rounded-lg border border-rose-400/40 bg-rose-500/20 px-3 py-1.5 text-xs font-semibold text-rose-100 hover:bg-rose-500/30"
        >
          Retry
        </button>
      ) : null}
    </div>
  )
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string
  description: string
  action?: ReactNode
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-900/40 px-6 py-10 text-center">
      <div className="rounded-full border border-slate-800 bg-slate-950 p-3 text-slate-400">
        <Inbox className="h-5 w-5" />
      </div>
      <h4 className="mt-3 text-sm font-semibold text-slate-200">{title}</h4>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  )
}

export function DataTableShell({
  title,
  subtitle,
  columns,
  toolbar,
  emptyTitle,
  emptyDescription,
  children,
}: {
  title: string
  subtitle?: string
  columns: string[]
  toolbar?: ReactNode
  emptyTitle: string
  emptyDescription: string
  children?: ReactNode
}) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
      <div className="flex flex-col justify-between gap-3 border-b border-slate-800 px-5 py-4 sm:flex-row sm:items-center">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          {subtitle ? <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p> : null}
        </div>
        {toolbar ? <div className="flex flex-wrap items-center gap-2">{toolbar}</div> : null}
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
          <thead className="bg-slate-950/70 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <tr>
              {columns.map((col) => (
                <th key={col} scope="col" className="px-4 py-3 whitespace-nowrap">
                  {col}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">{children}</tbody>
        </table>
      </div>

      {!children ? (
        <div className="p-4">
          <EmptyState title={emptyTitle} description={emptyDescription} />
        </div>
      ) : null}
    </div>
  )
}

