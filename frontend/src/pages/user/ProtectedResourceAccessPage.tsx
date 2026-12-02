import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Download, FileLock2, Lock, Trash2, Upload } from 'lucide-react'
import { authApi } from '../../api/authApi'
import { normalizeApiError } from '../../api/client'
import { resourcesApi } from '../../api/resourcesApi'
import { DecisionBadge, SensitivityBadge } from '../../components/security/DecisionBadge'
import { DecisionDetailPanel } from '../../components/security/DecisionDetailPanel'
import { EmptyState, ErrorState } from '../../components/security/StatePanels'
import type {
  AdminReportRead,
  DecisionLogRead,
  DecisionOutcome,
  ResearchDocumentRead,
  ResourceItemRead,
  UserRead,
} from '../../types/zeroTrust'

export function ProtectedResourceAccessPage() {
  const [outcome, setOutcome] = useState<DecisionOutcome | null>(null)
  const [responseTitle, setResponseTitle] = useState<string>('Resource Response')
  const [payloadData, setPayloadData] = useState<unknown>(null)
  const [docs, setDocs] = useState<ResearchDocumentRead[]>([])
  const [latestDecision, setLatestDecision] = useState<DecisionLogRead | null>(null)
  const [error, setError] = useState<{ code: string; message: string } | null>(null)
  const [busy, setBusy] = useState(false)

  // Upload form state for Research Documents API
  const [docTitle, setDocTitle] = useState('')
  const [docFile, setDocFile] = useState<File | null>(null)

  async function refreshLatestDecision() {
    try {
      const list = await authApi.getMyDecisions(1)
      if (list[0]) {
        setLatestDecision(list[0])
      }
    } catch {
      // Ignore secondary refresh error
    }
  }

  async function runProtectedCall<T>(label: string, fn: () => Promise<T>) {
    setBusy(true)
    setError(null)
    setResponseTitle(label)
    try {
      const result = await fn()
      setOutcome('PERMIT')
      setPayloadData(result)
      await refreshLatestDecision()
    } catch (err) {
      const normalized = normalizeApiError(err)
      if (normalized.errorCode === 'STEP_UP_REQUIRED') {
        setOutcome('STEP_UP')
      } else {
        setOutcome('DENY')
      }
      setPayloadData(normalized.details ?? null)
      setError({ code: normalized.errorCode, message: normalized.message })
      await refreshLatestDecision()
    } finally {
      setBusy(false)
    }
  }

  async function handleUploadDocument(event: FormEvent) {
    event.preventDefault()
    if (!docFile || !docTitle.trim()) return
    const form = new FormData()
    form.append('title', docTitle.trim())
    form.append('file', docFile)
    await runProtectedCall('Upload Research Document (POST /research-documents)', async () => {
      const created = await resourcesApi.uploadResearchDocument(form)
      setDocTitle('')
      setDocFile(null)
      const allDocs = await resourcesApi.listResearchDocuments()
      setDocs(allDocs)
      return created
    })
  }

  async function handleDownload(doc: ResearchDocumentRead) {
    await runProtectedCall(`Download ${doc.original_filename}`, async () => {
      const blob = await resourcesApi.downloadResearchDocument(doc.id)
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = doc.original_filename
      anchor.click()
      URL.revokeObjectURL(url)
      return { downloaded: doc.original_filename, bytes: doc.size_bytes }
    })
  }

  return (
    <div className="space-y-6">
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {/* Lab Notes (INTERNAL) */}
        <article className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-4 w-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-slate-100">Laboratory Notes</h2>
              </div>
              <SensitivityBadge level="internal" />
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Internal laboratory notes gated by PEP compliance and context checks.
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-500">/api/v1/resources/lab-notes</p>
          </div>
          <div className="mt-4 flex flex-wrap gap-2 border-t border-slate-800 pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runProtectedCall<ResourceItemRead[]>(
                  'Read Lab Notes',
                  resourcesApi.listLabNotes,
                )
              }
              className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
            >
              <Lock className="h-3 w-3" />
              Read Lab Notes
            </button>
          </div>
        </article>

        {/* Research Documents API (CONFIDENTIAL) */}
        <article className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-4 w-4 text-amber-400" />
                <h2 className="text-sm font-semibold text-slate-100">Research Documents API</h2>
              </div>
              <SensitivityBadge level="confidential" />
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Confidential documents stored privately on the server; requires MFA + compliant device.
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-500">/api/v1/research-documents</p>
          </div>
          <div className="mt-4 space-y-3 border-t border-slate-800 pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runProtectedCall<ResearchDocumentRead[]>(
                  'Read Research Documents',
                  async () => {
                    const list = await resourcesApi.listResearchDocuments()
                    setDocs(list)
                    return list
                  },
                )
              }
              className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
            >
              <Lock className="h-3 w-3" />
              List Documents
            </button>

            <form onSubmit={handleUploadDocument} className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                placeholder="Document title"
                value={docTitle}
                onChange={(e) => setDocTitle(e.target.value)}
                className="min-w-32 flex-1 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-100"
              />
              <input
                type="file"
                onChange={(e) => setDocFile(e.target.files?.[0] ?? null)}
                className="max-w-44 text-[11px] text-slate-300"
              />
              <button
                type="submit"
                disabled={busy || !docFile || !docTitle.trim()}
                className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
              >
                <Upload className="h-3 w-3" />
                Upload
              </button>
            </form>
          </div>
        </article>

        {/* Administrative Reports API (RESTRICTED) */}
        <article className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-4 w-4 text-rose-400" />
                <h2 className="text-sm font-semibold text-slate-100">Administrative Reports API</h2>
              </div>
              <SensitivityBadge level="restricted" />
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Restricted compliance summaries enforceable strictly for ADMIN principals.
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-500">/api/v1/admin-reports</p>
          </div>
          <div className="mt-4 border-t border-slate-800 pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runProtectedCall<AdminReportRead[]>(
                  'Read Administrative Reports',
                  resourcesApi.listAdminReports,
                )
              }
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Lock className="h-3 w-3" />
              Read Admin Reports
            </button>
          </div>
        </article>

        {/* User Management API (RESTRICTED) */}
        <article className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileLock2 className="h-4 w-4 text-rose-400" />
                <h2 className="text-sm font-semibold text-slate-100">User Management API</h2>
              </div>
              <SensitivityBadge level="restricted" />
            </div>
            <p className="mt-2 text-xs text-slate-400">
              Restricted directory access requiring explicit PEP read/manage permissions.
            </p>
            <p className="mt-1 font-mono text-[11px] text-slate-500">/api/v1/users</p>
          </div>
          <div className="mt-4 border-t border-slate-800 pt-3">
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runProtectedCall<UserRead[]>(
                  'Read Protected User Directory',
                  resourcesApi.listProtectedUsers,
                )
              }
              className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Lock className="h-3 w-3" />
              Read User Records
            </button>
          </div>
        </article>
      </section>

      {docs.length > 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="text-sm font-semibold text-slate-100">
            Confidential Research Documents ({docs.length})
          </h3>
          <div className="mt-3 space-y-2">
            {docs.map((doc) => (
              <div
                key={doc.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs"
              >
                <div>
                  <p className="font-medium text-slate-100">{doc.title}</p>
                  <p className="font-mono text-[11px] text-slate-400">
                    {doc.original_filename} · {doc.size_bytes} bytes · {doc.sensitivity}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleDownload(doc)}
                    className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/25"
                  >
                    <Download className="h-3 w-3" />
                    Download
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void runProtectedCall('Delete Research Document', async () => {
                        await resourcesApi.deleteResearchDocument(doc.id)
                        setDocs((prev) => prev.filter((item) => item.id !== doc.id))
                        return { deleted: doc.id }
                      })
                    }
                    className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-200 hover:bg-rose-500/20"
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-100">{responseTitle}</h3>
          {outcome ? <DecisionBadge outcome={outcome} showRawOutcome /> : null}
        </div>

        {error ? (
          <div className="space-y-3">
            <ErrorState title={`PEP Enforcement: ${error.code}`} message={error.message} />
            {error.code === 'STEP_UP_REQUIRED' ? (
              <Link
                to="/mfa-verify"
                className="inline-block rounded-lg bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-500"
              >
                Complete MFA Step-Up Verification →
              </Link>
            ) : null}
          </div>
        ) : payloadData !== null ? (
          <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 font-mono text-[11px] text-emerald-200">
            {JSON.stringify(payloadData, null, 2)}
          </pre>
        ) : (
          <EmptyState
            title="No protected resource requested yet"
            description="Trigger any protected action above to execute a real FastAPI PEP -> PDP authorization decision."
          />
        )}
      </div>

      <DecisionDetailPanel decision={latestDecision} />
    </div>
  )
}
