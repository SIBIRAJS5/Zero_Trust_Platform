import { Activity } from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

interface RiskFactorPoint {
  factor: string
  score: number
}

interface RiskScoreGaugeProps {
  score: number | null
  factors?: RiskFactorPoint[]
  title?: string
}

function getRiskBand(score: number): { label: string; colorClass: string; hex: string } {
  if (score <= 30) {
    return { label: 'LOW (0–30)', colorClass: 'text-emerald-300', hex: '#10b981' }
  }
  if (score <= 60) {
    return { label: 'MEDIUM (31–60)', colorClass: 'text-amber-300', hex: '#f59e0b' }
  }
  return { label: 'HIGH (61–100)', colorClass: 'text-rose-300', hex: '#f43f5e' }
}

export function RiskScoreGauge({
  score,
  factors = [],
  title = 'Deterministic Risk Score (0–100)',
}: RiskScoreGaugeProps) {
  const band = score !== null ? getRiskBand(score) : null

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
        </div>
        {band ? (
          <span className={`text-xs font-semibold tabular-nums ${band.colorClass}`}>
            {score}/100 · {band.label}
          </span>
        ) : (
          <span className="text-xs font-medium text-slate-400">
            Score: — (awaiting backend response)
          </span>
        )}
      </div>

      {/* Meter track */}
      <div className="mt-4">
        <div className="h-3 w-full overflow-hidden rounded-full bg-slate-800">
          {score !== null && band ? (
            <div
              className="h-full transition-all duration-300"
              style={{
                width: `${Math.min(100, Math.max(0, score))}%`,
                backgroundColor: band.hex,
              }}
            />
          ) : null}
        </div>
        <div className="mt-1.5 flex justify-between text-[11px] text-slate-400 tabular-nums">
          <span>0 · Low (0–30)</span>
          <span>31–60 · Medium</span>
          <span>61–100 · High</span>
        </div>
      </div>

      {/* Recharts factor breakdown or clean zero-data presentation */}
      <div className="mt-5 h-44 w-full">
        {factors.length > 0 ? (
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={factors} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="factor" tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <YAxis domain={[0, 100]} tick={{ fill: '#94a3b8', fontSize: 11 }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#334155',
                  color: '#f8fafc',
                  fontSize: '12px',
                }}
              />
              <Bar dataKey="score" radius={[4, 4, 0, 0]}>
                {factors.map((item) => {
                  const itemBand = getRiskBand(item.score)
                  return <Cell key={item.factor} fill={itemBand.hex} />
                })}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <div className="flex h-full flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-slate-950/60 px-4 text-center">
            <p className="text-xs font-medium text-slate-300">
              No live risk telemetry loaded yet
            </p>
            <p className="mt-1 text-[11px] text-slate-500">
              Chart renders server-computed contributions once connected to FastAPI PDP responses.
            </p>
          </div>
        )}
      </div>
    </div>
  )
}

