import React from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Clock,
  Cpu,
  Gauge,
  Layers,
  TrendingUp,
  Zap,
} from 'lucide-react';
import PlotlyChart from './common/PlotlyChart';

function formatTimeMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '—';
  const num = Number(ms);
  if (Math.abs(num) >= 1000) {
    return `${(num / 1000).toFixed(3)} s`;
  }
  if (Math.abs(num) < 1 && num !== 0) {
    return `${num.toFixed(3)} ms`;
  }
  return `${num.toFixed(2)} ms`;
}

function formatSignedTimeMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '—';
  const num = Number(ms);
  const sign = num > 0 ? '+' : '';
  return `${sign}${formatTimeMs(num)}`;
}

function formatThroughput(rps) {
  if (rps === null || rps === undefined || Number.isNaN(Number(rps))) return '—';
  return `${Number(rps).toLocaleString(undefined, { maximumFractionDigits: 2 })} rec/s`;
}

export default function ProcessingPerformanceComparison({ data, batchId }) {
  if (!data || !data.available || data.status !== 'completed') {
    return (
      <div className="bg-white border border-border rounded-md p-6 space-y-3 animate-fadeIn">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-md bg-subtle border border-border flex items-center justify-center text-muted">
              <Gauge className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-base font-extrabold text-secondary tracking-tight">
                Processing Performance Comparison
              </h3>
              <p className="text-xs text-muted">
                Sequential vs. Multithreaded E1 Log Processing Engine Benchmark
              </p>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-full bg-subtle border border-border text-xs font-bold text-muted uppercase">
            Unavailable
          </span>
        </div>

        <div className="p-4 rounded-md bg-subtle/60 border border-border text-xs text-muted flex items-start gap-2.5">
          <AlertCircle className="w-4 h-4 text-tertiary flex-shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold text-secondary">
              Benchmark metrics could not be computed for this capture.
            </p>
            <p className="mt-0.5">
              {data?.error ||
                'Live backend benchmark telemetry is unavailable (no estimated or mock timing values are displayed).'}
            </p>
          </div>
        </div>
      </div>
    );
  }

  const seq = data.sequential || {};
  const mt = data.multithreaded || {};
  const comp = data.comparison || {};

  const seqMs = Number(seq.execution_time_ms ?? 0);
  const mtMs = Number(mt.execution_time_ms ?? 0);
  const timeSavedMs = Number(comp.time_saved_ms ?? seqMs - mtMs);
  const improvementPct = Number(comp.improvement_percentage ?? 0);
  const speedup = Number(comp.speedup ?? 0);
  const totalRecords = Number(data.total_records ?? 0);
  const workerThreads = Number(mt.worker_threads ?? 1);
  const configuredWorkers = Number(mt.configured_workers ?? workerThreads);
  const outputsMatch = Boolean(data.outputs_match);

  const useSeconds = Math.max(seqMs, mtMs) >= 1000;
  const chartUnit = useSeconds ? 's' : 'ms';
  const seqChartVal = useSeconds ? seqMs / 1000 : seqMs;
  const mtChartVal = useSeconds ? mtMs / 1000 : mtMs;
  const mtFaster = mtMs < seqMs;

  const chartData = [
    {
      x: ['Sequential Processing', 'Multithreaded Processing'],
      y: [seqChartVal, mtChartVal],
      type: 'bar',
      width: [0.45, 0.45],
      text: [formatTimeMs(seqMs), formatTimeMs(mtMs)],
      textposition: 'outside',
      cliponaxis: false,
      marker: {
        color: ['#424348', mtFaster ? '#00BC98' : '#FF6A2A'],
        line: { width: 0 },
      },
      hovertemplate: '%{x}: %{text}<extra></extra>',
    },
  ];

  const maxChartVal = Math.max(seqChartVal, mtChartVal, 0.001);
  const chartLayout = {
    height: 270,
    margin: { t: 40, r: 24, b: 42, l: 64 },
    showlegend: false,
    title: {
      text: `Sequential vs Multithreaded Execution Time (${chartUnit})`,
      font: { size: 13, color: '#000000', family: 'Inter, sans-serif' },
      x: 0.02,
      xanchor: 'left',
    },
    xaxis: {
      title: { text: 'Processing Mode', font: { size: 11, color: '#424348' } },
      showgrid: false,
      tickfont: { color: '#000000', size: 12 },
    },
    yaxis: {
      title: { text: `Execution Time (${chartUnit})`, font: { size: 11, color: '#424348' } },
      showgrid: true,
      gridcolor: '#EEF2F7',
      rangemode: 'tozero',
      range: [0, maxChartVal * 1.25],
      tickfont: { color: '#424348', size: 11 },
    },
  };

  const summaryCards = [
    {
      label: 'TOTAL RECORDS PROCESSED',
      value: totalRecords.toLocaleString(),
      sub: `${(data.processed_records ?? totalRecords).toLocaleString()} valid / ${(data.failed_records ?? 0).toLocaleString()} failed`,
      icon: Layers,
      accent: 'text-secondary',
    },
    {
      label: 'SEQUENTIAL TIME',
      value: formatTimeMs(seqMs),
      sub: '1 thread (baseline)',
      icon: Clock,
      accent: 'text-secondary',
    },
    {
      label: 'MULTITHREADED TIME',
      value: formatTimeMs(mtMs),
      sub: `${workerThreads} active worker thread${workerThreads === 1 ? '' : 's'}`,
      icon: Zap,
      accent: mtFaster ? 'text-primary' : 'text-tertiary',
    },
    {
      label: 'TIME SAVED',
      value: formatSignedTimeMs(timeSavedMs),
      sub: timeSavedMs >= 0 ? 'Reduced E1 duration' : 'Additional thread overhead',
      icon: Activity,
      accent: timeSavedMs >= 0 ? 'text-primary' : 'text-tertiary',
    },
    {
      label: 'PERFORMANCE IMPROVEMENT',
      value: `${improvementPct >= 0 ? '+' : ''}${improvementPct.toFixed(2)}%`,
      sub: improvementPct >= 0 ? 'Faster than sequential' : 'Sequential faster on this input',
      icon: TrendingUp,
      accent: improvementPct >= 0 ? 'text-primary' : 'text-tertiary',
    },
    {
      label: 'SPEEDUP',
      value: `${speedup.toFixed(2)}x`,
      sub: 'Sequential / Multithreaded',
      icon: Gauge,
      accent: speedup >= 1 ? 'text-primary' : 'text-tertiary',
    },
    {
      label: 'WORKER THREADS',
      value: String(workerThreads),
      sub:
        configuredWorkers !== workerThreads
          ? `Pool size ${configuredWorkers} (${mt.chunks_processed ?? 1} chunk${(mt.chunks_processed ?? 1) === 1 ? '' : 's'})`
          : `ThreadPoolExecutor (${mt.chunks_processed ?? 1} chunk${(mt.chunks_processed ?? 1) === 1 ? '' : 's'})`,
      icon: Cpu,
      accent: 'text-secondary',
    },
  ];

  return (
    <div className="bg-white border border-border rounded-md p-6 space-y-6 animate-fadeIn">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-md bg-primary/10 border border-primary/20 flex items-center justify-center text-primary flex-shrink-0">
            <Gauge className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-extrabold text-secondary tracking-tight">
              Processing Performance Comparison
            </h3>
            <p className="text-xs text-muted">
              {data.workload_description ||
                'Isolated E1 record normalization benchmark on identical preloaded packet records'}{' '}
              (Batch:{' '}
              <span className="font-mono font-bold text-secondary">
                {data.batch_id || batchId}
              </span>
              )
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span
            className={`px-2.5 py-1 rounded-full font-bold border flex items-center gap-1.5 ${
              outputsMatch
                ? 'bg-primary/10 text-primary border-primary/20'
                : 'bg-error/10 text-error border-error/20'
            }`}
          >
            {outputsMatch ? (
              <CheckCircle2 className="w-3.5 h-3.5" />
            ) : (
              <AlertCircle className="w-3.5 h-3.5" />
            )}
            <span>{outputsMatch ? 'Outputs Verified Equivalent' : 'Output Mismatch'}</span>
          </span>
          <span className="px-2.5 py-1 rounded-full bg-subtle border border-border text-muted font-semibold">
            {data.iterations > 1
              ? `Median of ${data.iterations} runs (perf_counter)`
              : 'Single run (perf_counter)'}
          </span>
        </div>
      </div>

      {/* A. Performance Summary Cards (7 metrics) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {summaryCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="p-4 rounded-md bg-subtle/40 border border-border flex flex-col justify-between"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold text-muted uppercase tracking-wider">
                  {card.label}
                </span>
                <Icon className="w-4 h-4 text-muted flex-shrink-0" />
              </div>
              <div className={`text-xl font-extrabold font-mono mt-2 ${card.accent}`}>
                {card.value}
              </div>
              <div className="text-[11px] text-muted mt-1">{card.sub}</div>
            </div>
          );
        })}
      </div>

      {/* B & C. Bar Chart + Detailed Comparison Table */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-start">
        <div className="p-4 rounded-md bg-white border border-border">
          <PlotlyChart
            data={chartData}
            layout={chartLayout}
            style={{ width: '100%', height: '270px' }}
          />
        </div>

        <div className="border border-border rounded-md overflow-hidden">
          <div className="px-4 py-3 bg-subtle border-b border-border flex items-center justify-between">
            <span className="text-xs font-extrabold text-secondary uppercase tracking-wider">
              Detailed Comparison Table
            </span>
            <span className="text-[11px] text-muted font-mono">
              E1 ConcurrentProcessor vs Sequential
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-subtle/60 border-b border-border text-[11px] font-bold text-secondary uppercase tracking-wider">
                <tr>
                  <th className="py-2.5 px-4">Metric</th>
                  <th className="py-2.5 px-4">Sequential</th>
                  <th className="py-2.5 px-4">Multithreaded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                <tr>
                  <td className="py-2.5 px-4 font-semibold text-secondary">Total Records</td>
                  <td className="py-2.5 px-4 font-mono text-secondary">
                    {totalRecords.toLocaleString()}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-secondary">
                    {totalRecords.toLocaleString()}
                  </td>
                </tr>
                <tr>
                  <td className="py-2.5 px-4 font-semibold text-secondary">Execution Time</td>
                  <td className="py-2.5 px-4 font-mono text-secondary">{formatTimeMs(seqMs)}</td>
                  <td
                    className={`py-2.5 px-4 font-mono font-bold ${
                      mtFaster ? 'text-primary' : 'text-tertiary'
                    }`}
                  >
                    {formatTimeMs(mtMs)}
                  </td>
                </tr>
                <tr>
                  <td className="py-2.5 px-4 font-semibold text-secondary">Throughput</td>
                  <td className="py-2.5 px-4 font-mono text-secondary">
                    {formatThroughput(seq.throughput_records_per_second)}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-secondary">
                    {formatThroughput(mt.throughput_records_per_second)}
                  </td>
                </tr>
                <tr>
                  <td className="py-2.5 px-4 font-semibold text-secondary">Worker Threads</td>
                  <td className="py-2.5 px-4 font-mono text-secondary">
                    {seq.worker_threads ?? 1}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-secondary">{workerThreads}</td>
                </tr>
                <tr>
                  <td className="py-2.5 px-4 font-semibold text-secondary">Processing Mode</td>
                  <td className="py-2.5 px-4 text-muted">
                    {seq.processing_mode || 'Sequential'}
                  </td>
                  <td className="py-2.5 px-4 text-primary font-semibold">
                    {mt.processing_mode || 'Concurrent'}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* D. Dynamic Performance Interpretation */}
      <div className="p-4 rounded-md bg-subtle/50 border border-border border-l-4 border-l-primary space-y-1.5 text-xs">
        <div className="font-bold text-secondary uppercase tracking-wider text-[11px]">
          Performance Interpretation
        </div>
        <p className="text-secondary leading-relaxed">
          {data.interpretation ||
            `Sequential processing completed in ${formatTimeMs(seqMs)}, while multithreaded processing (${workerThreads} worker threads) completed in ${formatTimeMs(mtMs)}.`}
        </p>
        {!outputsMatch && data.equivalence?.mismatch_reason && (
          <p className="text-error font-semibold">
            Equivalence Warning: {data.equivalence.mismatch_reason}
          </p>
        )}
      </div>
    </div>
  );
}

