import React, { useState, useEffect, useCallback } from 'react';
import {
  Download,
  Printer,
  AlertTriangle,
  RefreshCw,
  Database,
  Search,
  ChevronLeft,
  ChevronRight,
  Eye,
  ShieldCheck,
  Info,
  XCircle,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import DetailModal from '../components/DetailModal';
import { systemLogsService } from '../services/systemLogsService';

function formatTimestamp(isoString) {
  if (!isoString) return 'Unavailable';
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) return isoString;
  return parsed.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZoneName: 'short',
  });
}

export default function Reports() {
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const [report, setReport] = useState(null);

  // Query filter state
  const [timeRange, setTimeRange] = useState('ALL');
  const [severity, setSeverity] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [batchId, setBatchId] = useState('ALL');
  const [searchInput, setSearchInput] = useState('');
  const [appliedSearch, setAppliedSearch] = useState('');

  // Independent pagination for threat registry & processing errors
  const [page, setPage] = useState(1);
  const [errorPage, setErrorPage] = useState(1);

  // Evidence inspection modal
  const [selectedEntry, setSelectedEntry] = useState(null);

  const loadAuditReport = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await systemLogsService.getAuditReport({
        time_range: timeRange,
        severity,
        status: statusFilter,
        batch_id: batchId,
        search: appliedSearch,
        page,
        limit: 12,
        error_page: errorPage,
        error_limit: 10,
        batch_limit: 15,
      });
      setReport(data);
    } catch (err) {
      setError(err?.message || 'Failed to load PostgreSQL security audit report.');
      setReport(null);
    } finally {
      setLoading(false);
    }
  }, [timeRange, severity, statusFilter, batchId, appliedSearch, page, errorPage]);

  useEffect(() => {
    loadAuditReport();
  }, [loadAuditReport]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setPage(1);
    setErrorPage(1);
    setAppliedSearch(searchInput.trim());
  };

  const handleResetFilters = () => {
    setTimeRange('ALL');
    setSeverity('ALL');
    setStatusFilter('ALL');
    setBatchId('ALL');
    setSearchInput('');
    setAppliedSearch('');
    setPage(1);
    setErrorPage(1);
  };

  const handleExportJSON = async () => {
    setExporting(true);
    setError('');
    try {
      await systemLogsService.exportAuditJson({
        time_range: timeRange,
        severity,
        status: statusFilter,
        batch_id: batchId,
        search: appliedSearch,
      });
    } catch (err) {
      setError(err?.message || 'Failed to export JSON security audit report.');
    } finally {
      setExporting(false);
    }
  };

  const summary = report?.summary || null;
  const dbInfo = report?.database || null;
  const registry = report?.threat_registry || { total: 0, page: 1, limit: 12, total_pages: 1, items: [] };
  const errData = report?.processing_errors || { total: 0, page: 1, limit: 10, total_pages: 1, items: [] };
  const batchesAudit = report?.processing_batches || [];
  const policies = report?.policies || [];
  const severityCounts = report?.severity_counts || {};
  const statusCounts = report?.status_counts || {};

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col md:flex-row md:items-center justify-between gap-4 print:border-0 print:p-0 print:pb-4">
        <div>
          <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
            SYSTEM // SYSTEM LOGS &amp; AUDIT REPORTS
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            System Logs &amp; Security Audit Reports
          </h1>
          <p className="text-sm text-muted mt-1">
            Verified audit trail compiled from PostgreSQL E1 batches, E2 detections, E3 error logs, and E4 security alerts.
          </p>
          {report && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono text-muted mt-2">
              <span className="inline-flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5 text-primary" />
                {dbInfo?.database_type || 'Database'} ({dbInfo?.database_name || 'N/A'})
              </span>
              <span>Scope: {report.generated_by?.scope === 'ALL_BATCHES' ? 'All Batches (Admin)' : 'My Batches (Analyst)'}</span>
              <span>Generated: {formatTimestamp(report.generated_at)}</span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 no-print print:hidden">
          <button
            onClick={loadAuditReport}
            disabled={loading}
            className="flex items-center gap-2 px-3.5 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition disabled:opacity-50"
          >
            <RefreshCw className={`w-4 h-4 text-muted ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => window.print()}
            disabled={loading || !report}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition disabled:opacity-50"
          >
            <Printer className="w-4 h-4 text-muted" />
            <span>Print Report</span>
          </button>
          <button
            onClick={handleExportJSON}
            disabled={loading || exporting || !report}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-primary hover:bg-primary-hover active:bg-primary text-white font-bold text-xs transition disabled:opacity-50"
          >
            <Download className="w-4 h-4" />
            <span>{exporting ? 'Exporting...' : 'Export JSON Audit'}</span>
          </button>
        </div>
      </div>

      {/* Filters & Search Bar (hidden when printing) */}
      <div className="p-4 rounded-md bg-white border border-border space-y-3 no-print print:hidden">
        <form onSubmit={handleSearchSubmit} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-4">
            <label className="text-[11px] font-bold uppercase tracking-wider text-muted block mb-1">
              Search Audit Logs &amp; Alerts
            </label>
            <div className="relative">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Alert UUID, rule, IP, MAC, filename, error..."
                className="w-full pl-9 pr-3 py-2 bg-white border border-border rounded-md text-xs text-secondary focus:outline-none focus:border-primary"
              />
            </div>
          </div>

          <div className="md:col-span-2">
            <label className="text-[11px] font-bold uppercase tracking-wider text-muted block mb-1">
              Time Range
            </label>
            <select
              value={timeRange}
              onChange={(e) => {
                setTimeRange(e.target.value);
                setPage(1);
                setErrorPage(1);
              }}
              className="w-full px-2.5 py-2 bg-white border border-border rounded-md text-xs text-secondary focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Time</option>
              <option value="1h">Last 1 Hour</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="text-[11px] font-bold uppercase tracking-wider text-muted block mb-1">
              Severity
            </label>
            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(1);
              }}
              className="w-full px-2.5 py-2 bg-white border border-border rounded-md text-xs text-secondary focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="text-[11px] font-bold uppercase tracking-wider text-muted block mb-1">
              Incident Status
            </label>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              className="w-full px-2.5 py-2 bg-white border border-border rounded-md text-xs text-secondary focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Statuses</option>
              <option value="NEW">NEW</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
              <option value="ESCALATED">ESCALATED</option>
              <option value="RESOLVED">RESOLVED</option>
              <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
            </select>
          </div>

          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 py-2 px-3 rounded-md bg-secondary text-white font-bold text-xs hover:opacity-90 transition"
            >
              Apply
            </button>
            <button
              type="button"
              onClick={handleResetFilters}
              className="py-2 px-3 rounded-md bg-subtle border border-border text-secondary font-bold text-xs hover:bg-white transition"
            >
              Reset
            </button>
          </div>
        </form>

        <div className="flex flex-wrap items-center gap-3 pt-1">
          <label className="text-[11px] font-bold uppercase tracking-wider text-muted">
            Capture Batch Scope:
          </label>
          <select
            value={batchId}
            onChange={(e) => {
              setBatchId(e.target.value);
              setPage(1);
              setErrorPage(1);
            }}
            className="px-2.5 py-1.5 bg-white border border-border rounded-md text-xs text-secondary max-w-md focus:outline-none focus:border-primary"
          >
            <option value="ALL">All Accessible Batches</option>
            {(report?.available_batches || []).map((b) => (
              <option key={b.batch_id} value={b.batch_id}>
                {b.file_name} ({b.file_format}) — {b.batch_id.slice(0, 8)}...
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* API Error State (Zero Mock Data Fallback) */}
      {error && (
        <div className="p-5 rounded-md bg-red-50 border border-red-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <XCircle className="w-5 h-5 text-error flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-sm font-bold text-error">Unable to Retrieve Audit Report</h3>
              <p className="text-xs text-red-700 mt-0.5">{error}</p>
            </div>
          </div>
          <button
            onClick={loadAuditReport}
            className="px-4 py-2 rounded-md bg-white border border-red-300 text-error font-bold text-xs hover:bg-red-100 transition self-start sm:self-auto"
          >
            Retry
          </button>
        </div>
      )}

      {/* Loading State */}
      {loading && !report && !error && (
        <div className="p-10 rounded-md bg-white border border-border text-center space-y-2">
          <RefreshCw className="w-6 h-6 text-primary animate-spin mx-auto" />
          <p className="text-sm font-semibold text-secondary">Compiling PostgreSQL security audit telemetry...</p>
        </div>
      )}

      {/* Genuine Database-Backed Report Content */}
      {report && summary && (
        <>
          {/* Summary Stats Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4 print-avoid-break">
            <div className="p-5 rounded-md bg-white border border-border">
              <span className="text-xs font-bold text-muted uppercase tracking-wider block">
                PACKETS ANALYZED
              </span>
              <span className="text-2xl font-extrabold text-secondary mt-1 block">
                {summary.packets_analyzed.toLocaleString()}
              </span>
              <span className="text-[11px] text-muted mt-1 block">
                Persisted logs ({summary.uploaded_packets_total.toLocaleString()} uploaded
                {summary.failed_records_total > 0
                  ? `, ${summary.failed_records_total.toLocaleString()} failed`
                  : ''}
                {summary.ingestion_fidelity_pct !== null
                  ? ` · ${summary.ingestion_fidelity_pct}% fidelity`
                  : ''}
                )
              </span>
            </div>

            <div className="p-5 rounded-md bg-white border border-border">
              <span className="text-xs font-bold text-muted uppercase tracking-wider block">
                ACTIVE POLICIES
              </span>
              <span className="text-2xl font-extrabold text-secondary mt-1 block">
                {summary.active_policies_count} / {summary.total_policies_count}
              </span>
              <span className="text-[11px] text-muted mt-1 block">
                {summary.disabled_policies_count} disabled in PostgreSQL
              </span>
            </div>

            <div className="p-5 rounded-md bg-white border border-border">
              <span className="text-xs font-bold text-error uppercase tracking-wider block">
                CRITICAL BREACHES
              </span>
              <span className="text-2xl font-extrabold text-error mt-1 block">
                {summary.critical_breaches.toLocaleString()}
              </span>
              <span className="text-[11px] text-error font-medium mt-1 block">
                {summary.unresolved_critical_alerts.toLocaleString()} unresolved alerts · {summary.critical_detection_matches.toLocaleString()} E2 matches
              </span>
            </div>

            <div className="p-5 rounded-md bg-white border border-border">
              <span className="text-xs font-bold text-primary uppercase tracking-wider block">
                RESOLVED INCIDENTS
              </span>
              <span className="text-2xl font-extrabold text-primary mt-1 block">
                {summary.resolved_incidents.toLocaleString()}
              </span>
              <span className="text-[11px] text-muted mt-1 block">
                {summary.active_open_incidents.toLocaleString()} open · {summary.false_positive_incidents.toLocaleString()} false positive
              </span>
            </div>
          </div>

          {/* Severity, Incident Status & Policy Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 print-avoid-break">
            <div className="bg-white border border-border rounded-md p-5 space-y-4">
              <div>
                <h2 className="text-base font-extrabold text-secondary">Alert Severity &amp; Status Aggregation</h2>
                <p className="text-xs text-muted">
                  Exact counts across {summary.total_alerts.toLocaleString()} unique E4 alerts ({summary.e2_matched_evaluations.toLocaleString()} matched / {summary.e2_unmatched_evaluations.toLocaleString()} unmatched E2 evaluations)
                </p>
              </div>
              <div className="grid grid-cols-4 gap-2 text-center">
                {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                  <div key={sev} className="p-2.5 rounded bg-subtle/60 border border-border">
                    <span className="text-[10px] font-bold text-muted block">{sev}</span>
                    <span className="text-lg font-extrabold text-secondary">
                      {(severityCounts[sev] ?? 0).toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
              <div className="grid grid-cols-3 sm:grid-cols-6 gap-2 text-center">
                {['NEW', 'INVESTIGATING', 'ACKNOWLEDGED', 'ESCALATED', 'RESOLVED', 'FALSE_POSITIVE'].map((st) => (
                  <div key={st} className="p-2 rounded bg-white border border-border">
                    <span className="text-[10px] font-bold text-muted block truncate" title={st}>
                      {st}
                    </span>
                    <span className="text-sm font-bold text-secondary">
                      {(statusCounts[st] ?? 0).toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white border border-border rounded-md p-5 space-y-3">
              <h2 className="text-base font-extrabold text-secondary">Configured Detection Rules (E2 / E3)</h2>
              {policies.length === 0 ? (
                <p className="text-xs text-muted py-4">No detection rules configured in PostgreSQL.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-border text-[10px] font-bold uppercase text-muted">
                        <th className="py-1.5 pr-2">Rule</th>
                        <th className="py-1.5 px-2">Severity</th>
                        <th className="py-1.5 px-2">State</th>
                        <th className="py-1.5 pl-2 text-right">Evals / Matches</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {policies.map((p) => (
                        <tr key={p.rule_id}>
                          <td className="py-1.5 pr-2 font-semibold text-secondary">
                            <span className="font-mono text-primary mr-1">#{p.rule_id}</span>
                            {p.rule_name}
                          </td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={p.severity} type="severity" size="small" />
                          </td>
                          <td className="py-1.5 px-2">
                            <StatusBadge value={p.is_enabled} type="boolean" size="small" />
                          </td>
                          <td className="py-1.5 pl-2 text-right font-mono text-muted">
                            {p.evaluations_count.toLocaleString()} /{' '}
                            <span className="font-bold text-secondary">{p.matches_count.toLocaleString()}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          {/* Threat Mitigation & Vector Registry */}
          <div className="bg-white border border-border rounded-md p-6 space-y-4">
            <div className="border-b border-border pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-lg font-extrabold text-secondary">
                  Threat Mitigation &amp; Vector Registry
                </h2>
                <p className="text-xs text-muted mt-0.5">
                  Persisted E4 alerts joined 1:1 with E2 detection results, rules, E3 traffic logs, and capture batches ({registry.total.toLocaleString()} matching alerts)
                </p>
              </div>
              <span className="text-xs font-mono text-muted">
                Page {registry.page} of {registry.total_pages}
              </span>
            </div>

            {registry.items.length === 0 ? (
              <div className="py-10 text-center space-y-2">
                <ShieldCheck className="w-8 h-8 text-primary mx-auto opacity-70" />
                <p className="text-sm font-bold text-secondary">No Persisted Threat Alerts Match Current Filters</p>
                <p className="text-xs text-muted">
                  No genuine E4 security alerts exist in PostgreSQL for the selected scope and filter criteria.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-border">
                {registry.items.map((entry) => (
                  <div
                    key={entry.alert_id}
                    className="py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 print-avoid-break"
                  >
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-bold font-mono text-primary" title="Alert UUID">
                          {entry.alert_id}
                        </span>
                        <StatusBadge value={entry.severity} type="severity" size="small" />
                        <StatusBadge value={entry.alert_status} type="status" size="small" />
                        <span className="text-[11px] font-mono text-muted">
                          Rule #{entry.rule_id}
                        </span>
                      </div>

                      <h4 className="text-sm font-bold text-secondary">
                        {entry.suspicious_activity || entry.rule_name}
                      </h4>
                      <p className="text-xs text-muted">
                        {entry.rule_name} &bull; Batch:{' '}
                        <span className="font-mono text-secondary">{entry.batch_file_name}</span>{' '}
                        <span className="font-mono">({entry.batch_id.slice(0, 8)}...)</span>
                      </p>

                      <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono text-muted">
                        <span>
                          Src IP: {entry.source_address || 'Unavailable'} &rarr; Dst IP:{' '}
                          {entry.destination_address || 'Unavailable'}
                        </span>
                        <span>
                          Src MAC: {entry.source_mac || 'Unavailable'}
                        </span>
                        <span>
                          BSSID: {entry.bssid || 'Unavailable'}
                        </span>
                        {entry.ssid && <span>SSID: {entry.ssid}</span>}
                      </div>
                    </div>

                    <div className="flex flex-col lg:items-end justify-between gap-2 flex-shrink-0 text-xs">
                      <div className="lg:text-right font-mono text-muted space-y-0.5">
                        <span className="block">
                          Detected: {formatTimestamp(entry.detection_timestamp || entry.alert_timestamp)}
                        </span>
                        <span className="block text-[11px]">
                          Observed: {entry.observed_value ?? 'N/A'} / Threshold: {entry.threshold_value ?? 'N/A'}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedEntry(entry)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-border bg-subtle/60 hover:bg-subtle text-secondary font-semibold text-[11px] transition self-start lg:self-end no-print print:hidden"
                      >
                        <Eye className="w-3.5 h-3.5 text-primary" />
                        <span>Inspect Evidence</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Registry Pagination */}
            {registry.total_pages > 1 && (
              <div className="pt-3 border-t border-border flex items-center justify-between text-xs no-print print:hidden">
                <span className="text-muted">
                  Showing page {registry.page} of {registry.total_pages} ({registry.total.toLocaleString()} alerts)
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={page <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-border bg-white text-secondary font-semibold disabled:opacity-40"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                    Prev
                  </button>
                  <button
                    type="button"
                    disabled={page >= registry.total_pages}
                    onClick={() => setPage((p) => Math.min(registry.total_pages, p + 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-border bg-white text-secondary font-semibold disabled:opacity-40"
                  >
                    Next
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}
          </div>

          {/* Four-Engine System Audit Trail: Batches & Processing Errors */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* E1 Processing Batches */}
            <div className="bg-white border border-border rounded-md p-6 space-y-3 print-avoid-break">
              <div>
                <h2 className="text-base font-extrabold text-secondary">E1 Ingestion &amp; E3 Batch Ledger</h2>
                <p className="text-xs text-muted">
                  Recent capture batches stored in PostgreSQL ({summary.batches_count.toLocaleString()} total in scope)
                </p>
              </div>
              {batchesAudit.length === 0 ? (
                <p className="text-xs text-muted py-6 text-center">No processing batches found for the current scope.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-border text-[10px] font-bold uppercase text-muted">
                        <th className="py-1.5 pr-2">File &amp; Batch UUID</th>
                        <th className="py-1.5 px-2">Status</th>
                        <th className="py-1.5 px-2 text-right">Stored / Failed</th>
                        <th className="py-1.5 pl-2 text-right">Submitted</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {batchesAudit.map((b) => (
                        <tr key={b.batch_id}>
                          <td className="py-2 pr-2">
                            <span className="font-semibold text-secondary block truncate max-w-[180px]" title={b.file_name}>
                              {b.file_name}
                            </span>
                            <span className="font-mono text-[10px] text-muted">{b.batch_id.slice(0, 13)}... ({b.file_format})</span>
                          </td>
                          <td className="py-2 px-2">
                            <StatusBadge value={b.processing_status} type="status" size="small" />
                          </td>
                          <td className="py-2 px-2 text-right font-mono text-secondary">
                            {b.processed_records.toLocaleString()}
                            {b.failed_records > 0 && (
                              <span className="text-error block text-[10px]">
                                {b.failed_records} failed ({b.errors_count} err)
                              </span>
                            )}
                          </td>
                          <td className="py-2 pl-2 text-right font-mono text-[10px] text-muted">
                            {formatTimestamp(b.submitted_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* E1 / E3 Processing Errors */}
            <div className="bg-white border border-border rounded-md p-6 space-y-3 print-avoid-break">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-extrabold text-secondary">E1 / E3 Processing Errors Audit</h2>
                  <p className="text-xs text-muted">
                    Persisted ingestion, parsing, and pipeline failure logs ({errData.total.toLocaleString()} records)
                  </p>
                </div>
                {errData.total_pages > 1 && (
                  <span className="text-[11px] font-mono text-muted">
                    {errData.page} / {errData.total_pages}
                  </span>
                )}
              </div>

              {errData.items.length === 0 ? (
                <div className="py-8 text-center space-y-1">
                  <AlertTriangle className="w-6 h-6 text-muted mx-auto opacity-50" />
                  <p className="text-xs font-semibold text-secondary">Zero Processing Errors Recorded</p>
                  <p className="text-[11px] text-muted">No failures logged in `processing_errors` for this filter scope.</p>
                </div>
              ) : (
                <div className="divide-y divide-border max-h-96 overflow-y-auto">
                  {errData.items.map((errItem) => (
                    <div key={errItem.error_id} className="py-2.5 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-bold text-error font-mono">{errItem.error_type}</span>
                        <span className="text-[10px] font-mono text-muted">{formatTimestamp(errItem.error_timestamp)}</span>
                      </div>
                      <p className="text-xs text-secondary break-words">{errItem.error_message}</p>
                      <div className="text-[10px] font-mono text-muted">
                        File: {errItem.batch_file_name} &bull; Err: {errItem.error_id.slice(0, 8)}...
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {errData.total_pages > 1 && (
                <div className="pt-2 border-t border-border flex items-center justify-end gap-2 text-xs no-print print:hidden">
                  <button
                    type="button"
                    disabled={errorPage <= 1}
                    onClick={() => setErrorPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 rounded border border-border bg-white text-secondary font-semibold disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <button
                    type="button"
                    disabled={errorPage >= errData.total_pages}
                    onClick={() => setErrorPage((p) => Math.min(errData.total_pages, p + 1))}
                    className="px-2.5 py-1 rounded border border-border bg-white text-secondary font-semibold disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              )}
            </div>
          </div>

          {/* Transparent Schema & Audit Limitations Notice */}
          <div className="p-4 rounded-md bg-subtle/70 border border-border flex items-start gap-3 print-avoid-break">
            <Info className="w-4 h-4 text-primary flex-shrink-0 mt-0.5" />
            <div className="text-xs text-muted space-y-1">
              <span className="font-bold text-secondary block">Audit Scope &amp; Schema Limitations</span>
              {(report.audit_limitations || []).map((note, idx) => (
                <p key={idx}>{note}</p>
              ))}
            </div>
          </div>
        </>
      )}

      {/* Evidence Detail Modal */}
      <DetailModal
        isOpen={Boolean(selectedEntry)}
        onClose={() => setSelectedEntry(null)}
        title={selectedEntry ? `${selectedEntry.rule_name} — Alert Evidence` : 'Alert Evidence'}
        subtitle={selectedEntry ? `Alert UUID: ${selectedEntry.alert_id} · Result UUID: ${selectedEntry.result_id}` : ''}
        data={selectedEntry}
      />
    </div>
  );
}
