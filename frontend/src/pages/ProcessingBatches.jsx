import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Eye,
  RefreshCw,
  AlertCircle,
  Search,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  ShieldAlert,
  Activity,
  ExternalLink,
} from 'lucide-react';
import DetailModal from '../components/DetailModal';
import StatusBadge from '../components/StatusBadge';
import ProcessingPerformanceComparison from '../components/ProcessingPerformanceComparison';
import { batchService } from '../services/batchService';

const PAGE_SIZE = 10;

export default function ProcessingBatches() {
  const navigate = useNavigate();

  const [batches, setBatches] = useState([]);
  const [totalBatches, setTotalBatches] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('submitted_at');
  const [sortDir, setSortDir] = useState('desc');
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const [selectedBatch, setSelectedBatch] = useState(null);
  const [auditData, setAuditData] = useState(null);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditError, setAuditError] = useState('');
  const [batchPerformance, setBatchPerformance] = useState(null);

  const fetchBatches = useCallback(async () => {
    setLoading(true);
    setErrorMessage('');
    try {
      const res = await batchService.getBatchHistory({
        statusFilter,
        search: searchTerm,
        sortBy,
        sortDir,
        page: currentPage,
        limit: PAGE_SIZE,
      });
      setBatches(Array.isArray(res.items) ? res.items : []);
      setTotalBatches(Number(res.total ?? 0));
      setTotalPages(Number(res.total_pages ?? 1));
    } catch (err) {
      console.error('Failed to load batches:', err);
      setBatches([]);
      setTotalBatches(0);
      setTotalPages(1);
      setErrorMessage(err?.message || 'Unable to fetch processing batches from PostgreSQL.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, searchTerm, sortBy, sortDir, currentPage]);

  useEffect(() => {
    fetchBatches();
  }, [fetchBatches]);

  const handleSort = (key) => {
    if (sortBy === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(key);
      setSortDir('desc');
    }
    setCurrentPage(1);
  };

  const renderSortIcon = (key) => {
    if (sortBy !== key) {
      return <ArrowUpDown className="w-3.5 h-3.5 opacity-40" />;
    }
    return sortDir === 'asc' ? (
      <ArrowUp className="w-3.5 h-3.5 text-primary" />
    ) : (
      <ArrowDown className="w-3.5 h-3.5 text-primary" />
    );
  };

  const handleInspectBatch = async (batch) => {
    setSelectedBatch(batch);
    setAuditData(null);
    setAuditError('');
    setLoadingAudit(true);
    setBatchPerformance(batch.performance_comparison || null);
    try {
      const [auditRes, perfRes] = await Promise.all([
        batchService.getBatchAudit(batch.batch_id),
        batch.performance_comparison
          ? Promise.resolve(batch.performance_comparison)
          : batchService.getBatchPerformance(batch.batch_id).catch(() => null),
      ]);
      setAuditData(auditRes);
      setBatchPerformance(perfRes);
    } catch (err) {
      console.error('Failed to load batch audit details:', err);
      setAuditError(err?.message || 'Unable to query batch audit details from PostgreSQL.');
    } finally {
      setLoadingAudit(false);
    }
  };

  const formatTimestamp = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString();
  };

  const sortableHeaders = [
    { key: 'batch_id', label: 'BATCH ID' },
    { key: 'file_name', label: 'CAPTURE FILE' },
    { key: 'processing_status', label: 'STATUS' },
    { key: 'total_records', label: 'TOTAL RECORDS' },
    { key: 'processed_records', label: 'PROCESSED / FAILED' },
    { key: 'submitted_at', label: 'INGESTION TIME' },
  ];

  const activeBatchSummary = auditData?.batch || selectedBatch;
  const auditCounts = auditData?.counts || null;
  const batchErrors = auditData?.processing_errors || [];
  const batchAlerts = auditData?.alerts || [];
  const batchDetections = auditData?.detection_results || [];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
            NETWORK MONITORING // PROCESSING HISTORY
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            Processing History
          </h1>
          <p className="text-sm text-muted mt-1">
            Live PostgreSQL audit registry of processed PCAP, PCAPNG, CAP, and CSV batches, extraction metrics, and validation outcomes.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={fetchBatches}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
          >
            <RefreshCw className={`w-4 h-4 text-muted ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* API / Database Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-md bg-error/10 border border-error/20 text-xs text-error flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
            <span className="font-medium">{errorMessage}</span>
          </div>
          <button
            onClick={fetchBatches}
            className="px-3 py-1 rounded bg-white border border-error/30 text-error font-bold hover:bg-error/5 transition"
          >
            Retry
          </button>
        </div>
      )}

      {/* Server-Backed Table */}
      <div className="bg-white border border-border rounded-md overflow-hidden">
        {/* Controls Header */}
        <div className="p-4 border-b border-border bg-subtle/50 flex flex-col md:flex-row items-center justify-between gap-3">
          <div className="relative w-full md:w-96">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search by Batch UUID, File Name, Format, Status..."
              className="w-full pl-9 pr-3 py-2 bg-white border border-border rounded-md text-xs text-secondary placeholder-muted focus:outline-none focus:border-primary font-sans"
            />
          </div>

          <div className="flex items-center gap-2 w-full md:w-auto justify-end text-xs">
            <label htmlFor="batch-status-filter" className="text-muted font-semibold">
              Status:
            </label>
            <select
              id="batch-status-filter"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="px-3 py-2 bg-white border border-border rounded-md text-xs font-semibold text-secondary focus:outline-none focus:border-primary"
            >
              <option value="ALL">All Statuses</option>
              <option value="SUCCESS">SUCCESS</option>
              <option value="PARTIAL_SUCCESS">PARTIAL_SUCCESS</option>
              <option value="FAILED">FAILED</option>
              <option value="IN_PROGRESS">IN_PROGRESS</option>
            </select>
          </div>
        </div>

        {/* Table Body */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-subtle text-xs font-bold text-secondary uppercase tracking-wider border-b border-border">
              <tr>
                {sortableHeaders.map((col) => (
                  <th
                    key={col.key}
                    onClick={() => handleSort(col.key)}
                    className="px-4 py-3 select-none cursor-pointer hover:text-primary"
                  >
                    <div className="flex items-center gap-1.5">
                      <span>{col.label}</span>
                      {renderSortIcon(col.key)}
                    </div>
                  </th>
                ))}
                <th className="px-4 py-3">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-muted font-sans">
                    <div className="flex items-center justify-center gap-2">
                      <span className="w-4 h-4 border-2 border-primary border-t-transparent rounded-full animate-spin" />
                      <span>Querying PostgreSQL batch history...</span>
                    </div>
                  </td>
                </tr>
              ) : errorMessage ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-error font-sans">
                    Failed to load batch history from PostgreSQL.
                  </td>
                </tr>
              ) : batches.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-muted font-sans">
                    {searchTerm || statusFilter !== 'ALL'
                      ? 'No processing batches in PostgreSQL match your search or status filter.'
                      : 'No capture or CSV batches have been stored in PostgreSQL yet.'}
                  </td>
                </tr>
              ) : (
                batches.map((row) => (
                  <tr
                    key={row.batch_id}
                    onClick={() => handleInspectBatch(row)}
                    className="hover:bg-subtle/60 transition-colors cursor-pointer"
                  >
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-primary font-bold font-mono">{row.batch_id}</div>
                      {row.internal_id !== undefined && row.internal_id !== null && (
                        <div className="text-[11px] text-muted font-mono">DB #{row.internal_id}</div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-secondary font-bold font-mono truncate max-w-xs" title={row.file_name}>
                        {row.file_name}
                      </div>
                      <div className="text-[11px] text-muted font-mono uppercase">{row.file_format}</div>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <StatusBadge value={row.processing_status} size="small" />
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-secondary font-extrabold">
                        {(row.total_records ?? 0).toLocaleString()}
                      </div>
                      {row.traffic_logs_count !== undefined && (
                        <div className="text-[11px] text-muted font-mono">
                          {Number(row.traffic_logs_count).toLocaleString()} stored logs
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="flex items-center gap-1.5 font-mono text-xs">
                        <span className="text-primary font-bold">
                          {(row.processed_records ?? 0).toLocaleString()}
                        </span>
                        <span className="text-border">/</span>
                        <span className={row.failed_records > 0 ? 'text-error font-bold' : 'text-muted'}>
                          {(row.failed_records ?? 0).toLocaleString()}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <span className="text-muted text-xs">{formatTimestamp(row.submitted_at)}</span>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          handleInspectBatch(row);
                        }}
                        className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
                      >
                        <Eye className="w-3.5 h-3.5 text-muted" />
                        <span>Audit</span>
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        <div className="p-3.5 border-t border-border bg-subtle/50 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-muted">
          <div>
            Showing {totalBatches > 0 ? (currentPage - 1) * PAGE_SIZE + 1 : 0} to{' '}
            {Math.min(currentPage * PAGE_SIZE, totalBatches)} of {totalBatches.toLocaleString()} batches
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setCurrentPage((p) => Math.max(p - 1, 1))}
              disabled={currentPage === 1 || loading}
              className="p-1.5 rounded-md border border-border bg-white text-secondary hover:bg-subtle disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2 font-medium text-secondary">
              Page {currentPage} of {totalPages}
            </span>
            <button
              onClick={() => setCurrentPage((p) => Math.min(p + 1, totalPages))}
              disabled={currentPage >= totalPages || loading}
              className="p-1.5 rounded-md border border-border bg-white text-secondary hover:bg-subtle disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Audit Detail Modal */}
      <DetailModal
        isOpen={!!selectedBatch}
        onClose={() => {
          setSelectedBatch(null);
          setAuditData(null);
          setAuditError('');
        }}
        title={`Batch Audit: ${activeBatchSummary?.batch_id || ''}`}
        subtitle={`Capture File: ${activeBatchSummary?.file_name || ''} (${activeBatchSummary?.file_format || ''})`}
        data={auditData || selectedBatch}
      >
        {selectedBatch && (
          <div className="space-y-4">
            {auditError && (
              <div className="p-3 rounded-md bg-error/10 border border-error/20 text-xs text-error flex items-center gap-2">
                <AlertCircle className="w-4 h-4 flex-shrink-0" />
                <span>{auditError}</span>
              </div>
            )}

            {/* Database Batch Metrics & Child Entity Counts */}
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">STATUS</span>
                <div className="mt-1">
                  <StatusBadge value={activeBatchSummary?.processing_status} />
                </div>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">TOTAL / PARSED / FAILED</span>
                <span className="text-secondary font-bold text-sm block mt-1 font-mono">
                  {(activeBatchSummary?.total_records ?? 0).toLocaleString()} /{' '}
                  <span className="text-primary">{(activeBatchSummary?.processed_records ?? 0).toLocaleString()}</span> /{' '}
                  <span className={(activeBatchSummary?.failed_records ?? 0) > 0 ? 'text-error' : 'text-muted'}>
                    {(activeBatchSummary?.failed_records ?? 0).toLocaleString()}
                  </span>
                </span>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">TRAFFIC LOGS (DB)</span>
                <span className="text-primary font-bold text-sm block mt-1 font-mono">
                  {loadingAudit ? 'Loading...' : auditCounts ? auditCounts.traffic_logs_count.toLocaleString() : '—'}
                </span>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">DETECTION RESULTS (DB)</span>
                <span className="text-secondary font-bold text-sm block mt-1 font-mono">
                  {loadingAudit ? 'Loading...' : auditCounts ? auditCounts.detection_results_count.toLocaleString() : '—'}
                </span>
                {auditCounts && (
                  <span className="text-[11px] text-muted block mt-0.5">
                    {auditCounts.suspicious_matches_count.toLocaleString()} suspicious match(es)
                  </span>
                )}
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">ALERTS GENERATED (DB)</span>
                <span className={`font-bold text-sm block mt-1 font-mono ${auditCounts?.alerts_count > 0 ? 'text-error' : 'text-secondary'}`}>
                  {loadingAudit ? 'Loading...' : auditCounts ? auditCounts.alerts_count.toLocaleString() : '—'}
                </span>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">PROCESSING ERRORS (DB)</span>
                <span className={`font-bold text-sm block mt-1 font-mono ${auditCounts?.processing_errors_count > 0 ? 'text-error' : 'text-muted'}`}>
                  {loadingAudit ? 'Loading...' : auditCounts ? auditCounts.processing_errors_count.toLocaleString() : '—'}
                </span>
              </div>
            </div>

            <div className="flex justify-end">
              <button
                onClick={() => navigate('/traffic-logs', { state: { batchId: activeBatchSummary?.batch_id } })}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-primary/10 hover:bg-primary/20 border border-primary/20 text-primary font-bold text-xs transition"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                <span>Inspect Logs in Traffic Explorer</span>
              </button>
            </div>

            {/* Alerts Section */}
            <div className="border border-border rounded-md p-4 bg-white space-y-2.5">
              <h4 className="text-xs font-bold text-secondary uppercase tracking-wider flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-error" />
                <span>Generated Security Alerts ({auditCounts ? auditCounts.alerts_count : batchAlerts.length})</span>
              </h4>
              {loadingAudit ? (
                <p className="text-xs text-muted">Querying PostgreSQL alerts...</p>
              ) : batchAlerts.length === 0 ? (
                <p className="text-xs text-muted">No alerts generated for this batch.</p>
              ) : (
                <div className="divide-y divide-border text-xs max-h-48 overflow-y-auto">
                  {batchAlerts.map((a) => (
                    <div key={a.alert_id} className="py-2 space-y-0.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-secondary">{a.suspicious_activity}</span>
                        <span className="px-2 py-0.5 rounded bg-subtle border border-border text-[10px] font-bold">
                          {a.severity} / {a.alert_status}
                        </span>
                      </div>
                      <div className="text-[11px] text-muted font-mono">
                        Rule: {a.rule_name} | {a.source_address || 'N/A'} → {a.destination_address || 'N/A'} | {formatTimestamp(a.alert_timestamp)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Detection Results Section */}
            <div className="border border-border rounded-md p-4 bg-white space-y-2.5">
              <h4 className="text-xs font-bold text-secondary uppercase tracking-wider flex items-center gap-2">
                <Activity className="w-4 h-4 text-primary" />
                <span>Detection Results ({auditCounts ? auditCounts.detection_results_count : batchDetections.length})</span>
              </h4>
              {loadingAudit ? (
                <p className="text-xs text-muted">Querying PostgreSQL detection results...</p>
              ) : batchDetections.length === 0 ? (
                <p className="text-xs text-muted">No detection results stored for this batch.</p>
              ) : (
                <div className="divide-y divide-border text-xs max-h-48 overflow-y-auto">
                  {batchDetections.slice(0, 25).map((dr) => (
                    <div key={dr.result_id} className="py-1.5 flex items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-secondary">{dr.rule_name}</span>{' '}
                        <span className="text-[11px] text-muted font-mono">({dr.protocol})</span>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          dr.rule_match_status
                            ? 'bg-error/10 text-error border border-error/20'
                            : 'bg-subtle text-muted border border-border'
                        }`}
                      >
                        {dr.rule_match_status ? 'MATCHED' : 'UNMATCHED'}
                      </span>
                    </div>
                  ))}
                  {auditCounts && auditCounts.detection_results_count > 25 && (
                    <p className="pt-2 text-[11px] text-muted">
                      Showing top 25 of {auditCounts.detection_results_count.toLocaleString()} stored detection results (suspicious matches prioritized).
                    </p>
                  )}
                </div>
              )}
            </div>

            {/* Batch Errors Section */}
            <div className="border border-border rounded-md p-4 bg-white space-y-3">
              <h4 className="text-xs font-bold text-secondary uppercase tracking-wider flex items-center gap-2">
                <AlertCircle className="w-4 h-4 text-error" />
                <span>Ingestion Faults &amp; Validation Errors ({auditCounts ? auditCounts.processing_errors_count : batchErrors.length})</span>
              </h4>

              {loadingAudit ? (
                <p className="text-xs text-muted">Querying fault logs...</p>
              ) : batchErrors.length === 0 ? (
                <p className="text-xs text-primary font-medium">
                  Zero frame corruption or validation anomalies logged for this batch.
                </p>
              ) : (
                <div className="divide-y divide-border text-xs max-h-48 overflow-y-auto">
                  {batchErrors.map((err, idx) => (
                    <div key={err.error_id || idx} className="py-2 space-y-0.5">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-error">{err.error_type}</span>
                        <span className="text-muted text-[11px]">{formatTimestamp(err.error_timestamp)}</span>
                      </div>
                      <p className="text-muted">{err.error_message}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {batchPerformance?.available && (
              <ProcessingPerformanceComparison
                data={batchPerformance}
                batchId={activeBatchSummary?.batch_id}
              />
            )}
          </div>
        )}
      </DetailModal>
    </div>
  );
}
