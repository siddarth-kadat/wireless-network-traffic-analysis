import React, { useState, useEffect, useCallback } from 'react';
import { useLocation } from 'react-router-dom';
import {
  Search,
  Eye,
  RefreshCw,
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  Filter,
} from 'lucide-react';
import DetailModal from '../components/DetailModal';
import StatusBadge from '../components/StatusBadge';
import { detectionService } from '../services/detectionService';
import { batchService } from '../services/batchService';

const PAGE_SIZE = 25;

export default function DetectionResults() {
  const location = useLocation();
  const initialBatchId = location.state?.batchId || 'ALL';

  const [results, setResults] = useState([]);
  const [totalResults, setTotalResults] = useState(0);
  const [allTotal, setAllTotal] = useState(0);
  const [matchedTotal, setMatchedTotal] = useState(0);
  const [unmatchedTotal, setUnmatchedTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);

  const [batches, setBatches] = useState([]);
  const [batchFilter, setBatchFilter] = useState(initialBatchId);
  const [suspiciousFilter, setSuspiciousFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState('detection_time');
  const [sortDir, setSortDir] = useState('desc');

  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');
  const [selectedResult, setSelectedResult] = useState(null);

  useEffect(() => {
    let active = true;
    batchService
      .getBatches('ALL', true)
      .then((list) => {
        if (active && Array.isArray(list)) {
          setBatches(list);
        }
      })
      .catch(() => {
        if (active) setBatches([]);
      });
    return () => {
      active = false;
    };
  }, []);

  const fetchResults = useCallback(async () => {
    setLoading(true);
    setErrorMessage('');
    try {
      const params = {
        page: currentPage,
        limit: PAGE_SIZE,
        sort_by: sortBy,
        sort_dir: sortDir,
      };
      if (batchFilter && batchFilter !== 'ALL') {
        params.batch_id = batchFilter;
      }
      if (suspiciousFilter === 'TRUE') {
        params.matchStatus = 'true';
      } else if (suspiciousFilter === 'FALSE') {
        params.matchStatus = 'false';
      }
      if (searchTerm && searchTerm.trim()) {
        params.search = searchTerm.trim();
      }

      const data = await detectionService.getDetectionResults(params);
      setResults(data.items || []);
      setTotalResults(data.total ?? 0);
      setAllTotal(data.all_total ?? data.total ?? 0);
      setMatchedTotal(data.matched_total ?? 0);
      setUnmatchedTotal(data.unmatched_total ?? 0);
      setTotalPages(data.total_pages ?? 1);
    } catch (err) {
      console.error('Failed to load detection results:', err);
      setResults([]);
      setTotalResults(0);
      setAllTotal(0);
      setMatchedTotal(0);
      setUnmatchedTotal(0);
      setTotalPages(1);
      setErrorMessage(err?.message || 'Unable to fetch detection results from PostgreSQL.');
    } finally {
      setLoading(false);
    }
  }, [currentPage, sortBy, sortDir, batchFilter, suspiciousFilter, searchTerm]);

  useEffect(() => {
    fetchResults();
  }, [fetchResults]);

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

  const formatTimestamp = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString();
  };

  const formatEvidenceSummary = (row) => {
    const ev = row.evidence_data;
    if (!ev) {
      if (row.observed_value !== null && row.observed_value !== undefined) {
        return `observed=${row.observed_value}${row.threshold_value !== null && row.threshold_value !== undefined ? ` / threshold=${row.threshold_value}` : ''}`;
      }
      return 'No evidence recorded';
    }
    if (typeof ev === 'string') return ev;
    if (typeof ev === 'object') {
      if (ev.reason) return ev.reason;
      if (ev.description) return ev.description;
      if (ev.summary) return ev.summary;
      if (ev.message) return ev.message;
      const parts = [];
      if (ev.algorithm) parts.push(ev.algorithm);
      if (row.observed_value !== null && row.observed_value !== undefined) {
        parts.push(`observed=${row.observed_value}`);
      }
      if (row.threshold_value !== null && row.threshold_value !== undefined) {
        parts.push(`threshold=${row.threshold_value}`);
      }
      if (parts.length > 0) return parts.join(' | ');
      return JSON.stringify(ev);
    }
    return String(ev);
  };

  const sortableHeaders = [
    { key: 'result_id', label: 'RESULT ID' },
    { key: 'detection_time', label: 'TIMESTAMP' },
    { key: 'batch_id', label: 'BATCH' },
    { key: 'rule_name', label: 'RULE' },
    { key: 'log_id', label: 'LOG ID', sortable: false },
    { key: 'rule_match_status', label: 'VERDICT' },
    { key: 'alert_severity', label: 'ALERT SEVERITY', sortable: false },
    { key: 'evidence_summary', label: 'EVIDENCE SUMMARY', sortable: false },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
            THREAT DETECTION // DETECTION RESULTS
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            Detection Results
          </h1>
          <p className="text-sm text-muted mt-1">
            Deterministic E2 evaluations stored in PostgreSQL comparing traffic records against enabled detection rules.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={fetchResults}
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
            onClick={fetchResults}
            className="px-3 py-1 rounded bg-white border border-error/30 text-error font-bold hover:bg-error/5 transition"
          >
            Retry
          </button>
        </div>
      )}

      {/* Verdict Tabs */}
      <div className="flex flex-wrap items-center gap-2">
        {[
          { id: 'ALL', label: 'All Evaluations', count: allTotal },
          { id: 'TRUE', label: 'Suspicious Matches Only', count: matchedTotal },
          { id: 'FALSE', label: 'Unmatched / Nominal', count: unmatchedTotal },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => {
              setSuspiciousFilter(tab.id);
              setCurrentPage(1);
            }}
            className={`px-4 py-1.5 rounded-full text-xs font-bold transition flex items-center gap-2 ${
              suspiciousFilter === tab.id
                ? 'bg-primary text-white'
                : 'bg-white hover:bg-subtle border border-border text-secondary'
            }`}
          >
            <span>{tab.label}</span>
            <span
              className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono ${
                suspiciousFilter === tab.id
                  ? 'bg-white/20 text-white'
                  : 'bg-subtle text-muted border border-border'
              }`}
            >
              {tab.count.toLocaleString()}
            </span>
          </button>
        ))}
      </div>

      {/* Main Server-Backed Table */}
      <div className="bg-white border border-border rounded-md overflow-hidden">
        {/* Search & Batch Filter Header */}
        <div className="p-4 border-b border-border bg-subtle/50 flex flex-col lg:flex-row items-center justify-between gap-3">
          <div className="relative w-full lg:w-96">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search Result UUID, Log UUID, Batch, Rule, IP, Evidence..."
              className="w-full pl-9 pr-3 py-2 bg-white border border-border rounded-md text-xs text-secondary placeholder-muted focus:outline-none focus:border-primary font-sans"
            />
          </div>

          <div className="flex items-center gap-2 w-full lg:w-auto justify-end text-xs">
            <Filter className="w-3.5 h-3.5 text-muted" />
            <label htmlFor="detection-batch-filter" className="text-muted font-semibold whitespace-nowrap">
              Batch:
            </label>
            <select
              id="detection-batch-filter"
              value={batchFilter}
              onChange={(e) => {
                setBatchFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="px-3 py-2 bg-white border border-border rounded-md text-xs font-mono text-secondary focus:outline-none focus:border-primary max-w-xs"
            >
              <option value="ALL">All Batches</option>
              {batches.map((b) => (
                <option key={b.batch_id} value={b.batch_id}>
                  #{b.internal_id} — {b.file_name} ({b.file_format}) [{String(b.batch_id).slice(0, 8)}]
                </option>
              ))}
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
                    onClick={() => col.sortable !== false && handleSort(col.key)}
                    className={`px-4 py-3 select-none ${
                      col.sortable !== false ? 'cursor-pointer hover:text-primary' : ''
                    }`}
                  >
                    <div className="flex items-center gap-1.5">
                      <span>{col.label}</span>
                      {col.sortable !== false && renderSortIcon(col.key)}
                    </div>
                  </th>
                ))}
                <th className="px-4 py-3">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {loading ? (
                <tr>
                  <td colSpan={9} className="px-4 py-12 text-center text-muted font-sans">
                    <div className="flex items-center justify-center gap-2">
                      <span className="w-4 h-4 border-2 border-primary border-t-transparent rounded-full animate-spin" />
                      <span>Querying PostgreSQL detection results...</span>
                    </div>
                  </td>
                </tr>
              ) : errorMessage ? (
                <tr>
                  <td colSpan={9} className="px-4 py-12 text-center text-error font-sans">
                    Failed to load detection results from PostgreSQL.
                  </td>
                </tr>
              ) : results.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-12 text-center text-muted font-sans">
                    {searchTerm || batchFilter !== 'ALL' || suspiciousFilter !== 'ALL'
                      ? 'No detection results in PostgreSQL match the current filters.'
                      : 'No detection results have been recorded in PostgreSQL yet.'}
                  </td>
                </tr>
              ) : (
                results.map((row) => (
                  <tr
                    key={row.result_id}
                    onClick={() => setSelectedResult(row)}
                    className="hover:bg-subtle/60 transition-colors cursor-pointer"
                  >
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-primary font-bold font-mono">{row.result_id}</div>
                      {row.internal_id !== undefined && row.internal_id !== null && (
                        <div className="text-[11px] text-muted font-mono">DB #{row.internal_id}</div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-secondary whitespace-nowrap">
                      <span className="text-muted text-xs">{formatTimestamp(row.detection_timestamp)}</span>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="font-mono font-bold text-secondary truncate max-w-[160px]" title={row.batch_file_name || ''}>
                        {row.batch_file_name || '—'}
                      </div>
                      <div className="text-[11px] text-muted font-mono uppercase">
                        {row.batch_file_format || '—'}
                        {row.batch_id ? ` · ${String(row.batch_id).slice(0, 8)}` : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="font-bold text-secondary">{row.rule_name || `Rule #${row.rule_id}`}</div>
                      <div className="text-[11px] text-muted font-mono">Rule #{row.rule_id}</div>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-secondary font-mono text-xs">{row.log_id}</div>
                      {(row.source_address || row.destination_address) && (
                        <div className="text-[11px] text-muted font-mono">
                          {row.source_address || 'N/A'} → {row.destination_address || 'N/A'}
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold border ${
                          row.rule_match_status
                            ? 'bg-error/10 text-error border-error/20'
                            : 'bg-subtle text-muted border-border'
                        }`}
                      >
                        {row.rule_match_status ? 'MATCHED' : 'UNMATCHED'}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      {row.alert_id ? (
                        <div className="space-y-0.5">
                          <StatusBadge value={row.alert_severity} type="severity" size="small" />
                          <div className="text-[10px] text-muted font-mono">{row.alert_status}</div>
                        </div>
                      ) : (
                        <span className="text-muted text-[11px]">No Alert</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <div className="text-xs text-secondary max-w-xs truncate" title={formatEvidenceSummary(row)}>
                        {formatEvidenceSummary(row)}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-secondary">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedResult(row);
                        }}
                        className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
                      >
                        <Eye className="w-3.5 h-3.5 text-muted" />
                        <span>Evidence</span>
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
            Showing {totalResults > 0 ? (currentPage - 1) * PAGE_SIZE + 1 : 0} to{' '}
            {Math.min(currentPage * PAGE_SIZE, totalResults)} of {totalResults.toLocaleString()} results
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

      {/* Evidence Detail Modal */}
      <DetailModal
        isOpen={!!selectedResult}
        onClose={() => setSelectedResult(null)}
        title={`E2 Detection Evidence: ${selectedResult?.result_id}`}
        subtitle={`Rule #${selectedResult?.rule_id}: ${selectedResult?.rule_name || ''}`}
        data={selectedResult}
      >
        {selectedResult && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">RULE MATCH VERDICT</span>
                <div className="mt-1">
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-xs font-bold border inline-block ${
                      selectedResult.rule_match_status
                        ? 'bg-error/10 text-error border-error/20'
                        : 'bg-white text-muted border-border'
                    }`}
                  >
                    {selectedResult.rule_match_status ? 'MATCHED (SUSPICIOUS)' : 'UNMATCHED (NOMINAL)'}
                  </span>
                </div>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">E4 ALERT SEVERITY</span>
                <div className="mt-1">
                  {selectedResult.alert_id ? (
                    <div className="flex items-center gap-2">
                      <StatusBadge value={selectedResult.alert_severity} type="severity" />
                      <span className="text-[11px] text-muted font-mono">({selectedResult.alert_status})</span>
                    </div>
                  ) : (
                    <span className="text-muted text-xs">No alert generated</span>
                  )}
                </div>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">OBSERVED / THRESHOLD</span>
                <p className="text-secondary font-bold font-mono text-sm mt-1">
                  {selectedResult.observed_value ?? '—'} / {selectedResult.threshold_value ?? '—'}
                </p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">BATCH</span>
                <p className="text-secondary font-bold font-mono text-xs mt-1 truncate" title={selectedResult.batch_id || ''}>
                  {selectedResult.batch_file_name || '—'} ({selectedResult.batch_file_format || '—'})
                </p>
                <p className="text-[11px] text-muted font-mono truncate">{selectedResult.batch_id || '—'}</p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">ASSOCIATED LOG UUID</span>
                <p className="text-secondary font-bold font-mono text-xs mt-1 break-all">{selectedResult.log_id}</p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">DETECTION TIMESTAMP</span>
                <p className="text-secondary font-bold text-xs mt-1">
                  {formatTimestamp(selectedResult.detection_timestamp)}
                </p>
              </div>
            </div>

            {selectedResult.alert_id && (
              <div className="p-3 rounded-md bg-error/5 border border-error/20 text-xs flex items-center justify-between">
                <span className="font-bold text-secondary">Linked E4 Alert UUID:</span>
                <span className="font-mono text-error font-bold">{selectedResult.alert_id}</span>
              </div>
            )}

            <div className="p-4 rounded-md border border-border bg-white space-y-2">
              <span className="text-xs font-bold text-secondary uppercase tracking-wider block">
                Stored E2 Detection Evidence
              </span>
              <pre className="p-3 rounded-md bg-subtle text-secondary font-mono text-xs overflow-x-auto">
                {selectedResult.evidence_data !== null && selectedResult.evidence_data !== undefined
                  ? JSON.stringify(selectedResult.evidence_data, null, 2)
                  : 'null (no evidence JSON stored)'}
              </pre>
            </div>
          </div>
        )}
      </DetailModal>
    </div>
  );
}
