import React, { useState, useEffect, useCallback } from 'react';
import {
  Eye,
  RefreshCw,
  Power,
  AlertCircle,
  CheckCircle2,
  Search,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  Shield,
} from 'lucide-react';
import DetailModal from '../components/DetailModal';
import StatusBadge from '../components/StatusBadge';
import { detectionService } from '../services/detectionService';
import { useAuth } from '../context/AuthContext';

const PAGE_SIZE = 10;

export default function DetectionRules() {
  const { isAdmin } = useAuth();

  const [rules, setRules] = useState([]);
  const [totalFiltered, setTotalFiltered] = useState(0);
  const [totalRules, setTotalRules] = useState(0);
  const [enabledCount, setEnabledCount] = useState(0);
  const [disabledCount, setDisabledCount] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);

  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('rule_id');
  const [sortDir, setSortDir] = useState('asc');

  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');
  const [actionBanner, setActionBanner] = useState(null);
  const [togglingId, setTogglingId] = useState(null);
  const [selectedRule, setSelectedRule] = useState(null);

  const fetchRules = useCallback(async () => {
    setLoading(true);
    setErrorMessage('');
    try {
      const params = {
        page: currentPage,
        limit: PAGE_SIZE,
        sort_by: sortBy,
        sort_dir: sortDir,
      };
      if (searchTerm.trim()) {
        params.search = searchTerm.trim();
      }
      if (severityFilter !== 'ALL') {
        params.severity = severityFilter;
      }
      if (stateFilter === 'ENABLED') {
        params.is_enabled = 'true';
      } else if (stateFilter === 'DISABLED') {
        params.is_enabled = 'false';
      }

      const data = await detectionService.getRulesSummary(params);
      setRules(data.items || []);
      setTotalFiltered(data.total ?? 0);
      setTotalRules(data.total_rules ?? 0);
      setEnabledCount(data.enabled_count ?? 0);
      setDisabledCount(data.disabled_count ?? 0);
      setTotalPages(data.total_pages ?? 1);
    } catch (err) {
      console.error('Failed to load detection rules:', err);
      setRules([]);
      setTotalFiltered(0);
      setTotalRules(0);
      setEnabledCount(0);
      setDisabledCount(0);
      setTotalPages(1);
      setErrorMessage(err?.message || 'Unable to fetch detection rules from PostgreSQL.');
    } finally {
      setLoading(false);
    }
  }, [currentPage, sortBy, sortDir, searchTerm, severityFilter, stateFilter]);

  useEffect(() => {
    fetchRules();
  }, [fetchRules]);

  const handleSort = (key) => {
    if (sortBy === key) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(key);
      setSortDir('asc');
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

  const handleToggleRule = async (ruleId) => {
    if (!isAdmin) return;
    setTogglingId(ruleId);
    setActionBanner(null);
    try {
      const updated = await detectionService.toggleRule(ruleId);
      setRules((prev) => prev.map((r) => (r.rule_id === ruleId ? updated : r)));
      if (selectedRule && selectedRule.rule_id === ruleId) {
        setSelectedRule(updated);
      }
      setActionBanner({
        type: 'success',
        text: `Rule "${updated.rule_name}" is now ${updated.is_enabled ? 'ENABLED' : 'DISABLED'} in PostgreSQL.`,
      });
      await fetchRules();
    } catch (err) {
      console.error('Failed to toggle rule state:', err);
      setActionBanner({
        type: 'error',
        text: err?.message || `Failed to update rule #${ruleId} in PostgreSQL.`,
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleOpenLogic = async (row) => {
    setSelectedRule(row);
    try {
      const fresh = await detectionService.getRuleById(row.rule_id);
      if (fresh) setSelectedRule(fresh);
    } catch (err) {
      console.error('Failed to fetch rule details:', err);
    }
  };

  const formatConditionSummary = (row) => {
    if (row.description) {
      const parts = [row.description];
      if (row.protocol) parts.push(`Protocol: ${row.protocol}`);
      if (row.threshold_value !== null && row.threshold_value !== undefined) {
        parts.push(`Threshold: ${row.threshold_value}`);
      }
      if (row.time_window_seconds !== null && row.time_window_seconds !== undefined) {
        parts.push(`Window: ${row.time_window_seconds}s`);
      }
      return parts.join(' | ');
    }
    return row.detection_condition || 'Not available';
  };

  const sortableHeaders = [
    { key: 'rule_id', label: 'RULE ID' },
    { key: 'rule_name', label: 'RULE NAME' },
    { key: 'protocol', label: 'PROTOCOL' },
    { key: 'severity', label: 'SEVERITY' },
    { key: 'is_enabled', label: 'STATE' },
    { key: 'threshold_value', label: 'THRESHOLD / WINDOW' },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
            THREAT DETECTION // DETECTION RULES
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            Detection Rules
          </h1>
          <p className="text-sm text-muted mt-1">
            Configured rules retrieved directly from PostgreSQL and evaluated deterministically by Suspicious Pattern Detection Engine (E2).
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={fetchRules}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
          >
            <RefreshCw className={`w-4 h-4 text-muted ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="p-5 rounded-md bg-white border border-border flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-muted uppercase tracking-wider">TOTAL CONFIGURED RULES</div>
            <div className="text-2xl font-extrabold text-secondary mt-1">
              {totalRules.toLocaleString()}
            </div>
          </div>
          <Shield className="w-6 h-6 text-primary" />
        </div>
        <div className="p-5 rounded-md bg-white border border-primary/30 flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-primary uppercase tracking-wider">ENABLED RULES (ACTIVE IN E2)</div>
            <div className="text-2xl font-extrabold text-primary mt-1">
              {enabledCount.toLocaleString()}
            </div>
          </div>
          <CheckCircle2 className="w-6 h-6 text-primary" />
        </div>
        <div className="p-5 rounded-md bg-white border border-border flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-muted uppercase tracking-wider">DISABLED RULES</div>
            <div className="text-2xl font-extrabold text-secondary mt-1">
              {disabledCount.toLocaleString()}
            </div>
          </div>
          <Power className="w-6 h-6 text-muted" />
        </div>
      </div>

      {/* API Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-md bg-error/10 border border-error/20 text-xs text-error flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
            <span className="font-medium">{errorMessage}</span>
          </div>
          <button
            onClick={fetchRules}
            className="px-3 py-1 rounded bg-white border border-error/30 text-error font-bold hover:bg-error/5 transition"
          >
            Retry
          </button>
        </div>
      )}

      {/* Toggle Feedback Banner */}
      {actionBanner && (
        <div
          className={`p-3.5 rounded-md border text-xs flex items-center justify-between gap-3 ${
            actionBanner.type === 'success'
              ? 'bg-primary/10 border-primary/20 text-primary'
              : 'bg-error/10 border-error/20 text-error'
          }`}
        >
          <div className="flex items-center gap-2">
            {actionBanner.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 flex-shrink-0" />
            ) : (
              <AlertCircle className="w-4 h-4 flex-shrink-0" />
            )}
            <span className="font-semibold">{actionBanner.text}</span>
          </div>
          <button onClick={() => setActionBanner(null)} className="underline font-bold">
            Dismiss
          </button>
        </div>
      )}

      {/* Rules Table */}
      <div className="bg-white border border-border rounded-md overflow-hidden">
        {/* Controls Header */}
        <div className="p-4 border-b border-border bg-subtle/50 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="relative w-full md:w-80">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setSearchTerm(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search by Rule ID, Name, Protocol, Activity..."
              className="w-full pl-9 pr-3 py-2 bg-white border border-border rounded-md text-xs text-secondary placeholder-muted focus:outline-none focus:border-primary"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="px-3 py-2 bg-white border border-border rounded-md text-xs font-semibold text-secondary focus:outline-none focus:border-primary"
            >
              <option value="ALL">Severity: All</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>

            <div className="flex items-center gap-1.5">
              {[
                { id: 'ALL', label: `All (${totalRules})` },
                { id: 'ENABLED', label: `Enabled (${enabledCount})` },
                { id: 'DISABLED', label: `Disabled (${disabledCount})` },
              ].map((tab) => (
                <button
                  key={tab.id}
                  onClick={() => {
                    setStateFilter(tab.id);
                    setCurrentPage(1);
                  }}
                  className={`px-3 py-1.5 rounded-md font-bold transition ${
                    stateFilter === tab.id
                      ? 'bg-primary text-white'
                      : 'bg-white border border-border text-secondary hover:bg-subtle'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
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
                <th className="px-4 py-3">DETERMINISTIC LOGIC</th>
                <th className="px-4 py-3">CONTROLS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {loading ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-muted">
                    Querying configured detection rules from PostgreSQL...
                  </td>
                </tr>
              ) : errorMessage ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-error">
                    Failed to load detection rules from PostgreSQL.
                  </td>
                </tr>
              ) : rules.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-muted">
                    {searchTerm || severityFilter !== 'ALL' || stateFilter !== 'ALL'
                      ? 'No detection rules in PostgreSQL match your current filters.'
                      : 'No detection rules are configured in PostgreSQL.'}
                  </td>
                </tr>
              ) : (
                rules.map((row) => (
                  <tr
                    key={row.rule_id}
                    onClick={() => handleOpenLogic(row)}
                    className="hover:bg-subtle/60 transition-colors cursor-pointer"
                  >
                    <td className="px-4 py-3 text-primary font-bold font-mono">{row.rule_id}</td>
                    <td className="px-4 py-3 text-secondary font-bold">{row.rule_name}</td>
                    <td className="px-4 py-3 text-secondary font-mono">{row.protocol || 'Not available'}</td>
                    <td className="px-4 py-3">
                      <StatusBadge value={row.severity} type="severity" size="small" />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge value={row.is_enabled} type="boolean" size="small" />
                    </td>
                    <td className="px-4 py-3 text-secondary font-mono">
                      {row.threshold_value ?? 'N/A'} /{' '}
                      {row.time_window_seconds !== null && row.time_window_seconds !== undefined
                        ? `${row.time_window_seconds}s`
                        : 'N/A'}
                    </td>
                    <td className="px-4 py-3 text-muted max-w-xs truncate" title={formatConditionSummary(row)}>
                      {formatConditionSummary(row)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={!isAdmin || togglingId === row.rule_id}
                          onClick={(e) => {
                            e.stopPropagation();
                            handleToggleRule(row.rule_id);
                          }}
                          className={`p-1.5 rounded-md transition disabled:opacity-40 disabled:cursor-not-allowed ${
                            row.is_enabled
                              ? 'text-primary hover:bg-primary/10'
                              : 'text-muted hover:bg-subtle'
                          }`}
                          title={
                            !isAdmin
                              ? 'Administrator permission required to modify rule state'
                              : row.is_enabled
                                ? 'Disable rule'
                                : 'Enable rule'
                          }
                        >
                          <Power className="w-4 h-4" />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleOpenLogic(row);
                          }}
                          className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
                        >
                          <Eye className="w-3.5 h-3.5 text-muted" />
                          <span>Logic</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination Footer */}
        <div className="p-3.5 border-t border-border bg-subtle/50 flex items-center justify-between text-xs text-muted">
          <span>
            Showing {totalFiltered > 0 ? (currentPage - 1) * PAGE_SIZE + 1 : 0} to{' '}
            {Math.min(currentPage * PAGE_SIZE, totalFiltered)} of {totalFiltered.toLocaleString()} rules
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
              disabled={currentPage === 1 || loading}
              className="p-1.5 rounded-md border border-border bg-white text-secondary hover:bg-subtle disabled:opacity-40"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span className="px-2 font-medium text-secondary">
              Page {currentPage} of {totalPages}
            </span>
            <button
              type="button"
              onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
              disabled={currentPage >= totalPages || loading}
              className="p-1.5 rounded-md border border-border bg-white text-secondary hover:bg-subtle disabled:opacity-40"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Logic Detail Modal */}
      <DetailModal
        isOpen={!!selectedRule}
        onClose={() => setSelectedRule(null)}
        title={`Rule Logic: ${selectedRule?.rule_name || ''}`}
        subtitle={`Database Rule ID: ${selectedRule?.rule_id || ''} | Protocol: ${selectedRule?.protocol || 'Not available'}`}
        data={selectedRule}
      >
        {selectedRule && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-3 text-xs">
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">ACTIVE STATE (DB)</span>
                <div className="mt-1">
                  <StatusBadge value={selectedRule.is_enabled} type="boolean" />
                </div>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">CONFIGURED SEVERITY</span>
                <div className="mt-1">
                  <StatusBadge value={selectedRule.severity} type="severity" />
                </div>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">E2 ALGORITHM</span>
                <p className="text-secondary font-bold font-mono text-xs mt-1">
                  {selectedRule.algorithm || 'Not available'}
                </p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">THRESHOLD VALUE</span>
                <p className="text-secondary font-bold font-mono text-sm mt-1">
                  {selectedRule.threshold_value ?? 'Not available'}
                </p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">TIME WINDOW</span>
                <p className="text-secondary font-bold font-mono text-sm mt-1">
                  {selectedRule.time_window_seconds !== null && selectedRule.time_window_seconds !== undefined
                    ? `${selectedRule.time_window_seconds} seconds`
                    : 'Not available'}
                </p>
              </div>
              <div className="p-3 rounded-md bg-subtle border border-border">
                <span className="text-muted block text-[11px]">DB EVALUATIONS / MATCHES</span>
                <p className="text-secondary font-bold font-mono text-xs mt-1">
                  {selectedRule.evaluations_count !== undefined
                    ? `${Number(selectedRule.evaluations_count).toLocaleString()} evals / ${Number(selectedRule.matches_count ?? 0).toLocaleString()} matches`
                    : 'Not available'}
                </p>
              </div>
            </div>

            <div className="p-4 rounded-md border border-border bg-white space-y-2">
              <span className="text-xs font-bold text-secondary uppercase tracking-wider block">
                Suspicious Activity Description
              </span>
              <p className="text-xs text-secondary leading-relaxed">
                {selectedRule.suspicious_activity || selectedRule.description || 'Not available'}
              </p>
            </div>

            <div className="p-4 rounded-md border border-border bg-white space-y-2">
              <span className="text-xs font-bold text-secondary uppercase tracking-wider block">
                Stored Detection Condition (PostgreSQL detection_condition)
              </span>
              <pre className="p-3 rounded-md bg-subtle text-secondary font-mono text-xs overflow-x-auto">
                {selectedRule.parsed_condition !== undefined && selectedRule.parsed_condition !== null
                  ? typeof selectedRule.parsed_condition === 'string'
                    ? selectedRule.parsed_condition
                    : JSON.stringify(selectedRule.parsed_condition, null, 2)
                  : selectedRule.detection_condition || 'Not available'}
              </pre>
            </div>

            <div className="p-3 rounded-md bg-subtle/50 border border-border text-[11px] text-muted">
              Rule UUID / Created &amp; Updated Timestamps: Not available (not stored in current PostgreSQL{' '}
              <code className="font-mono">detection_rules</code> table schema).
            </div>
          </div>
        )}
      </DetailModal>
    </div>
  );
}
