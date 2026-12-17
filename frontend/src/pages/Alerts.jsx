import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  AlertCircle,
  Search,
  Clock,
  Download,
  Shield,
  ExternalLink,
  ChevronLeft,
  ChevronRight,
  Info,
  RefreshCw,
  CheckCircle2,
  Eye,
  XCircle,
  ArrowUpDown,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import { alertService } from '../services/alertService';

const PAGE_SIZE = 10;

export default function Alerts() {
  const navigate = useNavigate();

  const [alerts, setAlerts] = useState([]);
  const [totalFiltered, setTotalFiltered] = useState(0);
  const [totalAlerts, setTotalAlerts] = useState(0);
  const [severityCounts, setSeverityCounts] = useState({
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  });
  const [statusCounts, setStatusCounts] = useState({
    NEW: 0,
    INVESTIGATING: 0,
    ACKNOWLEDGED: 0,
    ESCALATED: 0,
    RESOLVED: 0,
    FALSE_POSITIVE: 0,
  });
  const [unackCriticals, setUnackCriticals] = useState(0);
  const [totalPages, setTotalPages] = useState(1);
  const [currentPage, setCurrentPage] = useState(1);

  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');
  const [actionBanner, setActionBanner] = useState(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  const [selectedAlert, setSelectedAlert] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [timeRange, setTimeRange] = useState('all');
  const [activeTab, setActiveTab] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [sortDir, setSortDir] = useState('desc');
  const [autoSync, setAutoSync] = useState(false);
  const [exporting, setExporting] = useState(false);

  const fetchAlerts = useCallback(
    async ({ silent = false } = {}) => {
      if (!silent) setLoading(true);
      setErrorMessage('');
      try {
        const params = {
          page: currentPage,
          limit: PAGE_SIZE,
          sort_by: 'alert_timestamp',
          sort_dir: sortDir,
          time_range: timeRange,
        };
        if (severityFilter !== 'ALL') {
          params.severity = severityFilter;
        }
        if (activeTab !== 'ALL') {
          params.status = activeTab;
        }
        if (searchQuery.trim()) {
          params.search = searchQuery.trim();
        }

        const res = await alertService.getAlerts(params);
        const items = res.items || [];
        setAlerts(items);
        setTotalFiltered(res.total ?? items.length);
        setTotalAlerts(res.total_alerts ?? res.total ?? items.length);
        setSeverityCounts(res.severity_counts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 });
        setStatusCounts(
          res.status_counts || {
            NEW: 0,
            INVESTIGATING: 0,
            ACKNOWLEDGED: 0,
            ESCALATED: 0,
            RESOLVED: 0,
            FALSE_POSITIVE: 0,
          }
        );
        setUnackCriticals(res.unacknowledged_criticals ?? 0);
        setTotalPages(res.total_pages ?? 1);

        setSelectedAlert((prev) => {
          if (items.length === 0) return null;
          if (!prev) return items[0];
          return items.find((item) => item.alert_id === prev.alert_id) || items[0];
        });
      } catch (err) {
        console.error('Failed to fetch alerts from PostgreSQL:', err);
        setAlerts([]);
        setTotalFiltered(0);
        setTotalAlerts(0);
        setTotalPages(1);
        setSelectedAlert(null);
        setErrorMessage(err?.message || 'Unable to fetch security alerts from PostgreSQL.');
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [currentPage, sortDir, timeRange, severityFilter, activeTab, searchQuery]
  );

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  useEffect(() => {
    if (!autoSync) return undefined;
    const timer = setInterval(() => {
      fetchAlerts({ silent: true });
    }, 5000);
    return () => clearInterval(timer);
  }, [autoSync, fetchAlerts]);

  const handleSelectAlert = async (row) => {
    setSelectedAlert(row);
    try {
      const fresh = await alertService.getAlertById(row.alert_id);
      if (fresh) {
        setSelectedAlert(fresh);
      }
    } catch (err) {
      console.error('Failed to refresh selected alert:', err);
    }
  };

  const handleUpdateStatus = async (alertId, newStatus) => {
    setUpdatingStatus(true);
    setActionBanner(null);
    try {
      const updated = await alertService.updateAlertStatus(alertId, newStatus);
      setSelectedAlert(updated);
      setAlerts((prev) => prev.map((a) => (a.alert_id === alertId ? updated : a)));
      setActionBanner({
        type: 'success',
        text: `Alert ${alertId.slice(0, 8)} updated to ${updated.alert_status} in PostgreSQL.`,
      });
      await fetchAlerts({ silent: true });
    } catch (err) {
      setActionBanner({
        type: 'error',
        text: err?.message || `Failed to update alert ${alertId} in PostgreSQL.`,
      });
    } finally {
      setUpdatingStatus(false);
    }
  };

  const handleExport = async (format) => {
    setExporting(true);
    setActionBanner(null);
    try {
      const params = { time_range: timeRange };
      if (severityFilter !== 'ALL') params.severity = severityFilter;
      if (activeTab !== 'ALL') params.status = activeTab;
      if (searchQuery.trim()) params.search = searchQuery.trim();

      const blob = await alertService.exportAlerts(params, format);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = format === 'stix' ? 'netwatch_alerts_stix.json' : 'netwatch_alerts.csv';
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      setActionBanner({
        type: 'error',
        text: err?.message || 'Failed to export alerts from PostgreSQL.',
      });
    } finally {
      setExporting(false);
    }
  };

  const formatTimestamp = (iso) => {
    if (!iso) return 'Not available';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString();
  };

  const investigatingCount =
    (statusCounts.INVESTIGATING || 0) + (statusCounts.ACKNOWLEDGED || 0);
  const resolvedCount =
    (statusCounts.RESOLVED || 0) + (statusCounts.FALSE_POSITIVE || 0);

  const detEvidence =
    selectedAlert?.detection_evidence ||
    selectedAlert?.alert_details?.detection_evidence ||
    null;
  const wirelessMeta = selectedAlert?.wireless || null;

  return (
    <div className="space-y-6">
      {/* Top Header Strip */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-primary font-bold tracking-wider uppercase mb-1">
            THREAT DETECTION // ALERT MANAGEMENT
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            Alert Management
          </h1>
          <p className="text-sm text-muted mt-1">
            Live incident investigation and triage queue persisted by Alert Generation Engine (E4) through E3 in PostgreSQL
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div
            className={`px-3.5 py-1.5 rounded-full border text-xs font-bold flex items-center gap-2 ${
              unackCriticals > 0
                ? 'bg-error/10 border-error/20 text-error'
                : 'bg-subtle border-border text-muted'
            }`}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                unackCriticals > 0 ? 'bg-error animate-pulse' : 'bg-muted'
              }`}
            />
            <span>{unackCriticals.toLocaleString()} UNACKNOWLEDGED CRITICALS</span>
          </div>

          <button
            type="button"
            onClick={() => setAutoSync((prev) => !prev)}
            className={`px-3 py-1.5 rounded-md border text-xs font-medium transition ${
              autoSync
                ? 'bg-primary/10 border-primary/30 text-primary font-bold'
                : 'bg-subtle border-border text-secondary hover:bg-white'
            }`}
          >
            Auto-Sync (5s): {autoSync ? 'ON' : 'OFF'}
          </button>

          <button
            type="button"
            onClick={() => fetchAlerts()}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-white hover:bg-subtle border border-border text-secondary text-xs font-bold transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-muted ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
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
            onClick={() => fetchAlerts()}
            className="px-3 py-1 rounded bg-white border border-error/30 text-error font-bold hover:bg-error/5 transition"
          >
            Retry
          </button>
        </div>
      )}

      {/* Action Confirmation / Error Banner */}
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
          <button
            onClick={() => setActionBanner(null)}
            className="text-xs underline font-bold"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* 5 Summary Metric Boxes (Live PostgreSQL Counts) */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
        <div className="p-5 rounded-md bg-white border border-border flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-muted uppercase tracking-wider">TOTAL ALERTS</div>
            <div className="text-2xl font-extrabold text-secondary mt-1">
              {totalAlerts.toLocaleString()}
            </div>
          </div>
          <Shield className="w-6 h-6 text-primary" />
        </div>

        <div className="p-5 rounded-md bg-white border border-error/30 flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-error uppercase tracking-wider flex items-center gap-1.5">
              <span>CRITICAL</span>
              <span className="w-2 h-2 rounded-full bg-error" />
            </div>
            <div className="text-2xl font-extrabold text-error mt-1">
              {(severityCounts.CRITICAL ?? 0).toLocaleString()}
            </div>
          </div>
          <AlertTriangle className="w-6 h-6 text-error" />
        </div>

        <div className="p-5 rounded-md bg-white border border-tertiary/30 flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-tertiary uppercase tracking-wider">HIGH</div>
            <div className="text-2xl font-extrabold text-tertiary mt-1">
              {(severityCounts.HIGH ?? 0).toLocaleString()}
            </div>
          </div>
          <AlertTriangle className="w-6 h-6 text-tertiary" />
        </div>

        <div className="p-5 rounded-md bg-white border border-amber-300 flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-amber-700 uppercase tracking-wider">MEDIUM</div>
            <div className="text-2xl font-extrabold text-amber-700 mt-1">
              {(severityCounts.MEDIUM ?? 0).toLocaleString()}
            </div>
          </div>
          <Clock className="w-6 h-6 text-amber-600" />
        </div>

        <div className="p-5 rounded-md bg-white border border-primary/30 flex items-center justify-between">
          <div>
            <div className="text-xs font-bold text-primary uppercase tracking-wider">LOW</div>
            <div className="text-2xl font-extrabold text-primary mt-1">
              {(severityCounts.LOW ?? 0).toLocaleString()}
            </div>
          </div>
          <Info className="w-6 h-6 text-primary" />
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="p-4 rounded-md bg-white border border-border flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex flex-wrap items-center gap-3 flex-1">
          {/* Search Input */}
          <div className="relative w-64">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setCurrentPage(1);
              }}
              placeholder="Search Alert ID, Rule, IP, MAC..."
              className="w-full pl-9 pr-3 py-2 bg-white border border-border rounded-md text-xs text-secondary placeholder-muted focus:outline-none focus:border-primary"
            />
          </div>

          {/* Time Range Filter */}
          <select
            value={timeRange}
            onChange={(e) => {
              setTimeRange(e.target.value);
              setCurrentPage(1);
            }}
            className="px-3 py-2 rounded-md bg-white border border-border text-secondary text-xs focus:outline-none focus:border-primary"
          >
            <option value="all">All Time</option>
            <option value="1h">Last 1 Hour</option>
            <option value="24h">Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
          </select>

          {/* Severity Filter */}
          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setCurrentPage(1);
            }}
            className="px-3 py-2 rounded-md bg-white border border-border text-secondary text-xs focus:outline-none focus:border-primary"
          >
            <option value="ALL">Severity: All</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          {/* Status Tabs */}
          <div className="flex flex-wrap items-center gap-1.5 pl-3 border-l border-border">
            {[
              { id: 'ALL', label: `ALL (${totalAlerts.toLocaleString()})` },
              { id: 'NEW', label: `New (${(statusCounts.NEW ?? 0).toLocaleString()})` },
              { id: 'INVESTIGATING', label: `Investigating (${investigatingCount.toLocaleString()})` },
              { id: 'ESCALATED', label: `Escalated (${(statusCounts.ESCALATED ?? 0).toLocaleString()})` },
              { id: 'RESOLVED', label: `Resolved (${resolvedCount.toLocaleString()})` },
            ].map((tab) => (
              <button
                key={tab.id}
                onClick={() => {
                  setActiveTab(tab.id);
                  setCurrentPage(1);
                }}
                className={`px-3 py-1.5 rounded-md text-xs font-bold transition ${
                  activeTab === tab.id
                    ? 'bg-primary text-white'
                    : 'bg-subtle hover:bg-subtle/80 text-secondary'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {/* Real Export Buttons */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={exporting || totalAlerts === 0}
            onClick={() => handleExport('csv')}
            className="flex items-center gap-1.5 px-3 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary text-xs font-bold transition disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5 text-muted" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            disabled={exporting || totalAlerts === 0}
            onClick={() => handleExport('stix')}
            className="flex items-center gap-1.5 px-3 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary text-xs font-bold transition disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5 text-muted" />
            <span>Export STIX</span>
          </button>
        </div>
      </div>

      {/* Master-Detail Split Screen Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Triage Queue Table */}
        <div className="lg:col-span-5 space-y-4">
          <div className="bg-white border border-border rounded-md overflow-hidden">
            <div className="p-4 border-b border-border bg-subtle/50 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-primary" />
                <span className="text-xs font-bold text-secondary tracking-wider uppercase">
                  TRIAGE QUEUE
                </span>
                <span className="px-2 py-0.5 rounded-full bg-primary/10 text-primary text-[10px] font-bold">
                  {totalFiltered.toLocaleString()} total
                </span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setSortDir((prev) => (prev === 'desc' ? 'asc' : 'desc'));
                  setCurrentPage(1);
                }}
                className="flex items-center gap-1 text-[11px] text-muted hover:text-secondary font-medium"
              >
                <ArrowUpDown className="w-3 h-3" />
                <span>TIME ({sortDir.toUpperCase()})</span>
              </button>
            </div>

            <div className="divide-y divide-border max-h-[600px] overflow-y-auto">
              {loading ? (
                <div className="p-10 text-center text-xs text-muted">
                  Loading security alerts from PostgreSQL...
                </div>
              ) : alerts.length === 0 ? (
                <div className="p-10 text-center text-xs text-muted">
                  {errorMessage
                    ? 'Unable to display alerts because the PostgreSQL API request failed.'
                    : 'No security alerts found in PostgreSQL matching your current filters.'}
                </div>
              ) : (
                alerts.map((row) => {
                  const isSelected = selectedAlert?.alert_id === row.alert_id;
                  return (
                    <div
                      key={row.alert_id}
                      onClick={() => handleSelectAlert(row)}
                      className={`p-4 cursor-pointer transition select-none ${
                        isSelected
                          ? 'bg-subtle/80 border-l-4 border-l-primary'
                          : 'hover:bg-subtle/40 border-l-4 border-l-transparent'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="space-y-1 min-w-0">
                          <div className="flex items-center gap-2 text-xs">
                            <span className="font-bold font-mono text-primary truncate">
                              {String(row.alert_id).slice(0, 8)}…
                            </span>
                            <span className="text-muted">/</span>
                            <span className="text-muted font-mono truncate">
                              {row.result_id ? `${String(row.result_id).slice(0, 8)}…` : 'Not available'}
                            </span>
                          </div>
                          <h4 className="text-sm font-bold text-secondary leading-snug">
                            {row.alert_type || row.suspicious_activity || 'Security Alert'}
                          </h4>
                          <p className="text-xs text-muted truncate">
                            {row.rule_name || `Rule #${row.rule_id}`}
                          </p>
                          <p className="text-[11px] text-muted font-mono truncate">
                            {row.source_address || row.source_mac || 'N/A'} →{' '}
                            {row.destination_address || row.destination_mac || 'N/A'}
                          </p>
                        </div>

                        <div className="text-right space-y-1.5 flex-shrink-0">
                          <StatusBadge value={row.severity} type="severity" size="small" />
                          <div className="text-[11px] text-muted">
                            {formatTimestamp(row.alert_timestamp)}
                          </div>
                          <StatusBadge value={row.status} type="status" size="small" />
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Real Server Pagination Controls */}
            <div className="p-3.5 border-t border-border bg-subtle/50 flex items-center justify-between text-xs text-muted">
              <span>
                Showing {totalFiltered > 0 ? (currentPage - 1) * PAGE_SIZE + 1 : 0}–
                {Math.min(currentPage * PAGE_SIZE, totalFiltered)} of {totalFiltered.toLocaleString()}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  disabled={currentPage === 1 || loading}
                  className="p-1 rounded-md border border-border bg-white hover:bg-subtle disabled:opacity-40"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <span className="px-2 font-semibold text-secondary">
                  Page {currentPage} of {totalPages}
                </span>
                <button
                  type="button"
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  disabled={currentPage >= totalPages || loading}
                  className="p-1 rounded-md border border-border bg-white hover:bg-subtle disabled:opacity-40"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Live Inspector Detail Panel */}
        <div className="lg:col-span-7">
          {!selectedAlert ? (
            <div className="bg-white border border-border rounded-md p-10 text-center text-xs text-muted">
              {loading
                ? 'Loading alert details...'
                : 'Select an alert from the triage queue to inspect its database provenance and threat evidence.'}
            </div>
          ) : (
            <div className="bg-white border border-border rounded-md p-6 space-y-5">
              {/* Header: Alert UUID, Badges, Actions */}
              <div className="border-b border-border pb-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-extrabold font-mono text-secondary break-all">
                      {selectedAlert.alert_id}
                    </span>
                    <StatusBadge value={selectedAlert.severity} type="severity" />
                    <span className="px-2.5 py-1 rounded-full bg-subtle border border-border text-secondary text-xs font-bold">
                      STATUS: {selectedAlert.alert_status}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={updatingStatus}
                      onClick={() => handleUpdateStatus(selectedAlert.alert_id, 'INVESTIGATING')}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-primary hover:bg-primary-hover text-white font-bold text-xs transition disabled:opacity-50"
                    >
                      <Eye className="w-3.5 h-3.5" />
                      <span>Investigating</span>
                    </button>
                    <button
                      type="button"
                      disabled={updatingStatus}
                      onClick={() => handleUpdateStatus(selectedAlert.alert_id, 'ESCALATED')}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-tertiary hover:bg-tertiary-hover text-white font-bold text-xs transition disabled:opacity-50"
                    >
                      <AlertTriangle className="w-3.5 h-3.5" />
                      <span>Escalate</span>
                    </button>
                    <button
                      type="button"
                      disabled={updatingStatus}
                      onClick={() => handleUpdateStatus(selectedAlert.alert_id, 'RESOLVED')}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition disabled:opacity-50"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-primary" />
                      <span>Resolve</span>
                    </button>
                    <button
                      type="button"
                      disabled={updatingStatus}
                      onClick={() => handleUpdateStatus(selectedAlert.alert_id, 'FALSE_POSITIVE')}
                      className="flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition disabled:opacity-50"
                    >
                      <XCircle className="w-3.5 h-3.5 text-muted" />
                      <span>False Pos.</span>
                    </button>
                  </div>
                </div>

                <div>
                  <h2 className="text-xl font-extrabold text-secondary tracking-tight">
                    {selectedAlert.alert_type || selectedAlert.suspicious_activity || 'Security Alert'}
                  </h2>
                  {selectedAlert.message && (
                    <p className="text-xs text-muted mt-1">{selectedAlert.message}</p>
                  )}
                  <p className="text-[11px] text-muted mt-1">
                    Alert Timestamp: {formatTimestamp(selectedAlert.alert_timestamp)} (DB #
                    {selectedAlert.internal_id ?? 'N/A'})
                  </p>
                </div>
              </div>

              {/* Pipeline Provenance Card */}
              <div className="p-4 rounded-md bg-subtle border border-border space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-bold text-muted uppercase tracking-wider">
                    PIPELINE PROVENANCE (POSTGRESQL RELATIONAL CHAIN)
                  </span>
                  {selectedAlert.batch_id && (
                    <button
                      type="button"
                      onClick={() =>
                        navigate('/detection-results', {
                          state: { batchId: selectedAlert.batch_id },
                        })
                      }
                      className="text-primary hover:text-primary-hover font-bold flex items-center gap-1"
                    >
                      <span>View Result {String(selectedAlert.result_id).slice(0, 8)}…</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <span className="text-muted block text-[11px]">Associated Detection Rule:</span>
                    <span className="text-secondary font-bold">
                      {selectedAlert.rule_name || 'Not available'}
                      {selectedAlert.rule_id ? ` (Rule #${selectedAlert.rule_id})` : ''}
                    </span>
                  </div>
                  <div>
                    <span className="text-muted block text-[11px]">Detection Algorithm / Engine:</span>
                    <span className="text-secondary font-bold">
                      {detEvidence?.algorithm
                        ? `E2 (${detEvidence.algorithm})`
                        : 'E2 Suspicious Pattern Detection Engine'}
                    </span>
                  </div>
                  <div>
                    <span className="text-muted block text-[11px]">Detection Result UUID:</span>
                    <span className="text-secondary font-mono font-bold break-all">
                      {selectedAlert.result_id || 'Not available'}
                    </span>
                  </div>
                  <div>
                    <span className="text-muted block text-[11px]">Traffic Log UUID:</span>
                    <span className="text-secondary font-mono font-bold break-all">
                      {selectedAlert.log_id || 'Not available'}
                    </span>
                  </div>
                  <div className="sm:col-span-2">
                    <span className="text-muted block text-[11px]">Uploaded Capture Batch:</span>
                    <span className="text-secondary font-mono font-bold break-all">
                      {selectedAlert.batch_file_name
                        ? `${selectedAlert.batch_file_name} (${selectedAlert.batch_file_format || 'unknown'}) — ${selectedAlert.batch_id || 'Not available'}`
                        : selectedAlert.batch_id || 'Not available'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Technical Threat Evidence */}
              <div className="p-5 rounded-md bg-white border border-border space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-muted uppercase tracking-wider">
                    TECHNICAL THREAT EVIDENCE
                  </span>
                  <span className="px-2.5 py-1 rounded-full bg-subtle text-secondary border border-border text-xs font-bold font-mono">
                    {selectedAlert.protocol || 'Not available'}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                  <div className="p-3 rounded-md bg-subtle border border-border">
                    <span className="text-[11px] text-muted uppercase tracking-wider block">
                      SOURCE ADDRESS / MAC
                    </span>
                    <span className="text-secondary font-extrabold font-mono text-sm block mt-1">
                      {selectedAlert.source_address || 'Not available'}
                    </span>
                    <span className="text-xs text-muted font-mono block mt-0.5">
                      MAC: {selectedAlert.source_mac || 'Not available'}
                    </span>
                  </div>

                  <div className="p-3 rounded-md bg-subtle border border-border">
                    <span className="text-[11px] text-muted uppercase tracking-wider block">
                      DESTINATION ADDRESS / MAC
                    </span>
                    <span className="text-secondary font-extrabold font-mono text-sm block mt-1">
                      {selectedAlert.destination_address || 'Not available'}
                    </span>
                    <span className="text-xs text-muted font-mono block mt-0.5">
                      MAC: {selectedAlert.destination_mac || 'Not available'}
                    </span>
                  </div>

                  <div className="p-3 rounded-md bg-subtle border border-border">
                    <span className="text-[11px] text-muted uppercase tracking-wider block">
                      WIRELESS SSID / BSSID / CHANNEL
                    </span>
                    <span className="text-secondary font-bold block mt-1">
                      {wirelessMeta?.ssid || 'Not available'}
                    </span>
                    <span className="text-xs text-muted font-mono block mt-0.5">
                      BSSID: {wirelessMeta?.bssid || 'Not available'} | Ch:{' '}
                      {wirelessMeta?.channel ?? 'N/A'}
                    </span>
                  </div>

                  <div className="p-3 rounded-md bg-subtle border border-border">
                    <span className="text-[11px] text-muted uppercase tracking-wider block">
                      802.11 FRAME TYPE / SUBTYPE
                    </span>
                    <span className="text-secondary font-bold block mt-1">
                      {wirelessMeta?.frame_type || wirelessMeta?.frame_subtype
                        ? `${wirelessMeta?.frame_type || 'Unknown'} (${wirelessMeta?.frame_subtype || 'N/A'})`
                        : 'Not available'}
                    </span>
                  </div>
                </div>

                <div className="p-3.5 rounded-md bg-error/5 border border-error/20 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <div className="text-error font-bold font-mono">
                    Observed: {selectedAlert.observed_value ?? 'Not available'} | Threshold:{' '}
                    {selectedAlert.threshold_value ?? 'Not available'}
                  </div>
                  <div className="text-muted text-[11px]">
                    {detEvidence?.description || detEvidence?.reason || 'No threshold description stored'}
                  </div>
                </div>
              </div>

              {/* Stored Evidence & Traffic Log Details (JSON) */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-muted font-bold uppercase tracking-wider">
                    STORED E2 DETECTION EVIDENCE &amp; LOG TELEMETRY
                  </span>
                  <span className="text-primary font-bold font-mono">
                    Log: {selectedAlert.log_id || 'Not available'}
                  </span>
                </div>
                <div className="p-4 rounded-md bg-[#0F172A] text-emerald-400 font-mono text-xs overflow-x-auto border border-border max-h-64">
                  <pre className="text-slate-300 whitespace-pre-wrap leading-relaxed">
                    {JSON.stringify(
                      {
                        detection_evidence: detEvidence,
                        traffic_log_details: selectedAlert.raw_log_details || null,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
