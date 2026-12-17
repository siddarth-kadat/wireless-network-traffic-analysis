/**
 * Security Alerts Service.
 *
 * Queries real E4-generated alerts persisted in PostgreSQL through E3 via
 * /api/alerts endpoints. Never fabricates sample alerts or falls back to seed data.
 */
import { API_BASE_URL, apiRequest } from './api';

function normalizeAlert(a) {
  const alertStatus = a.alert_status || a.status || '';
  const ts = a.alert_timestamp || a.generated_at || '';
  const details = typeof a.alert_details === 'object' && a.alert_details !== null ? a.alert_details : {};
  return {
    ...a,
    status: alertStatus,
    alert_status: alertStatus,
    generated_at: ts,
    alert_timestamp: ts,
    alert_type: a.alert_type || a.suspicious_activity || details.suspicious_activity || '',
    message: a.message || details.summary_description || details.description || '',
  };
}

export const alertService = {
  /**
   * Fetches paginated, filtered, sorted alerts and PostgreSQL counts.
   */
  async getAlerts(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        queryParams.set(k, String(v));
      }
    });
    const qs = queryParams.toString();
    const live = await apiRequest(`/api/alerts${qs ? `?${qs}` : ''}`, { requireLive: true });
    if (!live || !Array.isArray(live.items)) {
      throw new Error('Backend returned an invalid alerts response.');
    }

    return {
      total: Number(live.total ?? live.items.length),
      total_alerts: Number(live.total_alerts ?? live.total ?? live.items.length),
      severity_counts: live.severity_counts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      status_counts: live.status_counts || {
        NEW: 0,
        INVESTIGATING: 0,
        ACKNOWLEDGED: 0,
        ESCALATED: 0,
        RESOLVED: 0,
        FALSE_POSITIVE: 0,
      },
      unacknowledged_criticals: Number(live.unacknowledged_criticals ?? 0),
      page: Number(live.page ?? 1),
      limit: Number(live.limit ?? 50),
      total_pages: Number(live.total_pages ?? 1),
      items: live.items.map(normalizeAlert),
    };
  },

  /**
   * Fetches single alert by UUID or internal ID with full provenance.
   */
  async getAlertById(alertId) {
    if (!alertId) return null;
    const live = await apiRequest(`/api/alerts/${encodeURIComponent(alertId)}`, {
      requireLive: true,
    });
    return live ? normalizeAlert(live) : null;
  },

  /**
   * Persists an alert status transition in PostgreSQL.
   */
  async updateAlertStatus(alertId, newStatus) {
    if (!alertId) throw new Error('Alert ID is required.');
    const live = await apiRequest(`/api/alerts/${encodeURIComponent(alertId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status: newStatus }),
      requireLive: true,
    });
    if (!live) {
      throw new Error('Backend did not confirm alert status update.');
    }
    return normalizeAlert(live);
  },

  async acknowledgeAlert(alertId) {
    return this.updateAlertStatus(alertId, 'ACKNOWLEDGED');
  },

  async resolveAlert(alertId) {
    return this.updateAlertStatus(alertId, 'RESOLVED');
  },

  /**
   * Aggregated PostgreSQL alert metrics and trend for SOC charts.
   */
  async getAlertMetrics() {
    return apiRequest('/api/alerts/metrics/summary', { requireLive: true });
  },

  /**
   * Downloads genuine PostgreSQL alerts in CSV or STIX 2.1 JSON format.
   */
  async exportAlerts(params = {}, format = 'csv') {
    const queryParams = new URLSearchParams({ format });
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '' && k !== 'page' && k !== 'limit') {
        queryParams.set(k, String(v));
      }
    });
    const token = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('auth_token') : null;
    const res = await fetch(`${API_BASE_URL}/api/alerts/export?${queryParams.toString()}`, {
      headers: {
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    if (!res.ok) {
      const errJson = await res.json().catch(() => ({}));
      throw new Error(errJson.detail || `Export failed with HTTP ${res.status}`);
    }
    return res.blob();
  },

  resetState() {},
};
