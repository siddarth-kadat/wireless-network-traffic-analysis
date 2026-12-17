/**
 * System Logs & Security Audit Reports Service.
 *
 * Queries genuine PostgreSQL security audit data, four-engine pipeline metrics,
 * threat registry entries, and processing errors from /api/system-logs/*.
 * Never fabricates or falls back to sample/mock data on API failure.
 */
import { API_BASE_URL, apiRequest } from './api';

export const systemLogsService = {
  /**
   * Retrieves complete database-backed audit report with filters and pagination.
   */
  async getAuditReport(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        queryParams.set(k, String(v).trim());
      }
    });
    const qs = queryParams.toString();
    const res = await apiRequest(`/api/system-logs/audit-report${qs ? `?${qs}` : ''}`, {
      requireLive: true,
    });
    if (!res || !res.summary || !res.threat_registry) {
      throw new Error('Backend returned an invalid security audit report payload.');
    }
    return res;
  },

  /**
   * Downloads the backend-generated PostgreSQL JSON security audit report.
   */
  async exportAuditJson(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (
        v !== undefined &&
        v !== null &&
        String(v).trim() !== '' &&
        !['page', 'limit', 'error_page', 'error_limit', 'batch_limit'].includes(k)
      ) {
        queryParams.set(k, String(v).trim());
      }
    });
    const token = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('auth_token') : null;
    const qs = queryParams.toString();
    const url = `${API_BASE_URL}/api/system-logs/export${qs ? `?${qs}` : ''}`;

    const res = await fetch(url, {
      headers: {
        Accept: 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
    if (!res.ok) {
      const errJson = await res.json().catch(() => ({}));
      throw new Error(errJson.detail || `Failed to export audit report (HTTP ${res.status}).`);
    }

    const blob = await res.blob();
    const disposition = res.headers.get('Content-Disposition') || '';
    const match = disposition.match(/filename=([^;]+)/i);
    const filename = match ? match[1].replace(/["']/g, '').trim() : `netwatch_security_audit_${Date.now()}.json`;

    const objUrl = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = objUrl;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(objUrl);
  },
};
