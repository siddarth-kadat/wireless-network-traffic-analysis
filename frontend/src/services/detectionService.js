/**
 * Detection Results and Detection Rules Service.
 *
 * Fetches real E2 detection results and configured detection rules directly
 * from PostgreSQL via /api/detection endpoints without seed or mock fallbacks.
 */
import { apiRequest } from './api';

function normalizeRule(r) {
  const enabled = r.is_enabled !== undefined ? Boolean(r.is_enabled) : Boolean(r.is_active);
  return {
    ...r,
    is_enabled: enabled,
    is_active: enabled,
    description: r.description || r.suspicious_activity || '',
  };
}

function normalizeResult(res) {
  const matched =
    res.rule_match_status !== undefined
      ? Boolean(res.rule_match_status)
      : Boolean(res.is_suspicious);

  const evidence =
    res.evidence_data !== undefined
      ? res.evidence_data
      : res.detection_evidence !== undefined
        ? res.detection_evidence
        : null;

  return {
    ...res,
    rule_match_status: matched,
    is_suspicious: matched,
    detection_timestamp: res.detection_timestamp || res.detection_time || '',
    evidence_data: evidence,
  };
}

export const detectionService = {
  /**
   * Fetches paginated, filtered, sorted E2 detection results directly from PostgreSQL.
   */
  async getDetectionResults(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        queryParams.set(k, String(v));
      }
    });
    const qs = queryParams.toString();
    const live = await apiRequest(`/api/detection/results${qs ? `?${qs}` : ''}`, {
      requireLive: true,
    });

    if (!live || !Array.isArray(live.items)) {
      throw new Error('Backend returned an invalid detection results response.');
    }

    return {
      total: Number(live.total ?? live.items.length),
      all_total: Number(live.all_total ?? live.total ?? live.items.length),
      matched_total: Number(live.matched_total ?? 0),
      unmatched_total: Number(live.unmatched_total ?? 0),
      page: Number(live.page ?? 1),
      limit: Number(live.limit ?? 25),
      total_pages: Number(live.total_pages ?? 1),
      items: live.items.map(normalizeResult),
    };
  },

  /**
   * Fetches single detection result by UUID or internal ID.
   */
  async getDetectionResultById(resultId) {
    if (!resultId) return null;
    const live = await apiRequest(`/api/detection/results/${encodeURIComponent(resultId)}`, {
      requireLive: true,
    });
    return live ? normalizeResult(live) : null;
  },

  /**
   * Fetches all configured detection rules directly from PostgreSQL.
   */
  async getRules(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        queryParams.set(k, String(v));
      }
    });
    const qs = queryParams.toString();
    const live = await apiRequest(`/api/detection/rules${qs ? `?${qs}` : ''}`, {
      requireLive: true,
    });
    if (!Array.isArray(live)) {
      throw new Error('Backend returned an invalid detection rules list.');
    }
    return live.map(normalizeRule);
  },

  /**
   * Fetches paginated, filtered, sorted detection rules plus DB counts.
   */
  async getRulesSummary(params = {}) {
    const queryParams = new URLSearchParams();
    Object.entries(params || {}).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== '') {
        queryParams.set(k, String(v));
      }
    });
    const qs = queryParams.toString();
    const live = await apiRequest(`/api/detection/rules/summary${qs ? `?${qs}` : ''}`, {
      requireLive: true,
    });
    if (!live || !Array.isArray(live.items)) {
      throw new Error('Backend returned an invalid detection rules summary response.');
    }
    return {
      total: Number(live.total ?? live.items.length),
      total_rules: Number(live.total_rules ?? live.items.length),
      enabled_count: Number(live.enabled_count ?? 0),
      disabled_count: Number(live.disabled_count ?? 0),
      severity_counts: live.severity_counts || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
      page: Number(live.page ?? 1),
      limit: Number(live.limit ?? 25),
      total_pages: Number(live.total_pages ?? 1),
      items: live.items.map(normalizeRule),
    };
  },

  /**
   * Fetches single detection rule details from PostgreSQL.
   */
  async getRuleById(ruleId) {
    if (!ruleId) return null;
    const live = await apiRequest(`/api/detection/rules/${encodeURIComponent(ruleId)}`, {
      requireLive: true,
    });
    return live ? normalizeRule(live) : null;
  },

  /**
   * Toggles a rule's enabled/disabled state in PostgreSQL (Admin only).
   */
  async toggleRule(ruleId) {
    if (!ruleId) throw new Error('Rule ID is required.');
    const live = await apiRequest(`/api/detection/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'POST',
      requireLive: true,
    });
    if (!live) {
      throw new Error('Backend did not confirm rule status update.');
    }
    return normalizeRule(live);
  },

  resetState() {},
};
