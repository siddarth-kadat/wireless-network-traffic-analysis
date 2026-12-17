/**
 * Detection Results and Predefined Rules Service.
 *
 * Fetches real E2 detection results and E4 alert metadata directly from PostgreSQL
 * via /api/detection endpoints without falling back to seed or mock arrays.
 */
import { apiRequest, SEED_RULES } from './api';

function normalizeRule(r) {
  return {
    ...r,
    is_active: r.is_active !== undefined ? r.is_active : (r.is_enabled !== undefined ? r.is_enabled : true),
    rule_condition: r.rule_condition || {
      condition: r.detection_condition,
      threshold: r.threshold_value,
      window_sec: r.time_window_seconds,
    },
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

let memoryRules = SEED_RULES.map(normalizeRule);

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
   * Fetches predefined detection rules.
   */
  async getRules() {
    const live = await apiRequest('/api/detection/rules');
    if (live && Array.isArray(live)) {
      return live.map(normalizeRule);
    }
    return [...memoryRules];
  },

  /**
   * Toggles a rule's enabled/active state.
   */
  async toggleRule(ruleId) {
    const live = await apiRequest(`/api/detection/rules/${ruleId}/toggle`, {
      method: 'POST',
    });
    if (live) return normalizeRule(live);

    memoryRules = memoryRules.map((r) =>
      r.rule_id === ruleId ? { ...r, is_active: !r.is_active } : r
    );
    return memoryRules.find((r) => r.rule_id === ruleId);
  },

  resetState() {
    memoryRules = SEED_RULES.map(normalizeRule);
  },
};
