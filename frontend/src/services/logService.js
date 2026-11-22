import { apiRequest, SEED_TRAFFIC_LOGS } from './api';

function normalizeLogItem(item) {
  if (!item) return item;
  const details = item.log_details || {};
  const wireless = details.wireless || {};

  return {
    ...item,
    packet_length: item.packet_length ?? details.packet_length ?? details.captured_length ?? 0,
    ssid: item.ssid || wireless.ssid || details.ssid || '',
    bssid: item.bssid || wireless.bssid || details.bssid || '',
    frame_type: item.frame_type || wireless.frame_type || details.frame_type || '',
    frame_subtype: item.frame_subtype || wireless.frame_subtype || details.frame_subtype || '',
    channel: item.channel ?? wireless.channel ?? details.channel ?? null,
    signal_strength: item.signal_strength ?? wireless.signal_strength ?? details.signal_strength ?? null,
    source_address: item.source_address || item.source_mac || '',
    destination_address: item.destination_address || item.destination_mac || '',
  };
}

/**
 * Traffic Logs API Service.
 */
export const logService = {
  /**
   * Fetches paginated, filtered traffic logs.
   */
  async getLogs(params = {}) {
    const query = new URLSearchParams(params).toString();
    const liveData = await apiRequest(`/api/logs${query ? `?${query}` : ''}`);

    if (liveData && Array.isArray(liveData.items)) {
      return {
        ...liveData,
        items: liveData.items.map(normalizeLogItem),
      };
    }

    // High-fidelity fallback dataset
    let filtered = SEED_TRAFFIC_LOGS.map(normalizeLogItem);

    if (params.batch_id) {
      filtered = filtered.filter((l) => String(l.batch_id) === String(params.batch_id));
    }
    if (params.protocol) {
      filtered = filtered.filter((l) => l.protocol.toLowerCase().includes(params.protocol.toLowerCase()));
    }
    if (params.search) {
      const q = params.search.toLowerCase();
      filtered = filtered.filter(
        (l) =>
          (l.source_address && l.source_address.toLowerCase().includes(q)) ||
          (l.destination_address && l.destination_address.toLowerCase().includes(q)) ||
          (l.source_mac && l.source_mac.toLowerCase().includes(q)) ||
          (l.destination_mac && l.destination_mac.toLowerCase().includes(q)) ||
          (l.ssid && l.ssid.toLowerCase().includes(q)) ||
          l.log_id.toLowerCase().includes(q)
      );
    }

    return {
      total: filtered.length,
      page: parseInt(params.page || 1, 10),
      limit: parseInt(params.limit || 10, 10),
      items: filtered,
    };
  },

  /**
   * Fetches traffic logs as a direct array (used by Dashboard, Reports, TrafficLogs).
   */
  async getTrafficLogs(params = {}) {
    const res = await this.getLogs(params);
    if (res && Array.isArray(res.items)) {
      return res.items;
    }
    if (Array.isArray(res)) {
      return res;
    }
    return [];
  },

  /**
   * Fetches a single traffic log by ID.
   */
  async getLogById(logId) {
    const live = await apiRequest(`/api/logs/${logId}`);
    if (live) return normalizeLogItem(live);
    const found = SEED_TRAFFIC_LOGS.find((l) => l.log_id === logId);
    return found ? normalizeLogItem(found) : null;
  },

  /**
   * Aggregated traffic stats for Plotly charts.
   */
  async getTrafficStats() {
    const live = await apiRequest('/api/logs/stats/summary');
    if (live) return live;

    return {
      total_packets: 4500,
      protocol_breakdown: {
        '802.11_MGMT': 1420,
        TCP: 1850,
        UDP: 980,
        ARP: 250,
      },
      time_series: [
        { time: '10:00', packets_per_sec: 120, bytes_per_sec: 14200 },
        { time: '10:15', packets_per_sec: 280, bytes_per_sec: 38500 },
        { time: '10:30', packets_per_sec: 190, bytes_per_sec: 24100 },
        { time: '10:45', packets_per_sec: 150, bytes_per_sec: 18400 },
        { time: '11:00', packets_per_sec: 340, bytes_per_sec: 49200 },
        { time: '11:15', packets_per_sec: 210, bytes_per_sec: 29800 },
        { time: '11:30', packets_per_sec: 480, bytes_per_sec: 64500 },
        { time: '11:45', packets_per_sec: 780, bytes_per_sec: 104200 },
        { time: '12:00', packets_per_sec: 310, bytes_per_sec: 41200 },
      ],
    };
  },
};
