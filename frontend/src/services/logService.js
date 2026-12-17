import { apiRequest, SEED_TRAFFIC_LOGS } from './api';

function normalizeLogItem(item) {
  if (!item) return item;
  const details = item.log_details || {};
  const wireless = details.wireless || {};

  const rawPacketLength =
    item.packet_length !== undefined && item.packet_length !== null
      ? item.packet_length
      : details.packet_length !== undefined && details.packet_length !== null
      ? details.packet_length
      : details.captured_length ?? null;

  const srcIp =
    item.source_address && String(item.source_address).trim()
      ? String(item.source_address).trim()
      : null;
  const dstIp =
    item.destination_address && String(item.destination_address).trim()
      ? String(item.destination_address).trim()
      : null;
  const srcMac =
    item.source_mac && String(item.source_mac).trim()
      ? String(item.source_mac).trim()
      : null;
  const dstMac =
    item.destination_mac && String(item.destination_mac).trim()
      ? String(item.destination_mac).trim()
      : null;

  const rawDetails = details.raw_details || {};
  const absTsAvailable =
    item.absolute_timestamp_available !== undefined
      ? Boolean(item.absolute_timestamp_available)
      : rawDetails.absolute_timestamp_available !== undefined
      ? Boolean(rawDetails.absolute_timestamp_available)
      : true;

  return {
    ...item,
    packet_length: rawPacketLength,
    packet_index: item.packet_index ?? details.packet_index ?? null,
    link_layer_type: item.link_layer_type || details.link_layer_type || null,
    relative_timestamp: item.relative_timestamp ?? rawDetails.relative_timestamp ?? null,
    timestamp_type: item.timestamp_type || rawDetails.timestamp_type || 'absolute',
    absolute_timestamp_available: absTsAvailable,
    protocol_source: item.protocol_source || rawDetails.protocol_source || null,
    source_port: item.source_port ?? details.source_port ?? null,
    destination_port: item.destination_port ?? details.destination_port ?? null,
    ssid: item.ssid ?? wireless.ssid ?? details.ssid ?? null,
    bssid: item.bssid ?? wireless.bssid ?? details.bssid ?? null,
    frame_type: item.frame_type ?? wireless.frame_type ?? details.frame_type ?? null,
    frame_subtype: item.frame_subtype ?? wireless.frame_subtype ?? details.frame_subtype ?? null,
    channel: item.channel ?? wireless.channel ?? details.channel ?? null,
    signal_strength: item.signal_strength ?? wireless.signal_strength ?? details.signal_strength ?? null,
    source_address: srcIp,
    destination_address: dstIp,
    source_mac: srcMac,
    destination_mac: dstMac,
  };
}

/**
 * Traffic Logs API Service.
 */
export const logService = {
  /**
   * Fetches paginated, filtered traffic logs.
   */
  async getLogs(params = {}, options = {}) {
    const cleanParams = Object.fromEntries(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    );
    const query = new URLSearchParams(cleanParams).toString();
    const liveData = await apiRequest(`/api/logs${query ? `?${query}` : ''}`, {
      requireLive: Boolean(options.requireLive),
    });

    if (liveData && Array.isArray(liveData.items)) {
      return {
        ...liveData,
        items: liveData.items.map(normalizeLogItem),
      };
    }

    if (options.requireLive) {
      throw new Error('Backend traffic logs service returned an empty response.');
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
