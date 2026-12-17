/**
 * Batch Service
 *
 * Handles PCAP/PCAPNG/CAP/CSV uploads and live PostgreSQL batch history queries
 * through the FastAPI /api/batches endpoints. Never fabricates or falls back to
 * mock/seed batches when the backend or database is unavailable.
 */
import { apiRequest } from './api';

export const batchService = {
  /**
   * Retrieve processed batches visible to the authenticated user from PostgreSQL.
   */
  async getBatches(statusFilter = 'ALL', requireLive = true) {
    const params = new URLSearchParams();
    if (statusFilter && statusFilter !== 'ALL') {
      params.set('statusFilter', statusFilter);
    }
    const qs = params.toString();
    const live = await apiRequest(`/api/batches${qs ? `?${qs}` : ''}`, {
      requireLive: requireLive !== false,
    });
    if (!Array.isArray(live)) {
      throw new Error('Backend returned an invalid batch list response.');
    }
    return live;
  },

  /**
   * Retrieve paginated, filtered, sorted batch history directly from PostgreSQL.
   */
  async getBatchHistory({
    statusFilter = 'ALL',
    search = '',
    sortBy = 'submitted_at',
    sortDir = 'desc',
    page = 1,
    limit = 10,
  } = {}) {
    const params = new URLSearchParams();
    if (statusFilter && statusFilter !== 'ALL') {
      params.set('statusFilter', statusFilter);
    }
    if (search && search.trim()) {
      params.set('search', search.trim());
    }
    if (sortBy) {
      params.set('sort_by', sortBy);
    }
    if (sortDir) {
      params.set('sort_dir', sortDir);
    }
    params.set('page', String(page));
    params.set('limit', String(limit));

    const res = await apiRequest(`/api/batches/history?${params.toString()}`, {
      requireLive: true,
    });
    if (!res || !Array.isArray(res.items)) {
      throw new Error('Backend returned an invalid batch history response.');
    }
    return res;
  },

  /**
   * Retrieve single batch details by batch UUID or internal ID.
   */
  async getBatchById(batchId) {
    if (!batchId) return null;
    return apiRequest(`/api/batches/${encodeURIComponent(batchId)}`, { requireLive: true });
  },

  /**
   * Retrieve complete PostgreSQL audit details (counts, alerts, detection results, errors) for one batch.
   */
  async getBatchAudit(batchId) {
    if (!batchId) throw new Error('Batch ID is required for audit lookup.');
    return apiRequest(`/api/batches/${encodeURIComponent(batchId)}/audit`, { requireLive: true });
  },

  /**
   * Inspect CSV headers and first few rows (64 KB slice) for automatic/manual column mapping.
   */
  async inspectCsv(file) {
    if (!file) throw new Error('No CSV file selected.');
    const sliceBlob = file.slice(0, 65536);
    const previewFile = new File([sliceBlob], file.name, { type: file.type || 'text/csv' });
    const formData = new FormData();
    formData.append('file', previewFile);

    return apiRequest('/api/batches/inspect-csv', {
      method: 'POST',
      body: formData,
      requireLive: true,
    });
  },

  /**
   * Upload a PCAP/PCAPNG/CAP/CSV traffic file to the backend for E1-E4 processing and PostgreSQL persistence.
   */
  async uploadBatch(file, userId, onProgress, options = {}) {
    if (!file) throw new Error('No capture or CSV file selected.');
    const validExts = ['.pcap', '.pcapng', '.cap', '.csv'];
    const lowerName = file.name.toLowerCase();
    const hasValidExt = validExts.some((ext) => lowerName.endsWith(ext));
    if (!hasValidExt) {
      throw new Error(`Invalid file format. Supported formats: ${validExts.join(', ')}`);
    }
    if (file.size === 0) {
      throw new Error(`Selected file "${file.name}" is empty (0 bytes).`);
    }
    if (lowerName.endsWith('.csv') && file.type) {
      const allowedCsvMimes = ['text/csv', 'application/csv', 'application/vnd.ms-excel', 'text/plain', 'application/octet-stream'];
      if (!allowedCsvMimes.includes(file.type.toLowerCase())) {
        throw new Error(`Invalid MIME type "${file.type}" for CSV file "${file.name}".`);
      }
    }

    const formData = new FormData();
    formData.append('file', file);
    if (userId !== undefined && userId !== null && String(userId).trim() !== '') {
      formData.append('user_id', String(userId));
    }
    if (options.columnMapping && Object.keys(options.columnMapping).length > 0) {
      formData.append('column_mapping', JSON.stringify(options.columnMapping));
    }
    if (options.captureStartTime && String(options.captureStartTime).trim() !== '') {
      formData.append('capture_start_time', String(options.captureStartTime).trim());
    }

    if (onProgress) onProgress(25);

    const live = await apiRequest('/api/batches/upload', {
      method: 'POST',
      body: formData,
      requireLive: true,
    });

    if (onProgress) onProgress(100);

    if (!live || !live.batch_id) {
      throw new Error('Backend did not return a valid batch persistence response.');
    }

    const logsStored = live.logs_stored ?? live.persisted_records ?? live.summary?.logs_stored ?? 0;
    const processedRecords = live.processed_records ?? 0;
    if (live.processing_status === 'FAILED' || live.persistence_verified === false) {
      throw new Error(
        `Database persistence failed for batch ${live.batch_id} (status: ${live.processing_status}, persisted: ${logsStored}).`
      );
    }
    if (processedRecords > 0 && logsStored <= 0) {
      throw new Error(
        `E1 processed ${processedRecords} records, but 0 records were persisted to PostgreSQL.`
      );
    }

    return live;
  },

  /**
   * Retrieve processing errors associated with a batch from PostgreSQL.
   */
  async getBatchErrors(batchId) {
    if (!batchId) return [];
    const live = await apiRequest(`/api/batches/${encodeURIComponent(batchId)}/errors`, {
      requireLive: true,
    });
    if (!Array.isArray(live)) {
      throw new Error('Backend returned an invalid batch error list.');
    }
    return live;
  },

  /**
   * Retrieve E1 sequential vs multithreaded performance comparison for a batch.
   */
  async getBatchPerformance(batchId) {
    if (!batchId) return null;
    const live = await apiRequest(`/api/batches/${encodeURIComponent(batchId)}/performance`);
    return live || null;
  },

  /**
   * Retrieve the latest E1 sequential vs multithreaded performance comparison.
   */
  async getLatestPerformance() {
    const live = await apiRequest('/api/batches/performance/latest');
    return live || null;
  },

  /**
   * Retained for interface compatibility; live PostgreSQL state is not seed-reset from UI.
   */
  resetState() {},
};
