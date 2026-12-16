/**
 * Batch Service
 * 
 * Handles PCAP/PCAPNG file uploads and processing batch queries.
 * Interacts with backend /api/batches endpoints, falling back to local SOC seed state.
 */
import { apiRequest, SEED_BATCHES, SEED_PROCESSING_ERRORS } from './api';

// In-memory mutable batch store initialized with seed batches
let localBatches = [...SEED_BATCHES];
let localErrors = [...SEED_PROCESSING_ERRORS];

export const batchService = {
  /**
   * Retrieve all log batches with optional status filter
   */
  async getBatches(statusFilter = 'ALL', requireLive = false) {
    const live = await apiRequest('/api/batches', { requireLive });
    if (requireLive && !Array.isArray(live)) {
      throw new Error('Unable to fetch batches from backend.');
    }
    const source = live && Array.isArray(live) ? live : localBatches;
    
    if (statusFilter && statusFilter !== 'ALL') {
      return source.filter((b) => b.processing_status === statusFilter);
    }
    return [...source];
  },

  /**
   * Retrieve single batch details by batch_id
   */
  async getBatchById(batchId) {
    const live = await apiRequest(`/api/batches/${batchId}`);
    if (live) return live;
    return localBatches.find((b) => b.batch_id === batchId) || null;
  },

  /**
   * Upload a PCAP/PCAPNG capture file to the backend for E1-E4 processing and PostgreSQL persistence.
   */
  async uploadBatch(file, userId, onProgress) {
    // Basic validation
    if (!file) throw new Error('No capture file selected.');
    const validExts = ['.pcap', '.pcapng', '.cap'];
    const hasValidExt = validExts.some((ext) => file.name.toLowerCase().endsWith(ext));
    if (!hasValidExt) {
      throw new Error(`Invalid file format. Supported formats: ${validExts.join(', ')}`);
    }

    const formData = new FormData();
    formData.append('file', file);
    if (userId !== undefined && userId !== null && String(userId).trim() !== '') {
      formData.append('user_id', String(userId));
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

    localBatches.unshift(live);
    return live;
  },

  /**
   * Retrieve processing errors associated with a batch
   */
  async getBatchErrors(batchId) {
    const live = await apiRequest(`/api/batches/${batchId}/errors`);
    if (live && Array.isArray(live)) return live;
    return localErrors.filter((e) => !batchId || e.batch_id === batchId);
  },

  /**
   * Retrieve E1 sequential vs multithreaded performance comparison for a batch
   */
  async getBatchPerformance(batchId) {
    if (!batchId) return null;
    const live = await apiRequest(`/api/batches/${batchId}/performance`);
    return live || null;
  },

  /**
   * Retrieve the latest E1 sequential vs multithreaded performance comparison
   */
  async getLatestPerformance() {
    const live = await apiRequest('/api/batches/performance/latest');
    return live || null;
  },

  /**
   * Reset local state to seed data (useful for test resets)
   */
  resetState() {
    localBatches = [...SEED_BATCHES];
    localErrors = [...SEED_PROCESSING_ERRORS];
  },
};
