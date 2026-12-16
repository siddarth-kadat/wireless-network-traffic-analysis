import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it, expect, beforeEach, vi } from 'vitest';

vi.mock('../src/components/common/PlotlyChart', () => ({
  default: ({ data, layout }) =>
    React.createElement('div', {
      'data-testid': 'plotly-bar-chart',
      'data-title': layout?.title?.text || '',
      'data-series': JSON.stringify(data || []),
    }),
}));

import ProcessingPerformanceComparison from '../src/components/ProcessingPerformanceComparison';
import { batchService } from '../src/services/batchService';

describe('ProcessingPerformanceComparison & batchService performance helpers', () => {
  beforeEach(() => {
    batchService.resetState();
  });

  it('renders performance summary cards, table, and interpretation for completed benchmark', () => {
    const mockComparison = {
      batch_id: 'batch-test-001',
      available: true,
      status: 'completed',
      total_records: 10000,
      processed_records: 10000,
      failed_records: 0,
      iterations: 3,
      outputs_match: true,
      sequential: {
        execution_time_ms: 480.5,
        throughput_records_per_second: 20811.65,
        worker_threads: 1,
        processing_mode: 'Sequential',
      },
      multithreaded: {
        execution_time_ms: 310.2,
        throughput_records_per_second: 32237.27,
        worker_threads: 4,
        configured_workers: 4,
        chunks_processed: 10,
        processing_mode: 'Concurrent',
      },
      comparison: {
        time_saved_ms: 170.3,
        improvement_percentage: 35.44,
        speedup: 1.549,
        faster_mode: 'multithreaded',
      },
      interpretation:
        'Sequential processing required 480.50 ms, whereas multithreaded processing (4 worker threads) completed the same 10,000-record E1 workload in 310.20 ms.',
    };

    const html = renderToStaticMarkup(
      React.createElement(ProcessingPerformanceComparison, {
        data: mockComparison,
        batchId: 'batch-test-001',
      })
    );

    expect(html).toContain('Processing Performance Comparison');
    expect(html).toContain('10,000');
    expect(html).toContain('480.50 ms');
    expect(html).toContain('310.20 ms');
    expect(html).toContain('+170.30 ms');
    expect(html).toContain('+35.44%');
    expect(html).toContain('1.55x');
    expect(html).toContain('Outputs Verified Equivalent');
    expect(html).toContain('Detailed Comparison Table');
    expect(html).toContain('Sequential processing required 480.50 ms');
  });

  it('renders honest negative metrics when sequential processing is faster', () => {
    const slowerMt = {
      batch_id: 'batch-test-002',
      available: true,
      status: 'completed',
      total_records: 50,
      processed_records: 50,
      failed_records: 0,
      iterations: 3,
      outputs_match: true,
      sequential: {
        execution_time_ms: 0.4,
        throughput_records_per_second: 125000,
        worker_threads: 1,
        processing_mode: 'Sequential',
      },
      multithreaded: {
        execution_time_ms: 1.2,
        throughput_records_per_second: 41666.67,
        worker_threads: 4,
        configured_workers: 4,
        chunks_processed: 4,
        processing_mode: 'Concurrent',
      },
      comparison: {
        time_saved_ms: -0.8,
        improvement_percentage: -200.0,
        speedup: 0.3333,
        faster_mode: 'sequential',
      },
      interpretation:
        'Sequential processing completed the 50-record E1 workload faster due to thread-pool scheduling and Python GIL overhead.',
    };

    const html = renderToStaticMarkup(
      React.createElement(ProcessingPerformanceComparison, {
        data: slowerMt,
        batchId: 'batch-test-002',
      })
    );

    expect(html).toContain('-0.800 ms');
    expect(html).toContain('-200.00%');
    expect(html).toContain('0.33x');
    expect(html).toContain('Python GIL overhead');
  });

  it('renders unavailable notice instead of fake metrics when benchmark is missing', () => {
    const html = renderToStaticMarkup(
      React.createElement(ProcessingPerformanceComparison, {
        data: { available: false, status: 'unavailable', error: 'No parsed records available.' },
        batchId: 'batch-empty',
      })
    );

    expect(html).toContain('Processing Performance Comparison');
    expect(html).toContain('Unavailable');
    expect(html).toContain('No parsed records available.');
  });

  it('batchService performance methods return null safely when backend is offline', async () => {
    const byId = await batchService.getBatchPerformance('non-existent');
    const latest = await batchService.getLatestPerformance();
    expect(byId).toBeNull();
    expect(latest).toBeNull();
  });
});
