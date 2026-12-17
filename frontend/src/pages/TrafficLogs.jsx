import React, { useState, useEffect, useCallback } from 'react';
import { useLocation } from 'react-router-dom';
import {
  Eye,
  RefreshCw,
  Layers,
  XCircle,
  AlertCircle,
} from 'lucide-react';
import DataTable from '../components/DataTable';
import DetailModal from '../components/DetailModal';
import { logService } from '../services/logService';
import { batchService } from '../services/batchService';

function formatPacketTimestamp(isoStr) {
  if (!isoStr) return 'N/A';
  const date = new Date(isoStr);
  if (Number.isNaN(date.getTime())) return isoStr;

  const formatted = date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZoneName: 'short',
  });
  return formatted;
}

function renderSsidLabel(row) {
  const ssidVal = row.ssid ?? row.log_details?.wireless?.ssid;
  if (ssidVal && String(ssidVal).trim() !== '') {
    return <span className="font-semibold text-secondary">{ssidVal}</span>;
  }

  const isWireless =
    Boolean(row.protocol?.includes('802.11')) ||
    Boolean(row.link_layer_type?.includes('802.11')) ||
    Boolean(row.frame_type || row.log_details?.wireless?.frame_type) ||
    Boolean(row.bssid || row.log_details?.wireless?.bssid);

  if (!isWireless) {
    return <span className="text-muted/70 italic text-xs">N/A (Non-Wireless)</span>;
  }

  const subtype = (row.frame_subtype || row.log_details?.wireless?.frame_subtype || '').toLowerCase();
  if (subtype.includes('probe request')) {
    return <span className="text-muted italic text-xs">Broadcast / Wildcard</span>;
  }

  return <span className="text-muted italic text-xs">N/A (No SSID in frame)</span>;
}

export default function TrafficLogs() {
  const location = useLocation();
  const [logs, setLogs] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [batches, setBatches] = useState([]);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');
  const [selectedLog, setSelectedLog] = useState(null);
  const [selectedProtocol, setSelectedProtocol] = useState('ALL');
  const [activeBatchId, setActiveBatchId] = useState(location.state?.batchId || '');

  const fetchBatchesAndLogs = useCallback(async (preferredBatchId, protocolFilter) => {
    setLoading(true);
    setErrorMessage('');

    try {
      const batchList = await batchService.getBatches('ALL', true);
      setBatches(batchList);

      let targetBatchId = preferredBatchId;
      if (targetBatchId === '' || targetBatchId === undefined) {
        // Default to the latest uploaded batch so stale records from prior uploads are not mixed
        targetBatchId = batchList.length > 0 ? batchList[0].batch_id : 'ALL';
        setActiveBatchId(targetBatchId);
      }

      const params = { page: 1, limit: 1000 };
      if (targetBatchId && targetBatchId !== 'ALL') {
        params.batch_id = targetBatchId;
      }
      if (protocolFilter && protocolFilter !== 'ALL') {
        params.protocol = protocolFilter;
      }

      const res = await logService.getLogs(params, { requireLive: true });
      const items = Array.isArray(res?.items) ? res.items : [];
      setLogs(items);
      setTotalCount(typeof res?.total === 'number' ? res.total : items.length);
    } catch (err) {
      console.error('Failed to load traffic logs:', err);
      setErrorMessage(err.message || 'Failed to retrieve traffic logs from PostgreSQL.');
      setLogs([]);
      setTotalCount(0);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const initialBatch = location.state?.batchId || '';
    setActiveBatchId(initialBatch);
    fetchBatchesAndLogs(initialBatch, selectedProtocol);
  }, [location.state?.batchId]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleBatchChange = (newBatchId) => {
    setActiveBatchId(newBatchId);
    fetchBatchesAndLogs(newBatchId, selectedProtocol);
  };

  const handleProtocolChange = (proto) => {
    setSelectedProtocol(proto);
    fetchBatchesAndLogs(activeBatchId, proto);
  };

  const protocols = ['ALL', '802.11_MGMT', '802.11_CTRL', '802.11_DATA', 'TCP', 'UDP', 'ARP', 'ICMP', 'IPv4', 'IPv6'];

  const selectedBatchMeta = batches.find((b) => String(b.batch_id) === String(activeBatchId));

  const columns = [
    {
      key: 'log_id',
      label: 'LOG ID',
      render: (row) => (
        <div className="space-y-0.5">
          <span className="text-primary font-bold font-mono block truncate max-w-[170px]" title={row.log_id}>
            {row.log_id}
          </span>
          {row.packet_index !== null && row.packet_index !== undefined && (
            <span className="text-[11px] text-muted font-mono block">
              Packet #{row.packet_index}
            </span>
          )}
        </div>
      ),
    },
    {
      key: 'timestamp',
      label: 'TIMESTAMP',
      render: (row) => {
        if (row.absolute_timestamp_available === false) {
          return (
            <div className="space-y-0.5">
              <span className="text-secondary font-mono text-xs font-semibold block whitespace-nowrap">
                {row.relative_timestamp !== null && row.relative_timestamp !== undefined
                  ? `Relative +${Number(row.relative_timestamp).toFixed(6)}s`
                  : 'Relative Time'}
              </span>
              <span className="text-muted italic text-[10px] block">
                Absolute timestamp unavailable
              </span>
            </div>
          );
        }
        return (
          <div className="space-y-0.5" title={row.timestamp || ''}>
            <span className="text-secondary font-mono text-xs block whitespace-nowrap">
              {formatPacketTimestamp(row.timestamp)}
            </span>
            <span className="text-muted font-mono text-[10px] block">
              {row.timestamp || 'N/A'}
            </span>
          </div>
        );
      },
    },
    {
      key: 'protocol',
      label: 'PROTOCOL',
      render: (row) => {
        const frameType = row.frame_type || row.log_details?.wireless?.frame_type;
        const frameSubtype = row.frame_subtype || row.log_details?.wireless?.frame_subtype;
        return (
          <div className="space-y-0.5">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-bold bg-subtle text-secondary border border-border inline-block">
              {row.protocol}
            </span>
            {(frameType || frameSubtype) && (
              <div className="text-[11px] text-muted truncate max-w-[160px]">
                {[frameType, frameSubtype].filter(Boolean).join(' • ')}
              </div>
            )}
          </div>
        );
      },
    },
    {
      key: 'source_address',
      label: 'SOURCE IP / MAC',
      render: (row) => (
        <div className="space-y-0.5 font-mono text-xs">
          <div>
            <span className="text-[10px] text-muted mr-1">IP:</span>
            {row.source_address ? (
              <span className="text-secondary font-bold">
                {row.source_address}
                {row.source_port !== null && row.source_port !== undefined ? `:${row.source_port}` : ''}
              </span>
            ) : (
              <span className="text-muted italic font-sans">
                {row.source_port !== null && row.source_port !== undefined
                  ? `N/A (Port ${row.source_port})`
                  : 'N/A (L2 Frame)'}
              </span>
            )}
          </div>
          <div className="text-[11px]">
            <span className="text-[10px] text-muted mr-1">MAC:</span>
            <span className="text-muted">{row.source_mac || 'N/A'}</span>
          </div>
        </div>
      ),
    },
    {
      key: 'destination_address',
      label: 'DESTINATION IP / MAC',
      render: (row) => (
        <div className="space-y-0.5 font-mono text-xs">
          <div>
            <span className="text-[10px] text-muted mr-1">IP:</span>
            {row.destination_address ? (
              <span className="text-secondary font-bold">
                {row.destination_address}
                {row.destination_port !== null && row.destination_port !== undefined ? `:${row.destination_port}` : ''}
              </span>
            ) : (
              <span className="text-muted italic font-sans">
                {row.destination_port !== null && row.destination_port !== undefined
                  ? `N/A (Port ${row.destination_port})`
                  : 'N/A (L2 Frame)'}
              </span>
            )}
          </div>
          <div className="text-[11px]">
            <span className="text-[10px] text-muted mr-1">MAC:</span>
            <span className="text-muted">{row.destination_mac || 'N/A'}</span>
          </div>
        </div>
      ),
    },
    {
      key: 'packet_length',
      label: 'LENGTH',
      render: (row) => {
        const len = row.packet_length ?? row.log_details?.packet_length;
        return (
          <span className="font-mono text-secondary font-medium whitespace-nowrap">
            {len !== null && len !== undefined ? `${len} B` : <span className="text-muted italic font-sans">N/A</span>}
          </span>
        );
      },
    },
    {
      key: 'ssid',
      label: 'WIRELESS SSID',
      render: (row) => renderSsidLabel(row),
    },
    {
      key: 'actions',
      label: 'ACTIONS',
      sortable: false,
      render: (row) => (
        <button
          onClick={(e) => {
            e.stopPropagation();
            setSelectedLog(row);
          }}
          className="flex items-center gap-1.5 px-3 py-1 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
        >
          <Eye className="w-3.5 h-3.5 text-muted" />
          <span>Inspect</span>
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
            NETWORK MONITORING // NETWORK TRAFFIC EXPLORER
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
            Network Traffic Explorer
          </h1>
          <p className="text-sm text-muted mt-1">
            Normalized network traffic records extracted by Packet Processing Engine (E1) and stored in PostgreSQL via Log and Alert Storage (E3).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Batch Filter Dropdown */}
          <div className="flex items-center gap-2">
            <label htmlFor="batch-filter" className="text-xs font-bold text-secondary whitespace-nowrap">
              Batch:
            </label>
            <select
              id="batch-filter"
              value={activeBatchId}
              onChange={(e) => handleBatchChange(e.target.value)}
              className="px-3 py-2 rounded-md bg-white border border-border text-xs text-secondary font-medium focus:outline-none focus:border-primary max-w-xs"
            >
              <option value="ALL">All Batches</option>
              {batches.map((b) => (
                <option key={b.batch_id} value={b.batch_id}>
                  {b.file_name} ({b.total_records} pkts) — {String(b.batch_id).slice(0, 8)}
                </option>
              ))}
            </select>
          </div>

          <button
            onClick={() => fetchBatchesAndLogs(activeBatchId, selectedProtocol)}
            className="flex items-center gap-2 px-4 py-2 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-xs transition"
          >
            <RefreshCw className={`w-4 h-4 text-muted ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-md bg-error/10 border border-error/20 text-xs text-error flex items-center gap-3">
          <AlertCircle className="w-5 h-5 flex-shrink-0" />
          <span className="font-medium">{errorMessage}</span>
        </div>
      )}

      {/* Active Batch Filter Banner */}
      {activeBatchId && activeBatchId !== 'ALL' && (
        <div className="p-3.5 bg-primary/10 border border-primary/20 rounded-md flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-secondary animate-fadeIn">
          <div className="flex flex-wrap items-center gap-2">
            <Layers className="w-4 h-4 text-primary" />
            <span className="font-bold">Displaying Batch:</span>
            {selectedBatchMeta && (
              <span className="font-semibold text-secondary">{selectedBatchMeta.file_name}</span>
            )}
            <span className="font-mono text-primary font-bold">{activeBatchId}</span>
            <span className="px-2 py-0.5 rounded bg-white border border-border font-mono font-bold text-secondary">
              {totalCount} DB records
            </span>
          </div>
          <button
            onClick={() => handleBatchChange('ALL')}
            className="flex items-center gap-1.5 text-xs text-primary underline font-bold hover:text-primary-hover transition"
          >
            <XCircle className="w-3.5 h-3.5" />
            <span>Show All Batches</span>
          </button>
        </div>
      )}

      {/* Protocol Filter Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {protocols.map((proto) => (
            <button
              key={proto}
              onClick={() => handleProtocolChange(proto)}
              className={`px-4 py-1.5 rounded-full text-xs font-bold transition ${
                selectedProtocol === proto
                  ? 'bg-primary text-white'
                  : 'bg-white hover:bg-subtle border border-border text-secondary'
              }`}
            >
              {proto}
            </button>
          ))}
        </div>
        <div className="text-xs text-muted font-medium">
          PostgreSQL Total: <span className="font-bold text-secondary">{totalCount}</span> records
        </div>
      </div>

      {/* Main Table */}
      <DataTable
        columns={columns}
        data={logs}
        loading={loading}
        pageSize={15}
        onRowClick={(row) => setSelectedLog(row)}
        searchPlaceholder="Search IP, MAC, SSID, Protocol, or Log ID..."
      />

      {/* Inspect Detail Modal */}
      <DetailModal
        isOpen={!!selectedLog}
        onClose={() => setSelectedLog(null)}
        title={`Packet Log Dissection: ${selectedLog?.log_id}`}
        subtitle={`Captured at ${formatPacketTimestamp(selectedLog?.timestamp)} (${selectedLog?.timestamp || 'N/A'})`}
        data={selectedLog}
      >
        {selectedLog && (
          <div className="grid grid-cols-2 gap-4 text-xs">
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">SOURCE IP &amp; MAC ADDRESS</span>
              <p className="text-secondary font-bold font-mono text-sm mt-0.5">
                IP: {selectedLog.source_address || 'N/A (No IP layer)'}
              </p>
              <p className="text-muted text-[11px] font-mono">
                MAC: {selectedLog.source_mac || 'N/A'}
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">DESTINATION IP &amp; MAC ADDRESS</span>
              <p className="text-secondary font-bold font-mono text-sm mt-0.5">
                IP: {selectedLog.destination_address || 'N/A (No IP layer)'}
              </p>
              <p className="text-muted text-[11px] font-mono">
                MAC: {selectedLog.destination_mac || 'N/A'}
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">WIRELESS SSID &amp; BSSID</span>
              <div className="text-sm mt-0.5">{renderSsidLabel(selectedLog)}</div>
              <p className="text-muted text-[11px] font-mono mt-0.5">
                BSSID: {selectedLog.bssid || selectedLog.log_details?.wireless?.bssid || 'N/A'}
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">CHANNEL &amp; SIGNAL</span>
              <p className="text-secondary font-bold text-sm mt-0.5">
                {(selectedLog.channel ?? selectedLog.log_details?.wireless?.channel) !== null &&
                (selectedLog.channel ?? selectedLog.log_details?.wireless?.channel) !== undefined
                  ? `Channel ${selectedLog.channel ?? selectedLog.log_details?.wireless?.channel}`
                  : 'N/A'}
              </p>
              <p className="text-muted text-[11px]">
                {(selectedLog.signal_strength ?? selectedLog.log_details?.wireless?.signal_strength) !== null &&
                (selectedLog.signal_strength ?? selectedLog.log_details?.wireless?.signal_strength) !== undefined
                  ? `${selectedLog.signal_strength ?? selectedLog.log_details?.wireless?.signal_strength} dBm`
                  : 'N/A'}
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">PACKET LENGTH</span>
              <p className="text-secondary font-bold font-mono text-sm mt-0.5">
                {(selectedLog.packet_length ?? selectedLog.log_details?.packet_length) !== null &&
                (selectedLog.packet_length ?? selectedLog.log_details?.packet_length) !== undefined
                  ? `${selectedLog.packet_length ?? selectedLog.log_details?.packet_length} Bytes`
                  : 'N/A'}
              </p>
              <p className="text-muted text-[11px]">
                Captured:{' '}
                {(selectedLog.log_details?.captured_length ?? selectedLog.packet_length) !== null &&
                (selectedLog.log_details?.captured_length ?? selectedLog.packet_length) !== undefined
                  ? `${selectedLog.log_details?.captured_length ?? selectedLog.packet_length} B`
                  : 'N/A'}
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-subtle border border-border">
              <span className="text-muted block text-[11px]">PROTOCOL &amp; FRAME CLASSIFICATION</span>
              <p className="text-secondary font-bold text-sm mt-0.5">
                {selectedLog.protocol || 'N/A'}
                {selectedLog.frame_type || selectedLog.log_details?.wireless?.frame_type
                  ? ` (${selectedLog.frame_type || selectedLog.log_details?.wireless?.frame_type})`
                  : ''}
              </p>
              <p className="text-muted text-[11px]">
                Subtype: {selectedLog.frame_subtype || selectedLog.log_details?.wireless?.frame_subtype || 'N/A'}
              </p>
            </div>
          </div>
        )}
      </DetailModal>
    </div>
  );
}
