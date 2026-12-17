import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  UploadCloud,
  FileCheck,
  AlertCircle,
  Cpu,
  CheckCircle2,
  ArrowRight,
  ShieldAlert,
} from 'lucide-react';
import { batchService } from '../services/batchService';
import { useAuth } from '../context/AuthContext';
import StatusBadge from '../components/StatusBadge';
import ProcessingPerformanceComparison from '../components/ProcessingPerformanceComparison';

const MAPPING_FIELD_DEFS = [
  { key: 'timestamp', label: 'Timestamp (Absolute ISO / Epoch)', group: 'Time' },
  { key: 'relative_timestamp', label: 'Relative Timestamp (Seconds)', group: 'Time' },
  { key: 'source_address', label: 'Source IP / Address', group: 'Endpoints' },
  { key: 'destination_address', label: 'Destination IP / Address', group: 'Endpoints' },
  { key: 'source_mac', label: 'Source MAC', group: 'Endpoints' },
  { key: 'destination_mac', label: 'Destination MAC', group: 'Endpoints' },
  { key: 'protocol', label: 'Protocol', group: 'Protocol & Transport' },
  { key: 'packet_length', label: 'Packet Length', group: 'Protocol & Transport' },
  { key: 'source_port', label: 'Source Port', group: 'Protocol & Transport' },
  { key: 'destination_port', label: 'Destination Port', group: 'Protocol & Transport' },
  { key: 'ssid', label: 'Wireless SSID', group: 'Wireless (Optional)' },
  { key: 'bssid', label: 'Wireless BSSID', group: 'Wireless (Optional)' },
];

export default function UploadPCAP() {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isProcessing, setIsProcessing] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [resultBatch, setResultBatch] = useState(null);
  const [inspectingCsv, setInspectingCsv] = useState(false);
  const [csvInspection, setCsvInspection] = useState(null);
  const [manualMapping, setManualMapping] = useState({});
  const [showManualMapping, setShowManualMapping] = useState(false);
  const [captureStartTime, setCaptureStartTime] = useState('');

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const validateAndSetFile = async (file) => {
    setErrorMessage('');
    setResultBatch(null);
    setUploadProgress(0);
    setCsvInspection(null);
    setManualMapping({});
    setShowManualMapping(false);
    setCaptureStartTime('');

    if (!file) return;

    const validExtensions = ['.pcap', '.pcapng', '.cap', '.csv'];
    const lowerName = file.name.toLowerCase();
    const hasValidExt = validExtensions.some((ext) => lowerName.endsWith(ext));

    if (!hasValidExt) {
      setErrorMessage(
        `Invalid file extension "${file.name}". Supported formats: ${validExtensions.join(', ')}`
      );
      setSelectedFile(null);
      return;
    }

    if (file.size === 0) {
      setErrorMessage(`Selected file "${file.name}" is empty (0 bytes).`);
      setSelectedFile(null);
      return;
    }

    if (lowerName.endsWith('.csv') && file.type) {
      const allowedCsvMimes = ['text/csv', 'application/csv', 'application/vnd.ms-excel', 'text/plain', 'application/octet-stream'];
      if (!allowedCsvMimes.includes(file.type.toLowerCase())) {
        setErrorMessage(`Unsupported MIME type "${file.type}" for CSV upload.`);
        setSelectedFile(null);
        return;
      }
    }

    setSelectedFile(file);

    if (lowerName.endsWith('.csv')) {
      setInspectingCsv(true);
      try {
        const insp = await batchService.inspectCsv(file);
        setCsvInspection(insp);
        setManualMapping(insp?.detected_mapping || {});
        setShowManualMapping(!insp?.auto_mapping_confident);
      } catch (err) {
        setCsvInspection(null);
        setErrorMessage(err.message || 'Unable to inspect CSV headers.');
      } finally {
        setInspectingCsv(false);
      }
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInput = (e) => {
    if (e.target.files && e.target.files[0]) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleStartProcessing = async () => {
    if (!selectedFile) return;

    setIsProcessing(true);
    setErrorMessage('');
    setResultBatch(null);
    setUploadProgress(0);

    try {
      const options = {};
      const hasCustomMap = Object.values(manualMapping || {}).some((v) => v && String(v).trim() !== '');
      if (selectedFile.name.toLowerCase().endsWith('.csv') && showManualMapping && hasCustomMap) {
        options.columnMapping = manualMapping;
      }
      if (captureStartTime && captureStartTime.trim() !== '') {
        options.captureStartTime = captureStartTime.trim();
      }
      const batch = await batchService.uploadBatch(
        selectedFile,
        user?.user_id,
        (progress) => setUploadProgress(progress),
        options
      );
      const logsStored = batch?.logs_stored ?? batch?.persisted_records ?? batch?.summary?.logs_stored ?? 0;
      if (!batch || batch.persistence_verified === false || batch.processing_status === 'FAILED' || (batch.processed_records > 0 && logsStored <= 0)) {
        throw new Error('PCAP processing did not confirm database persistence.');
      }
      setResultBatch(batch);
    } catch (err) {
      setResultBatch(null);
      setErrorMessage(err.message || 'PCAP processing or database persistence encountered an error.');
    } finally {
      setIsProcessing(false);
    }
  };

  const formatFileSize = (bytes) => {
    if (!bytes) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
  };

  return (
    <div className="space-y-6 max-w-4xl mx-auto">
      {/* Page Header */}
      <div className="p-6 md:p-8 rounded-md bg-white border border-border">
        <div className="text-xs text-primary font-bold uppercase tracking-wider mb-1">
          NETWORK MONITORING // PCAP FILE PROCESSING
        </div>
        <h1 className="text-3xl font-extrabold tracking-tight text-secondary">
          PCAP File Processing
        </h1>
        <p className="text-sm text-muted mt-1">
          Upload raw packet captures (.pcap, .pcapng) for packet parsing, layer extraction, and automated suspicious activity detection.
        </p>
      </div>

      {/* Upload Box */}
      <div className="bg-white border border-border rounded-md p-6 md:p-8 space-y-6">
        {errorMessage && (
          <div className="p-4 rounded-md bg-error/10 border border-error/20 text-xs text-error flex items-center gap-3">
            <AlertCircle className="w-5 h-5 flex-shrink-0" />
            <span className="font-medium">{errorMessage}</span>
          </div>
        )}

        <div
          onDragEnter={handleDrag}
          onDragLeave={handleDrag}
          onDragOver={handleDrag}
          onDrop={handleDrop}
          className={`border-2 border-dashed rounded-md p-10 md:p-14 text-center transition flex flex-col items-center justify-center gap-4 ${
            dragActive
              ? 'border-primary bg-primary/5'
              : 'border-border hover:border-primary/50 bg-subtle/30'
          }`}
        >
          <div className="w-16 h-16 rounded-full bg-primary/10 border border-primary/20 flex items-center justify-center text-primary">
            <UploadCloud className="w-8 h-8" />
          </div>

          <div className="space-y-1.5">
            <p className="text-base font-bold text-secondary">
              Drag &amp; Drop Traffic Capture or CSV File Here or{' '}
              <label className="text-primary hover:text-primary-hover cursor-pointer underline font-bold">
                Browse Files
                <input
                  type="file"
                  accept=".pcap,.pcapng,.cap,.csv"
                  onChange={handleFileInput}
                  className="hidden"
                />
              </label>
            </p>
            <p className="text-xs text-muted">
              Accepted formats: <span className="font-mono font-bold text-secondary">.pcap</span>,{' '}
              <span className="font-mono font-bold text-secondary">.pcapng</span>,{' '}
              <span className="font-mono font-bold text-secondary">.csv</span> (IEEE 802.11 Wireless Frames, IP Packets &amp; Structured CSV Logs)
            </p>
          </div>

          {selectedFile && (
            <div className="mt-2 p-3 rounded-md bg-white border border-border flex items-center gap-3 text-xs text-secondary">
              <FileCheck className="w-5 h-5 text-primary" />
              <span className="font-bold">{selectedFile.name}</span>
              <span className="px-2 py-0.5 rounded bg-subtle border border-border font-mono font-bold uppercase text-[11px]">
                {selectedFile.name.split('.').pop()}
              </span>
              <span className="text-muted">({formatFileSize(selectedFile.size)})</span>
            </div>
          )}
        </div>

        {/* CSV Header Inspection & Manual Column Mapping Fallback */}
        {selectedFile && selectedFile.name.toLowerCase().endsWith('.csv') && inspectingCsv && (
          <div className="p-3 rounded-md bg-subtle/40 border border-border text-xs text-muted flex items-center gap-2">
            <span className="w-3.5 h-3.5 border-2 border-primary border-t-transparent rounded-full animate-spin" />
            <span>Inspecting CSV headers and sample rows...</span>
          </div>
        )}

        {selectedFile && csvInspection && !resultBatch && (
          <div className="p-4 rounded-md bg-subtle/30 border border-border space-y-3 text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="font-bold text-secondary">
                  {csvInspection.auto_mapping_confident
                    ? 'Automatic CSV Column Detection Succeeded'
                    : 'Manual CSV Column Mapping Required'}
                </div>
                <p className="text-muted text-[11px] mt-0.5">
                  {csvInspection.auto_mapping_confident
                    ? `Detected ${Object.keys(csvInspection.detected_mapping || {}).length} column mappings across ${csvInspection.headers?.length || 0} CSV headers.`
                    : `Auto-detection could not satisfy: ${(csvInspection.missing_requirements || []).join(', ') || 'column validation'}. Select matching CSV columns below.`}
                </p>
              </div>
              {csvInspection.auto_mapping_confident && (
                <button
                  type="button"
                  onClick={() => setShowManualMapping((prev) => !prev)}
                  className="px-3 py-1.5 rounded-md bg-white hover:bg-subtle border border-border text-secondary font-bold text-[11px] transition self-start"
                >
                  {showManualMapping ? 'Hide Mapping Editor' : 'Review / Edit Mapping'}
                </button>
              )}
            </div>

            {csvInspection.auto_mapping_confident && !showManualMapping && (
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(csvInspection.detected_mapping || {}).map(([canon, hdr]) => (
                  <span
                    key={canon}
                    className="px-2 py-0.5 rounded bg-white border border-border font-mono text-[11px] text-secondary"
                  >
                    <span className="text-muted">{hdr}</span> → <span className="text-primary font-bold">{canon}</span>
                  </span>
                ))}
              </div>
            )}

            {showManualMapping && (
              <div className="space-y-4 pt-2 border-t border-border">
                {Array.isArray(csvInspection.errors) && csvInspection.errors.length > 0 && (
                  <div className="p-2.5 rounded bg-error/10 border border-error/20 text-error text-[11px]">
                    {csvInspection.errors.join(' ')}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {MAPPING_FIELD_DEFS.map((fieldDef) => (
                    <div key={fieldDef.key} className="space-y-1">
                      <label className="text-[11px] font-bold text-secondary block">
                        {fieldDef.label}
                      </label>
                      <select
                        value={manualMapping[fieldDef.key] || ''}
                        onChange={(e) =>
                          setManualMapping((prev) => ({
                            ...prev,
                            [fieldDef.key]: e.target.value,
                          }))
                        }
                        className="w-full px-2.5 py-1.5 bg-white border border-border rounded-md text-xs text-secondary font-mono focus:outline-none focus:border-primary"
                      >
                        <option value="">-- Unmapped --</option>
                        {(csvInspection.headers || []).map((hdr) => (
                          <option key={hdr} value={hdr}>
                            {hdr}
                          </option>
                        ))}
                      </select>
                    </div>
                  ))}
                </div>

                {manualMapping.relative_timestamp && !manualMapping.timestamp && (
                  <div className="p-3 rounded bg-white border border-border space-y-1.5">
                    <label className="text-[11px] font-bold text-secondary block">
                      Optional Capture Start Time (ISO 8601 UTC, e.g. 2026-12-16T10:00:00Z)
                    </label>
                    <input
                      type="text"
                      value={captureStartTime}
                      onChange={(e) => setCaptureStartTime(e.target.value)}
                      placeholder="Leave blank to preserve relative seconds without fabricating a date"
                      className="w-full px-2.5 py-1.5 bg-white border border-border rounded-md text-xs font-mono text-secondary focus:outline-none focus:border-primary"
                    />
                  </div>
                )}

                {Array.isArray(csvInspection.preview_rows) && csvInspection.preview_rows.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[11px] font-bold text-muted uppercase tracking-wider">
                      CSV Sample Preview (First {csvInspection.preview_rows.length} Rows)
                    </div>
                    <div className="overflow-x-auto border border-border rounded-md bg-white">
                      <table className="min-w-full text-[11px] font-mono">
                        <thead className="bg-subtle/60 border-b border-border text-secondary">
                          <tr>
                            {(csvInspection.headers || []).map((hdr) => (
                              <th key={hdr} className="px-2.5 py-1.5 text-left font-bold whitespace-nowrap">
                                {hdr}
                              </th>
                            ))}
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-border text-muted">
                          {csvInspection.preview_rows.map((row, rIdx) => (
                            <tr key={rIdx}>
                              {(csvInspection.headers || []).map((hdr) => (
                                <td key={hdr} className="px-2.5 py-1 whitespace-nowrap">
                                  {row[hdr] !== '' && row[hdr] !== undefined ? row[hdr] : '—'}
                                </td>
                              ))}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Progress Bar */}
        {isProcessing && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-muted">
              <span className="flex items-center gap-2">
                <span className="w-3.5 h-3.5 border-2 border-primary border-t-transparent rounded-full animate-spin" />
                <span>Packet Processing Engine: Extracting layers and validating records...</span>
              </span>
              <span className="font-bold text-secondary">{uploadProgress}%</span>
            </div>
            <div className="w-full h-2 bg-subtle rounded-full overflow-hidden">
              <div
                className="h-full bg-primary transition-all duration-300 ease-out"
                style={{ width: `${uploadProgress}%` }}
              />
            </div>
          </div>
        )}

        {/* Action Button */}
        {!resultBatch && (
          <button
            onClick={handleStartProcessing}
            disabled={!selectedFile || isProcessing || inspectingCsv}
            className="w-full py-3 px-4 bg-primary hover:bg-primary-hover active:bg-primary disabled:opacity-40 disabled:cursor-not-allowed text-white font-bold rounded-md text-sm flex items-center justify-center gap-2 transition shadow-2xs"
          >
            <Cpu className="w-4 h-4" />
            <span>Process Capture with Packet Processing Engine</span>
          </button>
        )}

        {/* Success Output Card */}
        {resultBatch && resultBatch.persistence_verified !== false && resultBatch.processing_status !== 'FAILED' && (
          <div className="p-6 rounded-md bg-primary/5 border border-primary/20 space-y-4 animate-fadeIn">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-primary font-bold text-base">
                <CheckCircle2 className="w-5 h-5 text-primary" />
                <span>
                  {String(resultBatch.file_format).toLowerCase() === 'csv'
                    ? 'CSV Traffic Log File Successfully Processed'
                    : 'PCAP Capture File Successfully Processed'}
                </span>
              </div>
              <StatusBadge value={resultBatch.processing_status} />
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">FILE NAME</span>
                <span className="text-secondary font-bold truncate block mt-0.5" title={resultBatch.file_name}>
                  {resultBatch.file_name}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">FORMAT</span>
                <span className="text-secondary font-bold uppercase mt-0.5 block">{resultBatch.file_format}</span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">BATCH ID</span>
                <span className="text-secondary font-bold font-mono truncate block mt-0.5" title={resultBatch.batch_id}>
                  {resultBatch.batch_id}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">TOTAL RECORDS</span>
                <span className="text-primary font-extrabold mt-0.5 block">{resultBatch.total_records}</span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">ACCEPTED / PROCESSED</span>
                <span className="text-secondary font-extrabold mt-0.5 block">
                  {resultBatch.accepted_rows ?? resultBatch.processed_records}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">REJECTED / FAILED</span>
                <span className={`font-extrabold mt-0.5 block ${(resultBatch.rejected_rows ?? resultBatch.failed_records ?? 0) > 0 ? 'text-error' : 'text-secondary'}`}>
                  {resultBatch.rejected_rows ?? resultBatch.failed_records ?? 0}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">STORED TRAFFIC LOGS</span>
                <span className="text-primary font-extrabold mt-0.5 block">
                  {resultBatch.logs_stored ?? resultBatch.persisted_records ?? resultBatch.summary?.logs_stored ?? 0}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">DETECTION RESULTS</span>
                <span className="text-secondary font-extrabold mt-0.5 block">
                  {resultBatch.detection_results_stored ?? resultBatch.detection_results_count ?? resultBatch.summary?.detection_results_stored ?? 0}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">ALERTS GENERATED</span>
                <span className="text-secondary font-extrabold mt-0.5 block">
                  {resultBatch.alerts_generated ?? resultBatch.summary?.alerts_generated ?? 0}
                </span>
              </div>
              <div className="p-3 rounded-md bg-white border border-border">
                <span className="text-muted block text-[11px]">PROCESSING ERRORS</span>
                <span className="text-secondary font-extrabold mt-0.5 block">
                  {resultBatch.errors_stored ?? resultBatch.processing_errors_count ?? resultBatch.summary?.errors_stored ?? 0}
                </span>
              </div>
            </div>

            {Array.isArray(resultBatch.validation_errors) && resultBatch.validation_errors.length > 0 && (
              <div className="p-3.5 rounded-md bg-white border border-error/30 text-xs space-y-1.5">
                <div className="font-bold text-error flex items-center gap-1.5">
                  <AlertCircle className="w-4 h-4" />
                  <span>Rejected Row Validation Errors ({resultBatch.validation_errors.length} shown):</span>
                </div>
                <ul className="list-disc pl-5 text-muted space-y-0.5 max-h-32 overflow-y-auto font-mono text-[11px]">
                  {resultBatch.validation_errors.map((errText, idx) => (
                    <li key={idx}>{errText}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="pt-3 flex flex-col sm:flex-row items-center justify-end gap-3">
              <button
                onClick={() => {
                  setSelectedFile(null);
                  setResultBatch(null);
                  setCsvInspection(null);
                  setManualMapping({});
                  setShowManualMapping(false);
                  setCaptureStartTime('');
                }}
                className="w-full sm:w-auto py-2 px-4 rounded-md bg-white hover:bg-subtle text-xs text-secondary border border-border font-bold transition"
              >
                Upload Another Capture
              </button>
              <button
                onClick={() => navigate('/traffic-logs', { state: { batchId: resultBatch.batch_id } })}
                className="w-full sm:w-auto py-2 px-4 rounded-md bg-primary hover:bg-primary-hover text-white font-bold text-xs flex items-center justify-center gap-2 transition"
              >
                <span>Inspect Extracted Logs</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Processing Performance Comparison */}
      {resultBatch && (
        <ProcessingPerformanceComparison
          key={resultBatch.batch_id}
          data={resultBatch.performance_comparison}
          batchId={resultBatch.batch_id}
        />
      )}

      {/* Engine Architecture Context Box */}
      <div className="bg-white border border-border border-l-4 border-l-primary rounded-md p-5 space-y-2 text-xs">
        <h3 className="text-xs font-bold text-secondary flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-primary" />
          <span>E1 Log Processing Engine Architecture</span>
        </h3>
        <p className="text-muted leading-relaxed">
          The E1 engine validates capture formats, performs layer decoding (Ethernet, RadioTap, IEEE 802.11 Management/Control/Data, IPv4/IPv6, TCP/UDP), extracts standardized network features, and populates the <code className="text-primary font-mono bg-subtle px-1.5 py-0.5 rounded font-bold">Traffic_Log</code> entity in compliance with the approved 7-entity relational schema.
        </p>
      </div>
    </div>
  );
}
