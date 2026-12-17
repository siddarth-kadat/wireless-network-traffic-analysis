"""E1: Processing Pipeline Module.

Coordinates the end-to-end execution of Ingestion, Validation, Parsing,
Processing, and Concurrency, packaging structured outputs for E2 and E3.
"""

import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ...common.constants import ProcessingStatus, ValidationStatus
from ...common.logger import get_logger
from .concurrent_processor import ConcurrentProcessor
from .csv_parser import CsvBenchmarkInput, CsvParseOutcome, CsvParser
from .log_ingestion import IngestedFileMetadata, LogIngestion
from .log_parser import ParsedPacket, PcapParser
from .log_processor import (
    LogProcessor,
    ProcessedRecord,
    ProcessingCounters,
    ProcessingErrorRecord,
)
from .log_validation import LogValidator, ValidationResult

logger = get_logger(__name__)


@dataclass
class ProcessingSummary:
    """Summary metrics of a completed or failed PCAP file processing run."""

    batch_id: str
    file_name: str
    file_format: str
    file_size_bytes: int
    total_packets_encountered: int
    successfully_processed_packets: int
    failed_packets: int
    skipped_packets: int
    processing_start_time: str
    processing_completion_time: str
    duration_seconds: float
    packets_per_second: float
    processing_status: ProcessingStatus
    validation_status: ValidationStatus
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serializes summary to a plain dictionary."""
        d = asdict(self)
        d["processing_status"] = self.processing_status.value
        d["validation_status"] = self.validation_status.value
        return d


@dataclass
class E1DetectionOutput:
    """Output 1: Structured packet records prepared for E2 Suspicious Pattern Detection Engine."""

    batch_id: str
    records: List[ProcessedRecord]
    summary: ProcessingSummary


@dataclass
class E1StorageOutput:
    """Output 2: Prepared database entities for E3 Log and Alert Storage Engine."""

    batch_metadata: Dict[str, Any]  # Matches Log_Batch schema
    traffic_logs: List[Dict[str, Any]]  # Matches Traffic_Log schema
    errors: List[Dict[str, Any]]  # Matches Processing_Error schema
    summary: ProcessingSummary


@dataclass
class PacketBatchProcessingResult:
    """Detailed outcome and timing for an E1 packet-processing pass."""

    records: List[ProcessedRecord]
    errors: List[ProcessingErrorRecord]
    counters: ProcessingCounters
    start_time: float
    end_time: float
    execution_time_seconds: float
    worker_threads_used: int
    configured_workers: int
    mode: str
    chunks_processed: int = 1


class E1ProcessingPipeline:
    """Full coordinator for the E1 Log Processing Engine."""

    def __init__(
        self,
        max_workers: Optional[int] = None,
        max_file_size_bytes: Optional[int] = None,
        check_packet_integrity: bool = True,
    ) -> None:
        """Initializes pipeline components.

        Args:
            max_workers: Concurrency worker count.
            max_file_size_bytes: Configurable ingestion file size limit.
            check_packet_integrity: Whether to run deep truncation pre-checks in validator.
        """
        self.ingestion = LogIngestion(max_file_size_bytes=max_file_size_bytes)
        self.validator = LogValidator(check_packet_integrity=check_packet_integrity)
        self.parser = PcapParser()
        self.csv_parser = CsvParser()
        self.concurrent_processor = ConcurrentProcessor(max_workers=max_workers)

    def process_packets_sequential(
        self,
        parsed_packets: Sequence[ParsedPacket],
        batch_id: str,
    ) -> PacketBatchProcessingResult:
        """Processes preloaded ParsedPacket records sequentially on a single thread.

        Args:
            parsed_packets: Preloaded ParsedPacket sequence to process.
            batch_id: Batch identifier attached to normalized records.

        Returns:
            PacketBatchProcessingResult with high-resolution perf_counter timing.
        """
        processor = LogProcessor(batch_id=batch_id)
        processed_records: List[ProcessedRecord] = []
        processing_errors: List[ProcessingErrorRecord] = []

        start_time = time.perf_counter()
        for parsed_pkt in parsed_packets:
            rec, err = processor.process_packet(parsed_pkt)
            if rec is not None:
                processed_records.append(rec)
            if err is not None:
                processing_errors.append(err)
        end_time = time.perf_counter()

        elapsed = max(end_time - start_time, 1e-9) if parsed_packets else max(end_time - start_time, 0.0)
        return PacketBatchProcessingResult(
            records=processed_records,
            errors=processing_errors,
            counters=processor.counters,
            start_time=start_time,
            end_time=end_time,
            execution_time_seconds=elapsed,
            worker_threads_used=1 if parsed_packets else 0,
            configured_workers=1,
            mode="sequential",
            chunks_processed=1 if parsed_packets else 0,
        )

    def process_packets_concurrent(
        self,
        parsed_packets: Sequence[ParsedPacket],
        batch_id: str,
        concurrent_processor: Optional[ConcurrentProcessor] = None,
    ) -> PacketBatchProcessingResult:
        """Processes preloaded ParsedPacket records using E1 ConcurrentProcessor.

        Uses bounded chunking (chunk_stream), ThreadPoolExecutor worker threads,
        and threading.Lock synchronization to preserve deterministic ordering
        without race conditions, loss, or duplication.

        Args:
            parsed_packets: Preloaded ParsedPacket sequence to process.
            batch_id: Batch identifier attached to normalized records.
            concurrent_processor: Optional ConcurrentProcessor instance.

        Returns:
            PacketBatchProcessingResult with high-resolution perf_counter timing.
        """
        cp = concurrent_processor or self.concurrent_processor
        if not parsed_packets:
            start_time = time.perf_counter()
            end_time = time.perf_counter()
            return PacketBatchProcessingResult(
                records=[],
                errors=[],
                counters=ProcessingCounters(),
                start_time=start_time,
                end_time=end_time,
                execution_time_seconds=max(end_time - start_time, 0.0),
                worker_threads_used=0,
                configured_workers=cp.max_workers,
                mode="concurrent",
                chunks_processed=0,
            )

        agg_lock = threading.Lock()
        results_by_chunk: Dict[
            int,
            Tuple[List[ProcessedRecord], List[ProcessingErrorRecord], ProcessingCounters],
        ] = {}
        worker_thread_ids: Set[int] = set()

        def _process_chunk(indexed_chunk: Tuple[int, List[ParsedPacket]]) -> int:
            chunk_idx, chunk_packets = indexed_chunk
            tid = threading.get_ident()
            chunk_processor = LogProcessor(batch_id=batch_id)
            chunk_records: List[ProcessedRecord] = []
            chunk_errors: List[ProcessingErrorRecord] = []

            for parsed_pkt in chunk_packets:
                rec, err = chunk_processor.process_packet(parsed_pkt)
                if rec is not None:
                    chunk_records.append(rec)
                if err is not None:
                    chunk_errors.append(err)

            with agg_lock:
                worker_thread_ids.add(tid)
                results_by_chunk[chunk_idx] = (
                    chunk_records,
                    chunk_errors,
                    chunk_processor.counters,
                )
            return chunk_idx

        start_time = time.perf_counter()
        effective_chunk_size = cp.calculate_chunk_size(len(parsed_packets))
        indexed_chunks = list(
            enumerate(cp.chunk_stream(parsed_packets, chunk_size=effective_chunk_size))
        )

        cp.process_items_concurrently(
            items=indexed_chunks,
            task_fn=_process_chunk,
            task_description="packet chunks",
        )

        processed_records: List[ProcessedRecord] = []
        processing_errors: List[ProcessingErrorRecord] = []
        total_counters = ProcessingCounters()

        for chunk_idx in range(len(indexed_chunks)):
            chunk_recs, chunk_errs, chunk_cnt = results_by_chunk[chunk_idx]
            processed_records.extend(chunk_recs)
            processing_errors.extend(chunk_errs)
            total_counters.total_packets += chunk_cnt.total_packets
            total_counters.processed_packets += chunk_cnt.processed_packets
            total_counters.failed_packets += chunk_cnt.failed_packets
            total_counters.skipped_packets += chunk_cnt.skipped_packets

        end_time = time.perf_counter()
        elapsed = max(end_time - start_time, 1e-9)
        workers_used = max(1, len(worker_thread_ids))

        return PacketBatchProcessingResult(
            records=processed_records,
            errors=processing_errors,
            counters=total_counters,
            start_time=start_time,
            end_time=end_time,
            execution_time_seconds=elapsed,
            worker_threads_used=workers_used,
            configured_workers=cp.max_workers,
            mode="concurrent",
            chunks_processed=len(indexed_chunks),
        )

    def process_csv_sequential(
        self,
        csv_input: CsvBenchmarkInput,
        batch_id: str,
    ) -> Tuple[CsvParseOutcome, PacketBatchProcessingResult]:
        """Processes preloaded CSV rows sequentially on a single thread."""
        if not csv_input.raw_rows or csv_input.header_result is None:
            start_time = time.perf_counter()
            end_time = time.perf_counter()
            empty_outcome = CsvParseOutcome(
                is_valid_file=False,
                validation_status=csv_input.validation_status,
                file_errors=list(csv_input.file_errors),
                warnings=list(csv_input.warnings),
                mapped_columns=dict(csv_input.mapped_columns),
            )
            return empty_outcome, PacketBatchProcessingResult(
                records=[],
                errors=[],
                counters=ProcessingCounters(),
                start_time=start_time,
                end_time=end_time,
                execution_time_seconds=max(end_time - start_time, 0.0),
                worker_threads_used=0,
                configured_workers=1,
                mode="sequential",
                chunks_processed=0,
            )

        hdr_res = csv_input.header_result
        expected_col_count = csv_input.expected_col_count
        capture_start_dt = csv_input.capture_start_dt

        start_time = time.perf_counter()
        row_results = [
            self.csv_parser.normalize_csv_row(
                csv_line_num=csv_line_num,
                data_row_idx=data_row_idx,
                raw_row=raw_row,
                hdr_res=hdr_res,
                batch_id=batch_id,
                expected_col_count=expected_col_count,
                capture_start_dt=capture_start_dt,
            )
            for csv_line_num, data_row_idx, raw_row in csv_input.raw_rows
        ]
        outcome = self.csv_parser.aggregate_row_results(
            csv_input=csv_input,
            batch_id=batch_id,
            row_results=row_results,
        )
        end_time = time.perf_counter()
        elapsed = max(end_time - start_time, 1e-9)

        return outcome, PacketBatchProcessingResult(
            records=outcome.records,
            errors=outcome.errors,
            counters=outcome.counters,
            start_time=start_time,
            end_time=end_time,
            execution_time_seconds=elapsed,
            worker_threads_used=1,
            configured_workers=1,
            mode="sequential",
            chunks_processed=1,
        )

    def process_csv_concurrent(
        self,
        csv_input: CsvBenchmarkInput,
        batch_id: str,
        concurrent_processor: Optional[ConcurrentProcessor] = None,
    ) -> Tuple[CsvParseOutcome, PacketBatchProcessingResult]:
        """Processes preloaded CSV rows using E1 ConcurrentProcessor worker threads."""
        cp = concurrent_processor or self.concurrent_processor
        if not csv_input.raw_rows or csv_input.header_result is None:
            start_time = time.perf_counter()
            end_time = time.perf_counter()
            empty_outcome = CsvParseOutcome(
                is_valid_file=False,
                validation_status=csv_input.validation_status,
                file_errors=list(csv_input.file_errors),
                warnings=list(csv_input.warnings),
                mapped_columns=dict(csv_input.mapped_columns),
            )
            return empty_outcome, PacketBatchProcessingResult(
                records=[],
                errors=[],
                counters=ProcessingCounters(),
                start_time=start_time,
                end_time=end_time,
                execution_time_seconds=max(end_time - start_time, 0.0),
                worker_threads_used=0,
                configured_workers=cp.max_workers,
                mode="concurrent",
                chunks_processed=0,
            )

        hdr_res = csv_input.header_result
        expected_col_count = csv_input.expected_col_count
        capture_start_dt = csv_input.capture_start_dt
        agg_lock = threading.Lock()
        results_by_chunk: Dict[int, List[Any]] = {}
        worker_thread_ids: Set[int] = set()

        def _process_csv_chunk(indexed_chunk: Tuple[int, List[Tuple[int, int, List[str]]]]) -> int:
            chunk_idx, chunk_rows = indexed_chunk
            tid = threading.get_ident()
            chunk_res = [
                self.csv_parser.normalize_csv_row(
                    csv_line_num=csv_line_num,
                    data_row_idx=data_row_idx,
                    raw_row=raw_row,
                    hdr_res=hdr_res,
                    batch_id=batch_id,
                    expected_col_count=expected_col_count,
                    capture_start_dt=capture_start_dt,
                )
                for csv_line_num, data_row_idx, raw_row in chunk_rows
            ]
            with agg_lock:
                worker_thread_ids.add(tid)
                results_by_chunk[chunk_idx] = chunk_res
            return chunk_idx

        start_time = time.perf_counter()
        effective_chunk_size = cp.calculate_chunk_size(len(csv_input.raw_rows))
        indexed_chunks = list(
            enumerate(cp.chunk_stream(csv_input.raw_rows, chunk_size=effective_chunk_size))
        )

        cp.process_items_concurrently(
            items=indexed_chunks,
            task_fn=_process_csv_chunk,
            task_description="CSV row chunks",
        )

        merged_row_results: List[Any] = []
        for chunk_idx in range(len(indexed_chunks)):
            merged_row_results.extend(results_by_chunk[chunk_idx])

        outcome = self.csv_parser.aggregate_row_results(
            csv_input=csv_input,
            batch_id=batch_id,
            row_results=merged_row_results,
        )
        end_time = time.perf_counter()
        elapsed = max(end_time - start_time, 1e-9)
        workers_used = max(1, len(worker_thread_ids))

        return outcome, PacketBatchProcessingResult(
            records=outcome.records,
            errors=outcome.errors,
            counters=outcome.counters,
            start_time=start_time,
            end_time=end_time,
            execution_time_seconds=elapsed,
            worker_threads_used=workers_used,
            configured_workers=cp.max_workers,
            mode="concurrent",
            chunks_processed=len(indexed_chunks),
        )

    def process_file(
        self,
        file_path: Union[str, Path],
        batch_id: Optional[str] = None,
        user_id: Optional[str] = None,
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> Tuple[E1DetectionOutput, E1StorageOutput]:
        """Runs the complete E1 pipeline on a single PCAP or CSV file."""
        detection_output, storage_output, _, _ = self.process_file_with_packets(
            file_path=file_path,
            batch_id=batch_id,
            user_id=user_id,
            column_mapping=column_mapping,
            capture_start_time=capture_start_time,
        )
        return detection_output, storage_output

    def process_file_with_packets(
        self,
        file_path: Union[str, Path],
        batch_id: Optional[str] = None,
        user_id: Optional[str] = None,
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> Tuple[
        E1DetectionOutput,
        E1StorageOutput,
        List[ParsedPacket],
        Optional[PacketBatchProcessingResult],
    ]:
        """Runs the complete E1 pipeline and returns preloaded ParsedPackets."""
        det_out, stor_out, parsed_packets, _, batch_proc_result = self.process_file_with_benchmark_inputs(
            file_path=file_path,
            batch_id=batch_id,
            user_id=user_id,
            column_mapping=column_mapping,
            capture_start_time=capture_start_time,
        )
        return det_out, stor_out, parsed_packets, batch_proc_result

    def process_file_with_benchmark_inputs(
        self,
        file_path: Union[str, Path],
        batch_id: Optional[str] = None,
        user_id: Optional[str] = None,
        column_mapping: Optional[Dict[str, str]] = None,
        capture_start_time: Optional[str] = None,
    ) -> Tuple[
        E1DetectionOutput,
        E1StorageOutput,
        List[ParsedPacket],
        Optional[CsvBenchmarkInput],
        Optional[PacketBatchProcessingResult],
    ]:
        """Runs the complete E1 pipeline and returns preloaded PCAP/CSV inputs for isolated benchmarking.

        Keeping benchmark inputs in the return value (rather than on self) keeps
        the pipeline stateless and thread-safe across concurrent requests.
        """
        start_wall = time.time()
        start_iso = datetime.now(timezone.utc).isoformat()
        assigned_batch_id = batch_id or str(uuid.uuid4())
        file_path_obj = Path(file_path)
        file_name = file_path_obj.name
        file_format = file_path_obj.suffix.lstrip(".").lower()
        file_size = 0
        errors: List[str] = []
        warnings: List[str] = []
        processing_errors: List[ProcessingErrorRecord] = []
        processed_records: List[ProcessedRecord] = []
        parsed_packets: List[ParsedPacket] = []
        csv_benchmark_input: Optional[CsvBenchmarkInput] = None
        batch_proc_result: Optional[PacketBatchProcessingResult] = None
        counters = ProcessingCounters()
        validation_status = ValidationStatus.INVALID
        processing_status = ProcessingStatus.FAILED

        # Step 1: Ingestion
        try:
            metadata = self.ingestion.ingest_file(file_path, batch_id=assigned_batch_id)
            file_size = metadata.file_size_bytes
            file_format = metadata.file_format
        except Exception as exc:
            err_msg = f"Ingestion error: {str(exc)}"
            errors.append(err_msg)
            logger.error("File '%s' failed ingestion: %s", file_name, exc)
            det_out, stor_out = self._build_failure_outputs(
                assigned_batch_id,
                file_name,
                file_format,
                file_size,
                start_iso,
                start_wall,
                validation_status,
                errors,
                warnings,
                user_id,
            )
            return det_out, stor_out, [], None, None

        csv_metadata: Dict[str, Any] = {}
        # Step 2-4: Branch between CSV ingestion/parsing vs PCAP/PCAPNG pipeline
        if metadata.file_format == "csv":
            loaded_csv = self.csv_parser.load_csv_rows(
                metadata.file_path,
                column_mapping=column_mapping,
                capture_start_time=capture_start_time,
            )
            if not loaded_csv.is_valid_file or loaded_csv.header_result is None:
                validation_status = loaded_csv.validation_status
                errors.extend(loaded_csv.file_errors)
                warnings.extend(loaded_csv.warnings)
                logger.error("CSV '%s' failed validation: %s", file_name, errors)
            else:
                csv_outcome, batch_proc_result = self.process_csv_concurrent(
                    csv_input=loaded_csv,
                    batch_id=assigned_batch_id,
                )
                validation_status = csv_outcome.validation_status
                errors.extend(csv_outcome.file_errors)
                warnings.extend(csv_outcome.warnings)
                processed_records = csv_outcome.records
                processing_errors = csv_outcome.errors
                counters = csv_outcome.counters
                csv_metadata = {
                    "mapped_columns": csv_outcome.mapped_columns,
                    "protocol_sources": csv_outcome.protocol_sources,
                    "timestamp_modes": csv_outcome.timestamp_modes,
                }
                if csv_outcome.is_valid_file and loaded_csv.raw_rows:
                    csv_benchmark_input = loaded_csv

                if not csv_outcome.is_valid_file and not processed_records:
                    # Preserve row-level errors in summary.errors for clear API reporting
                    for row_err in processing_errors[:20]:
                        errors.append(row_err.error_message)
                    logger.error("CSV '%s' failed validation: %s", file_name, errors)
        else:
            # Step 2: PCAP/PCAPNG Validation
            val_res = self.validator.validate(metadata)
            validation_status = val_res.status
            errors.extend(val_res.errors)
            warnings.extend(val_res.warnings)

            if not val_res.is_valid:
                logger.error("File '%s' failed validation: %s", file_name, val_res.errors)
                det_out, stor_out = self._build_failure_outputs(
                    assigned_batch_id,
                    file_name,
                    file_format,
                    file_size,
                    start_iso,
                    start_wall,
                    validation_status,
                    errors,
                    warnings,
                    user_id,
                )
                return det_out, stor_out, [], None, None

            # Step 3 & 4: PCAP Parsing and Concurrent Processing
            try:
                packet_stream = self.parser.parse_file(metadata.file_path)
                for parsed_pkt in packet_stream:
                    parsed_packets.append(parsed_pkt)
            except Exception as exc:
                err_msg = f"Parsing pipeline interrupted: {str(exc)}"
                errors.append(err_msg)
                logger.error("Parsing failure on file '%s': %s", file_name, exc)

            if parsed_packets:
                try:
                    batch_proc_result = self.process_packets_concurrent(
                        parsed_packets=parsed_packets,
                        batch_id=assigned_batch_id,
                    )
                    processed_records = batch_proc_result.records
                    processing_errors = batch_proc_result.errors
                    counters = batch_proc_result.counters
                except Exception as exc:
                    err_msg = f"Concurrent processing interrupted: {str(exc)}"
                    errors.append(err_msg)
                    logger.error("Concurrent processing failure on file '%s': %s", file_name, exc)

        end_wall = time.time()
        end_iso = datetime.now(timezone.utc).isoformat()
        duration = max(end_wall - start_wall, 0.0001)

        total_pkts = counters.total_packets
        proc_pkts = counters.processed_packets
        failed_pkts = counters.failed_packets
        skipped_pkts = counters.skipped_packets
        pps = round(total_pkts / duration, 2)

        if total_pkts == 0 and not errors:
            errors.append("No packets found in capture file.")
            processing_status = ProcessingStatus.FAILED
        elif failed_pkts == 0 and not errors:
            processing_status = ProcessingStatus.SUCCESS
        elif proc_pkts > 0:
            processing_status = ProcessingStatus.PARTIAL_SUCCESS
        else:
            processing_status = ProcessingStatus.FAILED

        summary = ProcessingSummary(
            batch_id=assigned_batch_id,
            file_name=file_name,
            file_format=file_format,
            file_size_bytes=file_size,
            total_packets_encountered=total_pkts,
            successfully_processed_packets=proc_pkts,
            failed_packets=failed_pkts,
            skipped_packets=skipped_pkts,
            processing_start_time=start_iso,
            processing_completion_time=end_iso,
            duration_seconds=round(duration, 4),
            packets_per_second=pps,
            processing_status=processing_status,
            validation_status=validation_status,
            errors=errors,
            warnings=warnings,
        )

        # Build Output 1 (E2)
        detection_output = E1DetectionOutput(
            batch_id=assigned_batch_id,
            records=processed_records,
            summary=summary,
        )

        # Build Output 2 (E3)
        batch_meta = {
            "batch_id": assigned_batch_id,
            "user_id": user_id,
            "file_name": file_name,
            "file_format": file_format,
            "submitted_at": start_iso,
            "processing_status": processing_status.value,
            "total_records": total_pkts,
            "processed_records": proc_pkts,
            "failed_records": failed_pkts,
        }
        if csv_metadata:
            batch_meta.update(csv_metadata)

        traffic_logs = [r.to_dict() for r in processed_records]
        error_dicts = [e.to_dict() for e in processing_errors]

        storage_output = E1StorageOutput(
            batch_metadata=batch_meta,
            traffic_logs=traffic_logs,
            errors=error_dicts,
            summary=summary,
        )

        logger.info(
            "Completed E1 pipeline for '%s': Status=%s, Processed=%d/%d packets, Time=%.2fs",
            file_name,
            processing_status.value,
            proc_pkts,
            total_pkts,
            duration,
        )

        return detection_output, storage_output, parsed_packets, csv_benchmark_input, batch_proc_result

    def process_multiple_files(
        self,
        file_paths: Sequence[Union[str, Path]],
        batch_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> List[Tuple[E1DetectionOutput, E1StorageOutput]]:
        """Processes multiple PCAP files concurrently.

        Ensures that failures in one file do not abort execution of other valid files.

        Args:
            file_paths: Sequence of file paths to process.
            batch_id: Optional shared batch ID.
            user_id: Optional user identifier.

        Returns:
            List of (E1DetectionOutput, E1StorageOutput) tuples.
        """
        def _safe_process(path: Union[str, Path]) -> Tuple[E1DetectionOutput, E1StorageOutput]:
            try:
                return self.process_file(path, batch_id=batch_id, user_id=user_id)
            except Exception as exc:
                logger.error("Unhandled error processing '%s': %s", path, exc)
                # Return failure output instead of raising to protect other files
                p_obj = Path(path)
                return self._build_failure_outputs(
                    batch_id or str(uuid.uuid4()),
                    p_obj.name,
                    p_obj.suffix.lstrip("."),
                    0,
                    datetime.now(timezone.utc).isoformat(),
                    time.time(),
                    ValidationStatus.INVALID,
                    [f"Unhandled pipeline error: {str(exc)}"],
                    [],
                    user_id,
                )

        return self.concurrent_processor.process_items_concurrently(
            items=file_paths,
            task_fn=_safe_process,
            task_description="PCAP files",
        )

    def _build_failure_outputs(
        self,
        batch_id: str,
        file_name: str,
        file_format: str,
        file_size: int,
        start_iso: str,
        start_wall: float,
        validation_status: ValidationStatus,
        errors: List[str],
        warnings: List[str],
        user_id: Optional[str] = None,
    ) -> Tuple[E1DetectionOutput, E1StorageOutput]:
        """Helper to construct structured failure outputs for E2 and E3."""
        end_wall = time.time()
        end_iso = datetime.now(timezone.utc).isoformat()
        duration = max(end_wall - start_wall, 0.0001)

        summary = ProcessingSummary(
            batch_id=batch_id,
            file_name=file_name,
            file_format=file_format,
            file_size_bytes=file_size,
            total_packets_encountered=0,
            successfully_processed_packets=0,
            failed_packets=0,
            skipped_packets=0,
            processing_start_time=start_iso,
            processing_completion_time=end_iso,
            duration_seconds=round(duration, 4),
            packets_per_second=0.0,
            processing_status=ProcessingStatus.FAILED,
            validation_status=validation_status,
            errors=errors,
            warnings=warnings,
        )

        detection_output = E1DetectionOutput(
            batch_id=batch_id,
            records=[],
            summary=summary,
        )

        batch_meta = {
            "batch_id": batch_id,
            "user_id": user_id,
            "file_name": file_name,
            "file_format": file_format,
            "submitted_at": start_iso,
            "processing_status": ProcessingStatus.FAILED.value,
            "total_records": 0,
            "processed_records": 0,
            "failed_records": 0,
        }

        storage_output = E1StorageOutput(
            batch_metadata=batch_meta,
            traffic_logs=[],
            errors=[
                {
                    "error_id": str(uuid.uuid4()),
                    "batch_id": batch_id,
                    "log_id": None,
                    "error_type": "PipelineFailure",
                    "error_message": "; ".join(errors),
                    "error_timestamp": end_iso,
                }
            ],
            summary=summary,
        )

        return detection_output, storage_output
