"""E1: Sequential vs Multithreaded Performance Benchmark Service.

Measures execution time of E1 packet normalization on identical preloaded
ParsedPacket records using sequential single-thread execution versus E1's
existing ConcurrentProcessor multithreaded execution, without triggering
database writes, E2 detection, or E4 alert side effects.
"""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from ...common.configuration import settings
from ...common.logger import get_logger
from .concurrent_processor import ConcurrentProcessor
from .csv_parser import CsvBenchmarkInput
from .log_parser import ParsedPacket
from .processing_pipeline import E1ProcessingPipeline, PacketBatchProcessingResult

logger = get_logger(__name__)

# Serialize benchmark comparisons across concurrent HTTP requests so competing
# benchmarks do not contend for CPU/GIL and distort each other's timings.
_BENCHMARK_MUTEX = threading.Lock()


def _format_duration(seconds: float) -> str:
    """Formats a duration in seconds into human-readable ms or seconds."""
    ms = seconds * 1000.0
    if abs(ms) < 1000.0:
        return f"{ms:.2f} ms"
    return f"{seconds:.3f} s"


@dataclass
class EquivalenceReport:
    """Detailed verification of output equivalence between sequential and multithreaded runs."""

    outputs_match: bool
    record_counts_match: bool
    error_counts_match: bool
    total_matches_input: bool
    no_duplicates: bool
    no_missing_records: bool
    normalized_fields_match: bool
    sequential_records: int
    multithreaded_records: int
    sequential_errors: int
    multithreaded_errors: int
    mismatch_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _verify_normalized_equivalence(
    sequential_result: PacketBatchProcessingResult,
    multithreaded_result: PacketBatchProcessingResult,
    expected_total: int,
    key_extractor: Callable[[Any], Any],
    should_check_timestamp: Optional[Callable[[Any], bool]] = None,
) -> EquivalenceReport:
    """Shared deterministic verification of normalized outputs between sequential and concurrent runs."""
    seq_recs = sequential_result.records
    mt_recs = multithreaded_result.records
    seq_errs = sequential_result.errors
    mt_errs = multithreaded_result.errors

    record_counts_match = (
        len(seq_recs) == len(mt_recs)
        and sequential_result.counters.processed_packets
        == multithreaded_result.counters.processed_packets
    )
    error_counts_match = (
        len(seq_errs) == len(mt_errs)
        and sequential_result.counters.failed_packets
        == multithreaded_result.counters.failed_packets
    )
    total_matches_input = (
        sequential_result.counters.total_packets == expected_total
        and multithreaded_result.counters.total_packets == expected_total
    )

    seq_keys = [key_extractor(r) for r in seq_recs]
    mt_keys = [key_extractor(r) for r in mt_recs]

    no_duplicates = (
        len(seq_keys) == len(set(seq_keys))
        and len(mt_keys) == len(set(mt_keys))
    )
    no_missing_records = sorted(seq_keys) == sorted(mt_keys)

    normalized_fields_match = True
    mismatch_reason: Optional[str] = None

    if not total_matches_input:
        mismatch_reason = (
            f"Total counter mismatch (expected {expected_total}, "
            f"seq={sequential_result.counters.total_packets}, "
            f"mt={multithreaded_result.counters.total_packets})."
        )
    elif not record_counts_match:
        mismatch_reason = (
            f"Processed record count mismatch (seq={len(seq_recs)}, mt={len(mt_recs)})."
        )
    elif not error_counts_match:
        mismatch_reason = (
            f"Error record count mismatch (seq={len(seq_errs)}, mt={len(mt_errs)})."
        )
    elif not no_duplicates:
        mismatch_reason = "Duplicate record index detected in output records."
    elif not no_missing_records:
        mismatch_reason = "Missing or mismatched record index set between modes."
    else:
        seq_sorted = sorted(seq_recs, key=key_extractor)
        mt_sorted = sorted(mt_recs, key=key_extractor)

        for s_rec, m_rec in zip(seq_sorted, mt_sorted):
            rec_key = key_extractor(s_rec)
            if (
                s_rec.batch_id != m_rec.batch_id
                or s_rec.source_address != m_rec.source_address
                or s_rec.destination_address != m_rec.destination_address
                or s_rec.source_mac != m_rec.source_mac
                or s_rec.destination_mac != m_rec.destination_mac
                or s_rec.protocol != m_rec.protocol
                or s_rec.log_details != m_rec.log_details
            ):
                normalized_fields_match = False
                mismatch_reason = f"Normalized payload mismatch at record key={rec_key}."
                break

            check_ts = True if should_check_timestamp is None else should_check_timestamp(rec_key)
            if check_ts and s_rec.timestamp != m_rec.timestamp:
                normalized_fields_match = False
                mismatch_reason = f"Normalized timestamp mismatch at record key={rec_key}."
                break

        if normalized_fields_match:
            seq_err_sigs = sorted((e.error_type, e.error_message) for e in seq_errs)
            mt_err_sigs = sorted((e.error_type, e.error_message) for e in mt_errs)
            if seq_err_sigs != mt_err_sigs:
                normalized_fields_match = False
                mismatch_reason = "Processing error signatures differed between modes."

    outputs_match = (
        record_counts_match
        and error_counts_match
        and total_matches_input
        and no_duplicates
        and no_missing_records
        and normalized_fields_match
    )

    return EquivalenceReport(
        outputs_match=outputs_match,
        record_counts_match=record_counts_match,
        error_counts_match=error_counts_match,
        total_matches_input=total_matches_input,
        no_duplicates=no_duplicates,
        no_missing_records=no_missing_records,
        normalized_fields_match=normalized_fields_match,
        sequential_records=len(seq_recs),
        multithreaded_records=len(mt_recs),
        sequential_errors=len(seq_errs),
        multithreaded_errors=len(mt_errs),
        mismatch_reason=mismatch_reason,
    )


def verify_output_equivalence(
    sequential_result: PacketBatchProcessingResult,
    multithreaded_result: PacketBatchProcessingResult,
    input_packets: Sequence[ParsedPacket],
) -> EquivalenceReport:
    """Verifies that sequential and multithreaded runs produced equivalent PCAP normalized outputs."""
    ts_by_index = {p.packet_index: p.timestamp for p in input_packets}
    return _verify_normalized_equivalence(
        sequential_result=sequential_result,
        multithreaded_result=multithreaded_result,
        expected_total=len(input_packets),
        key_extractor=lambda r: r.log_details.get("packet_index", 0),
        should_check_timestamp=lambda idx: ts_by_index.get(idx, 0.0) > 0,
    )


def verify_csv_output_equivalence(
    sequential_result: PacketBatchProcessingResult,
    multithreaded_result: PacketBatchProcessingResult,
    expected_total: int,
) -> EquivalenceReport:
    """Verifies that sequential and multithreaded CSV normalization produced equivalent outputs."""
    return _verify_normalized_equivalence(
        sequential_result=sequential_result,
        multithreaded_result=multithreaded_result,
        expected_total=expected_total,
        key_extractor=lambda r: (r.log_details.get("raw_details") or {}).get(
            "csv_row_number", r.log_details.get("packet_index", 0)
        ),
        should_check_timestamp=None,
    )


def build_performance_interpretation(
    total_records: int,
    seq_seconds: float,
    mt_seconds: float,
    worker_threads: int,
    improvement_pct: float,
    speedup: float,
    outputs_match: bool,
) -> str:
    """Generates an accurate, non-fabricated explanation of observed benchmark timings."""
    seq_str = _format_duration(seq_seconds)
    mt_str = _format_duration(mt_seconds)
    equiv_note = (
        "Output equivalence verified with zero lost or duplicated records."
        if outputs_match
        else "Warning: output equivalence check detected a discrepancy."
    )

    if mt_seconds < seq_seconds:
        base = (
            f"Sequential processing required {seq_str}, whereas multithreaded processing "
            f"({worker_threads} worker thread{'s' if worker_threads != 1 else ''}) completed "
            f"the same {total_records:,}-record E1 workload in {mt_str}. "
            f"This represents a {improvement_pct:.2f}% reduction in processing time "
            f"({speedup:.2f}x speedup)."
        )
        if speedup < max(1.0, worker_threads * 0.75):
            base += (
                " Speedup is sub-linear relative to worker count because Python's Global "
                "Interpreter Lock (GIL) serializes pure-Python bytecode execution for "
                "CPU-bound normalization alongside thread-pool scheduling overhead."
            )
        return f"{base} {equiv_note}"

    if mt_seconds > seq_seconds:
        overhead_pct = abs(improvement_pct)
        base = (
            f"Sequential processing completed the {total_records:,}-record E1 workload in "
            f"{seq_str}, whereas multithreaded processing ({worker_threads} worker "
            f"thread{'s' if worker_threads != 1 else ''}) required {mt_str} "
            f"({overhead_pct:.2f}% slower, {speedup:.2f}x speedup). "
            "Because E1 packet normalization on preloaded records is CPU-bound in Python, "
            "thread-pool creation, chunk dispatch, mutex synchronization, and Python's GIL "
            "contention outweigh concurrency benefits for this workload."
        )
        return f"{base} {equiv_note}"

    return (
        f"Sequential and multithreaded processing ({worker_threads} worker threads) "
        f"both completed the {total_records:,}-record E1 workload in {seq_str} (1.00x). "
        f"{equiv_note}"
    )


class E1PerformanceBenchmark:
    """Runs isolated, fair sequential vs multithreaded E1 processing comparisons."""

    def __init__(
        self,
        max_workers: Optional[int] = None,
        chunk_size: Optional[int] = None,
        timeout_seconds: float = 30.0,
        lock_timeout_seconds: float = 15.0,
    ) -> None:
        self.max_workers = max_workers or settings.default_workers
        self.chunk_size = chunk_size or settings.chunk_size
        self.timeout_seconds = timeout_seconds
        self.lock_timeout_seconds = lock_timeout_seconds

    def _execute_timed_comparison(
        self,
        batch_id: str,
        total_records: int,
        empty_error_message: str,
        warmup_fn: Optional[Callable[[], None]],
        run_sequential_fn: Callable[[], PacketBatchProcessingResult],
        run_concurrent_fn: Callable[[ConcurrentProcessor], PacketBatchProcessingResult],
        verify_equiv_fn: Callable[[PacketBatchProcessingResult, PacketBatchProcessingResult], EquivalenceReport],
        warmup: bool,
        iterations: Optional[int],
        production_e1_time_ms: Optional[float],
        input_format: str,
        workload_description: str,
    ) -> Dict[str, Any]:
        """Shared mutex-protected timing harness for PCAP and CSV E1 comparisons."""
        if total_records == 0:
            return {
                "batch_id": batch_id,
                "available": False,
                "status": "unavailable",
                "input_format": input_format,
                "total_records": 0,
                "error": empty_error_message,
                "outputs_match": False,
            }

        acquired = _BENCHMARK_MUTEX.acquire(timeout=self.lock_timeout_seconds)
        if not acquired:
            logger.warning(
                "Benchmark mutex acquisition timed out after %.1fs for batch %s.",
                self.lock_timeout_seconds,
                batch_id,
            )
            return {
                "batch_id": batch_id,
                "available": False,
                "status": "unavailable",
                "input_format": input_format,
                "total_records": total_records,
                "error": "Benchmark deferred because another benchmark execution is in progress.",
                "outputs_match": False,
            }

        try:
            chosen_iterations = (
                iterations
                if iterations is not None
                else (3 if total_records <= 20000 else 1)
            )
            chosen_iterations = max(1, chosen_iterations)

            bench_start = time.perf_counter()

            warmup_performed = False
            if warmup and warmup_fn is not None:
                warmup_fn()
                warmup_performed = True

            seq_runs: List[PacketBatchProcessingResult] = []
            mt_runs: List[PacketBatchProcessingResult] = []

            for i in range(chosen_iterations):
                if (time.perf_counter() - bench_start) > self.timeout_seconds:
                    return {
                        "batch_id": batch_id,
                        "available": False,
                        "status": "unavailable",
                        "input_format": input_format,
                        "total_records": total_records,
                        "error": f"Benchmark exceeded timeout ({self.timeout_seconds:.1f}s).",
                        "outputs_match": False,
                    }

                bench_cp = ConcurrentProcessor(
                    max_workers=self.max_workers,
                    chunk_size=self.chunk_size,
                )

                # Alternate order across iterations to minimize cache/frequency bias
                if i % 2 == 0:
                    seq_res = run_sequential_fn()
                    if (time.perf_counter() - bench_start) > self.timeout_seconds:
                        return {
                            "batch_id": batch_id,
                            "available": False,
                            "status": "unavailable",
                            "input_format": input_format,
                            "total_records": total_records,
                            "error": f"Benchmark exceeded timeout ({self.timeout_seconds:.1f}s).",
                            "outputs_match": False,
                        }
                    mt_res = run_concurrent_fn(bench_cp)
                else:
                    mt_res = run_concurrent_fn(bench_cp)
                    if (time.perf_counter() - bench_start) > self.timeout_seconds:
                        return {
                            "batch_id": batch_id,
                            "available": False,
                            "status": "unavailable",
                            "input_format": input_format,
                            "total_records": total_records,
                            "error": f"Benchmark exceeded timeout ({self.timeout_seconds:.1f}s).",
                            "outputs_match": False,
                        }
                    seq_res = run_sequential_fn()

                seq_runs.append(seq_res)
                mt_runs.append(mt_res)

            # Pick the median-duration execution for each mode
            seq_sorted = sorted(seq_runs, key=lambda r: r.execution_time_seconds)
            mt_sorted = sorted(mt_runs, key=lambda r: r.execution_time_seconds)
            median_seq = seq_sorted[len(seq_sorted) // 2]
            median_mt = mt_sorted[len(mt_sorted) // 2]

            equiv = verify_equiv_fn(median_seq, median_mt)

            seq_s = median_seq.execution_time_seconds
            mt_s = median_mt.execution_time_seconds
            seq_ms = seq_s * 1000.0
            mt_ms = mt_s * 1000.0

            time_saved_s = seq_s - mt_s
            time_saved_ms = seq_ms - mt_ms
            improvement_pct = ((seq_s - mt_s) / seq_s) * 100.0 if seq_s > 0 else 0.0
            speedup = (seq_s / mt_s) if mt_s > 0 else 0.0

            seq_throughput = (total_records / seq_s) if seq_s > 0 else 0.0
            mt_throughput = (total_records / mt_s) if mt_s > 0 else 0.0

            faster_mode = (
                "multithreaded"
                if mt_s < seq_s
                else ("sequential" if seq_s < mt_s else "tie")
            )

            interpretation = build_performance_interpretation(
                total_records=total_records,
                seq_seconds=seq_s,
                mt_seconds=mt_s,
                worker_threads=median_mt.worker_threads_used,
                improvement_pct=improvement_pct,
                speedup=speedup,
                outputs_match=equiv.outputs_match,
            )

            result: Dict[str, Any] = {
                "batch_id": batch_id,
                "available": True,
                "status": "completed",
                "input_format": input_format,
                "workload_description": workload_description,
                "total_records": total_records,
                "processed_records": median_mt.counters.processed_packets,
                "failed_records": median_mt.counters.failed_packets,
                "iterations": chosen_iterations,
                "warmup_performed": warmup_performed,
                "measurement_method": (
                    "median_perf_counter" if chosen_iterations > 1 else "single_perf_counter"
                ),
                "sequential": {
                    "start_time": median_seq.start_time,
                    "end_time": median_seq.end_time,
                    "execution_time_seconds": round(seq_s, 6),
                    "execution_time_ms": round(seq_ms, 4),
                    "throughput_records_per_second": round(seq_throughput, 2),
                    "worker_threads": 1,
                    "processing_mode": "Sequential",
                    "iteration_times_ms": [
                        round(r.execution_time_seconds * 1000.0, 4) for r in seq_runs
                    ],
                },
                "multithreaded": {
                    "start_time": median_mt.start_time,
                    "end_time": median_mt.end_time,
                    "execution_time_seconds": round(mt_s, 6),
                    "execution_time_ms": round(mt_ms, 4),
                    "throughput_records_per_second": round(mt_throughput, 2),
                    "worker_threads": median_mt.worker_threads_used,
                    "configured_workers": median_mt.configured_workers,
                    "chunks_processed": median_mt.chunks_processed,
                    "chunk_size": self.chunk_size,
                    "processing_mode": "Concurrent",
                    "iteration_times_ms": [
                        round(r.execution_time_seconds * 1000.0, 4) for r in mt_runs
                    ],
                },
                "comparison": {
                    "time_saved_ms": round(time_saved_ms, 4),
                    "time_saved_seconds": round(time_saved_s, 6),
                    "improvement_percentage": round(improvement_pct, 2),
                    "speedup": round(speedup, 4),
                    "faster_mode": faster_mode,
                },
                "outputs_match": equiv.outputs_match,
                "equivalence": equiv.to_dict(),
                "interpretation": interpretation,
            }
            if production_e1_time_ms is not None:
                result["production_e1_time_ms"] = round(production_e1_time_ms, 4)
            return result

        except Exception as exc:
            logger.error("E1 benchmark failed for batch %s: %s", batch_id, exc, exc_info=True)
            return {
                "batch_id": batch_id,
                "available": False,
                "status": "failed",
                "input_format": input_format,
                "total_records": total_records,
                "error": f"Benchmark execution failed: {str(exc)}",
                "outputs_match": False,
            }
        finally:
            _BENCHMARK_MUTEX.release()

    def run_comparison(
        self,
        parsed_packets: Sequence[ParsedPacket],
        batch_id: str,
        pipeline: Optional[E1ProcessingPipeline] = None,
        warmup: bool = True,
        iterations: Optional[int] = None,
        production_e1_time_ms: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Executes Mode A (sequential) and Mode B (multithreaded) on identical ParsedPackets."""
        total_records = len(parsed_packets)
        runner = pipeline or E1ProcessingPipeline(max_workers=self.max_workers)

        def _warmup() -> None:
            warmup_slice = parsed_packets[: min(total_records, 500)]
            warmup_cp = ConcurrentProcessor(
                max_workers=self.max_workers,
                chunk_size=self.chunk_size,
            )
            runner.process_packets_sequential(warmup_slice, batch_id=batch_id)
            runner.process_packets_concurrent(
                warmup_slice,
                batch_id=batch_id,
                concurrent_processor=warmup_cp,
            )

        return self._execute_timed_comparison(
            batch_id=batch_id,
            total_records=total_records,
            empty_error_message="No parsed packet records available for performance benchmarking.",
            warmup_fn=_warmup,
            run_sequential_fn=lambda: runner.process_packets_sequential(
                parsed_packets, batch_id=batch_id
            ),
            run_concurrent_fn=lambda cp: runner.process_packets_concurrent(
                parsed_packets,
                batch_id=batch_id,
                concurrent_processor=cp,
            ),
            verify_equiv_fn=lambda s_res, m_res: verify_output_equivalence(
                sequential_result=s_res,
                multithreaded_result=m_res,
                input_packets=parsed_packets,
            ),
            warmup=warmup,
            iterations=iterations,
            production_e1_time_ms=production_e1_time_ms,
            input_format="pcap",
            workload_description=(
                "Isolated E1 record normalization benchmark on identical preloaded packet records"
            ),
        )

    def run_csv_comparison(
        self,
        csv_input: Optional[CsvBenchmarkInput],
        batch_id: str,
        pipeline: Optional[E1ProcessingPipeline] = None,
        warmup: bool = True,
        iterations: Optional[int] = None,
        production_e1_time_ms: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Executes Mode A (sequential) and Mode B (multithreaded) on identical preloaded CSV rows."""
        if csv_input is None or not csv_input.is_valid_file or not csv_input.raw_rows:
            return {
                "batch_id": batch_id,
                "available": False,
                "status": "unavailable",
                "input_format": "csv",
                "total_records": 0,
                "error": "No valid CSV rows available for performance benchmarking.",
                "outputs_match": False,
            }

        total_records = len(csv_input.raw_rows)
        runner = pipeline or E1ProcessingPipeline(max_workers=self.max_workers)

        def _warmup() -> None:
            warmup_input = CsvBenchmarkInput(
                file_name=csv_input.file_name,
                is_valid_file=csv_input.is_valid_file,
                validation_status=csv_input.validation_status,
                raw_rows=csv_input.raw_rows[: min(total_records, 500)],
                header_result=csv_input.header_result,
                expected_col_count=csv_input.expected_col_count,
                capture_start_dt=csv_input.capture_start_dt,
                mapped_columns=csv_input.mapped_columns,
                warnings=csv_input.warnings,
            )
            warmup_cp = ConcurrentProcessor(
                max_workers=self.max_workers,
                chunk_size=self.chunk_size,
            )
            runner.process_csv_sequential(warmup_input, batch_id=batch_id)
            runner.process_csv_concurrent(
                warmup_input,
                batch_id=batch_id,
                concurrent_processor=warmup_cp,
            )

        return self._execute_timed_comparison(
            batch_id=batch_id,
            total_records=total_records,
            empty_error_message="No CSV rows available for performance benchmarking.",
            warmup_fn=_warmup,
            run_sequential_fn=lambda: runner.process_csv_sequential(
                csv_input, batch_id=batch_id
            )[1],
            run_concurrent_fn=lambda cp: runner.process_csv_concurrent(
                csv_input,
                batch_id=batch_id,
                concurrent_processor=cp,
            )[1],
            verify_equiv_fn=lambda s_res, m_res: verify_csv_output_equivalence(
                sequential_result=s_res,
                multithreaded_result=m_res,
                expected_total=total_records,
            ),
            warmup=warmup,
            iterations=iterations,
            production_e1_time_ms=production_e1_time_ms,
            input_format="csv",
            workload_description=(
                "Isolated E1 CSV row validation and normalization benchmark on identical preloaded CSV rows"
            ),
        )
