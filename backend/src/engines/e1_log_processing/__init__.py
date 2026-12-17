"""E1: Log Processing Engine Package.

Provides packet capture ingestion, structural validation, Scapy-based streaming parsing,
record normalization, bounded concurrency, and pipeline orchestration.
"""

from .concurrent_processor import ConcurrentProcessor, ConcurrencyStats
from .csv_parser import (
    ALLOWED_MANUAL_CANONICAL_FIELDS,
    CsvBenchmarkInput,
    CsvHeaderValidationResult,
    CsvInspectionResult,
    CsvParseOutcome,
    CsvParser,
)
from .log_ingestion import IngestedFileMetadata, IngestionBatch, LogIngestion
from .log_parser import ParsedPacket, PcapParser
from .log_processor import (
    LogProcessor,
    ProcessedRecord,
    ProcessingCounters,
    ProcessingErrorRecord,
)
from .log_validation import LogValidator, ValidationResult
from .performance_benchmark import (
    E1PerformanceBenchmark,
    EquivalenceReport,
    verify_csv_output_equivalence,
    verify_output_equivalence,
)
from .processing_pipeline import (
    E1DetectionOutput,
    E1ProcessingPipeline,
    E1StorageOutput,
    PacketBatchProcessingResult,
    ProcessingSummary,
)

__all__ = [
    "LogIngestion",
    "IngestedFileMetadata",
    "IngestionBatch",
    "CsvParser",
    "CsvParseOutcome",
    "CsvBenchmarkInput",
    "CsvHeaderValidationResult",
    "CsvInspectionResult",
    "ALLOWED_MANUAL_CANONICAL_FIELDS",
    "LogValidator",
    "ValidationResult",
    "PcapParser",
    "ParsedPacket",
    "LogProcessor",
    "ProcessedRecord",
    "ProcessingErrorRecord",
    "ProcessingCounters",
    "ConcurrentProcessor",
    "ConcurrencyStats",
    "E1ProcessingPipeline",
    "ProcessingSummary",
    "PacketBatchProcessingResult",
    "E1DetectionOutput",
    "E1StorageOutput",
    "E1PerformanceBenchmark",
    "EquivalenceReport",
    "verify_output_equivalence",
    "verify_csv_output_equivalence",
]
