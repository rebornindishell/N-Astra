import logging
from typing import Dict, List, Optional
from core.evidence.models import EvidenceRecord, Probe, ProbePurpose

logger = logging.getLogger("ai_asset_discovery.core.evidence.store")


class EvidenceStore:
    """In-memory audit store tracking evidence records and probes across experiment runs."""

    def __init__(self):
        self._records: Dict[str, EvidenceRecord] = {}

    def save_record(self, record: EvidenceRecord) -> None:
        self._records[record.experiment_id] = record

    def get_record(self, experiment_id: str) -> Optional[EvidenceRecord]:
        return self._records.get(experiment_id)

    def get_probes_by_purpose(self, experiment_id: str, purpose: ProbePurpose) -> List[Probe]:
        record = self.get_record(experiment_id)
        if not record:
            return []
        return [p for p in record.probes if p.purpose == purpose]

    def clear(self) -> None:
        self._records.clear()


# Global default store
evidence_store = EvidenceStore()
