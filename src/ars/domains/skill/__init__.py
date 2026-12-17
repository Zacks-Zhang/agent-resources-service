"""Skill 域：不可变根制品、扫描防护、发布状态机与内容寻址存储。

本包实现设计文档 §5.1 的根制品与 schema/model 层：Skill、SkillVersion、
SkillFile、SkillRelease、SkillSource、SkillScan 六个根实体，以及扫描规则、
发布状态机与内容寻址存储契约。依赖闭包、锁定、打包、安装与撤销由下游依赖层实现。

撤销不是本域实体的状态字段：撤销以独立事实记录承载，"已撤销" 只由事实派生。
"""

from .artifact_digest import content_digest, file_digest, manifest_digest
from .artifact_errors import (
    ArtifactNotFound,
    ContentDigestMismatch,
    ImmutableArtifact,
    InvalidRequest,
    SkillError,
    UnauthorizedCaller,
)
from .artifact_models import Skill, SkillSource, SkillVersion, SkillVisibility
from .artifact_scope import CallerScope
from .artifact_source_guard import (
    SourceCircuitOpen,
    SourceGuard,
    SourceRateLimited,
    SourceState,
)
from .artifact_store import (
    ArtifactBlob,
    ArtifactGrant,
    ArtifactStore,
    InMemoryArtifactStore,
    StoredArtifact,
)
from .event_models import skill_event
from .file_models import SkillFile, SkillFileRole, normalize_relative_path, validate_file_set
from .release_deletion import (
    DeletionPlan,
    RevocationFact,
    is_revoked,
    plan_deletion,
    revocation_reference,
)
from .release_evidence import (
    EvidenceRecord,
    EvidenceRecordReader,
    EvidenceVerificationError,
    EvidenceVerificationTarget,
    EvidenceVerifier,
    VerificationRequest,
)
from .release_models import (
    EvidenceKind,
    EvidenceReference,
    PublishEvidence,
    ReleaseState,
    RevocationFactReference,
    SkillRelease,
    next_states,
)
from .release_proof import VerificationAuthority, VerificationProof
from .scan_batch import BatchScanResult, scan_many
from .scan_models import ScanFinding, ScanVerdict, SkillScan
from .scan_rules import ScanLimits, ScanPolicy, scan_archive_bytes, scan_entries

__all__ = [
    "ArtifactBlob",
    "ArtifactGrant",
    "ArtifactNotFound",
    "ArtifactStore",
    "BatchScanResult",
    "CallerScope",
    "ContentDigestMismatch",
    "DeletionPlan",
    "EvidenceKind",
    "EvidenceRecord",
    "EvidenceRecordReader",
    "EvidenceReference",
    "EvidenceVerificationError",
    "EvidenceVerificationTarget",
    "EvidenceVerifier",
    "ImmutableArtifact",
    "InMemoryArtifactStore",
    "InvalidRequest",
    "PublishEvidence",
    "ReleaseState",
    "RevocationFact",
    "RevocationFactReference",
    "ScanFinding",
    "ScanLimits",
    "ScanPolicy",
    "ScanVerdict",
    "Skill",
    "SkillError",
    "SkillFile",
    "SkillFileRole",
    "SkillRelease",
    "SkillScan",
    "SkillSource",
    "SkillVersion",
    "SkillVisibility",
    "SourceCircuitOpen",
    "SourceGuard",
    "SourceRateLimited",
    "SourceState",
    "StoredArtifact",
    "UnauthorizedCaller",
    "VerificationAuthority",
    "VerificationProof",
    "VerificationRequest",
    "content_digest",
    "file_digest",
    "is_revoked",
    "manifest_digest",
    "next_states",
    "normalize_relative_path",
    "plan_deletion",
    "revocation_reference",
    "scan_archive_bytes",
    "scan_entries",
    "scan_many",
    "skill_event",
    "validate_file_set",
]
