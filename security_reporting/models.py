from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional


@dataclass
class Finding:
    tool: str
    category: str
    severity: str
    title: str
    description: str
    file_path: Optional[str]
    line: Optional[int]
    fingerprint: str
    evidence: str

    def pointer(self) -> Optional[str]:
        if not self.file_path:
            return None
        if self.line:
            return f"{self.file_path}:{self.line}"
        return self.file_path


@dataclass
class DeltaReport:
    new: List[Finding]
    resolved: List[Finding]
    persistent: List[Finding]


@dataclass
class SecurityChangeView:
    attack_surface_before: List[str]
    attack_surface_after: List[str]
    trust_boundaries_introduced: List[str]
    permissions_expanded: List[str]
    permissions_reduced: List[str]
