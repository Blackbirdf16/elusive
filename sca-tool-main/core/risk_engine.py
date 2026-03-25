"""Risk score calculations for dependency scan results."""

from __future__ import annotations

from core.models import Vulnerability


# Best-effort popularity percentiles (0..100). Higher means wider ecosystem usage.
# This improves risk prioritization even without live downloads/stars APIs.
_POPULARITY_PERCENTILES: dict[tuple[str, str], int] = {
	("python", "requests"): 95,
	("python", "flask"): 92,
	("python", "django"): 94,
	("python", "numpy"): 98,
	("python", "pandas"): 96,
	("python", "pyyaml"): 88,
	("maven", "org.springframework:spring-core"): 95,
	("maven", "org.apache.logging.log4j:log4j-core"): 90,
	("maven", "com.fasterxml.jackson.core:jackson-databind"): 94,
	("maven", "commons-io:commons-io"): 89,
}


class RiskEngine:
	"""Compute risk score and severity buckets from vulnerabilities."""

	def __init__(self, popularity_weight: float = 0.15) -> None:
		# Controls how much popularity influences risk (0 disables).
		self.popularity_weight = max(0.0, min(0.5, popularity_weight))

	@staticmethod
	def clamp_business_impact(business_impact: int) -> int:
		"""Clamp business impact to the accepted range [1, 5]."""

		return max(1, min(5, business_impact))

	@staticmethod
	def scope_factor(scope: str) -> float:
		"""Return a multiplicative factor for dependency scope."""

		return 1.0 if scope.lower() == "production" else 0.6

	@staticmethod
	def popularity_percentile(name: str | None, ecosystem: str | None) -> int:
		"""Return package popularity percentile (0..100), defaulting to neutral (50)."""

		if not name or not ecosystem:
			return 50
		return _POPULARITY_PERCENTILES.get((ecosystem.lower(), name.lower()), 50)

	def popularity_factor(self, name: str | None, ecosystem: str | None) -> float:
		"""Return multiplicative popularity factor around 1.0.

		At default weight 0.15, factor ranges approximately from 0.925 to 1.075.
		"""

		percentile = self.popularity_percentile(name, ecosystem)
		centered = (percentile - 50) / 50.0  # -1..+1
		return 1.0 + centered * self.popularity_weight * 0.5

	def compute_risk(
		self,
		vulns: list[Vulnerability],
		scope: str = "production",
		business_impact: int = 3,
		dependency_name: str | None = None,
		ecosystem: str | None = None,
	) -> float:
		"""Compute a configurable risk score for a dependency."""

		if not vulns:
			return 0.0

		base = max((v.cvss_score for v in vulns), default=0.0)
		scope_factor = self.scope_factor(scope)
		business_factor = self.clamp_business_impact(business_impact) / 5
		exploit_bonus = 1.0 if any(v.exploit_available for v in vulns) else 0.0
		popularity_factor = self.popularity_factor(dependency_name, ecosystem)
		score = ((base * 0.7 + 3 * business_factor) * scope_factor + exploit_bonus) * popularity_factor
		return round(score, 2)

	@staticmethod
	def severity_bucket(score: float) -> str:
		"""Map numerical score to severity bucket."""

		if score >= 9.0:
			return "CRITICAL"
		if score >= 7.0:
			return "HIGH"
		if score >= 4.0:
			return "MEDIUM"
		if score > 0:
			return "LOW"
		return "NONE"

