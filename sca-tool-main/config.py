"""Application configuration loading for the SCA tool."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(slots=True)
class Config:
	"""Runtime configuration values loaded from environment variables."""

	nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvd_api_key: str | None = None
	cache_db_path: str = "vulnerabilities_cache.db"
	results_per_page: int = 200
	offline_mode: bool = False
	cache_ttl_hours: int = 24
	default_fail_on_severity: str = "HIGH"
	default_output_format: str = "console"


DEFAULT_CONFIG = Config()


def _env_int(name: str, default: int) -> int:
	raw = os.getenv(name)
	if raw is None:
		return default
	try:
		return int(raw)
	except ValueError:
		return default


def _env_bool(name: str, default: bool) -> bool:
	raw = os.getenv(name)
	if raw is None:
		return default
	value = raw.strip().lower()
	if value in {"1", "true", "yes", "on"}:
		return True
	if value in {"0", "false", "no", "off"}:
		return False
	return default


def load_config() -> Config:
	"""Load configuration from environment variables with safe defaults."""

	return Config(
		nvd_api_url=os.getenv("NVD_API_URL", DEFAULT_CONFIG.nvd_api_url),
		nvd_api_key=os.getenv("NVD_API_KEY") or None,
		cache_db_path=os.getenv("CACHE_DB_PATH", DEFAULT_CONFIG.cache_db_path),
		results_per_page=_env_int("RESULTS_PER_PAGE", DEFAULT_CONFIG.results_per_page),
		offline_mode=_env_bool("OFFLINE_MODE", DEFAULT_CONFIG.offline_mode),
		cache_ttl_hours=_env_int("CACHE_TTL_HOURS", DEFAULT_CONFIG.cache_ttl_hours),
		default_fail_on_severity=os.getenv(
			"DEFAULT_FAIL_ON_SEVERITY", DEFAULT_CONFIG.default_fail_on_severity
		).upper(),
		default_output_format=os.getenv(
			"DEFAULT_OUTPUT_FORMAT", DEFAULT_CONFIG.default_output_format
		).lower(),
	)

