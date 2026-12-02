"""Streamlined grouped configuration for YASAVulAgent."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-flash"
DEFAULT_REQUEST_TIMEOUT = 180

DEFAULT_AGENT_CONTEXT_TOKENS = 96_000
DEFAULT_AGENT_COMPACTION_TRIGGER = 0.85
DEFAULT_AGENT_COMPACTION_TARGET = 0.40
DEFAULT_AGENT_TOOL_RESULT_TOKENS = 4_000
DEFAULT_AGENT_MAX_CONCURRENCY = 4
DEFAULT_AGENT_MAX_RETRIES = 3

DEFAULT_STAGE_TIMEOUT = 1800
DEFAULT_INIT_TIMEOUT = 900
DEFAULT_DISCOVER_TIMEOUT = 900
DEFAULT_AUDIT_TIMEOUT = 3600
DEFAULT_VALIDATE_TIMEOUT = 1800
DEFAULT_REPORT_TIMEOUT = 600

DEFAULT_YASA_SOURCE_PATH = "tools/yasa-mcp"
DEFAULT_YASA_BIN_PATH = "tools/yasa"
DEFAULT_YASA_INIT_TIMEOUT = 3600
DEFAULT_YASA_STATUS_TIMEOUT = 120
DEFAULT_YASA_MCP_TIMEOUT = 60
DEFAULT_CWE_ARCHIVE_PATH = ".knowledge/cwe-top25-1435.xml.zip"
DEFAULT_COMMAND_TIMEOUT = 300

DEFAULT_DOCKER_BIN = "docker"
DEFAULT_DOCKER_MIRROR = ""
DEFAULT_DOCKER_MEMORY = "2g"
DEFAULT_DOCKER_CPUS = 2.0
DEFAULT_DOCKER_BUILD_TIMEOUT = 300
DEFAULT_VALIDATE_ENV_MAX_ROUNDS = 32
DEFAULT_VALIDATE_ENV_MAX_MODEL_CALLS = 48
DEFAULT_VALIDATE_ENV_MAX_BUILD_ATTEMPTS = 4
DEFAULT_VALIDATE_ENV_SMOKE_CONTINUATION_ROUNDS = 8
DEFAULT_VALIDATE_VERIFIER_BATCH_SIZE = 3
DEFAULT_VALIDATE_MAX_FINDINGS = 10
ENV_CACHE_MODES = ("auto", "reuse", "refresh", "off")
DEFAULT_VALIDATE_ENV_CACHE_MODE = "auto"
DEFAULT_VALIDATE_ENV_CACHE_DIR = "~/.cache/yasa-vulnagent/env-cache"
DEFAULT_VALIDATE_RECIPE_DIR = ""
DEFAULT_VALIDATE_ALLOW_SIDECAR = True
DEFAULT_VALIDATE_ENV_CACHE_MAX_IMAGES = 10
DEFAULT_VALIDATE_ENV_CACHE_TTL_DAYS = 30
DOCKER_CLEANUP_MODES = ("keep", "on_complete", "always")
DEFAULT_DOCKER_CLEANUP = "keep"
DEFAULT_REPORT_LANGUAGE = "en"
DEFAULT_REPORT_ALLOW_STATIC = True

AUDIT_MODES = ("combined", "discover", "history")
DEFAULT_AUDIT_MODE = "combined"


@dataclass(frozen=True)
class LlmSettings:
    model: str = DEFAULT_MODEL
    api_key: str = ""
    base_url: str = DEFAULT_BASE_URL
    request_timeout: int = DEFAULT_REQUEST_TIMEOUT


@dataclass(frozen=True)
class AgentSettings:
    context_tokens: int = DEFAULT_AGENT_CONTEXT_TOKENS
    compaction_trigger: float = DEFAULT_AGENT_COMPACTION_TRIGGER
    compaction_target: float = DEFAULT_AGENT_COMPACTION_TARGET
    tool_result_tokens: int = DEFAULT_AGENT_TOOL_RESULT_TOKENS
    max_concurrency: int = DEFAULT_AGENT_MAX_CONCURRENCY
    max_retries: int = DEFAULT_AGENT_MAX_RETRIES


@dataclass(frozen=True)
class BudgetSettings:
    max_total_tokens: int = 0
    max_total_cost: float = 0.0
    stage_timeout: int = DEFAULT_STAGE_TIMEOUT
    init_timeout: int = DEFAULT_INIT_TIMEOUT
    discover_timeout: int = DEFAULT_DISCOVER_TIMEOUT
    audit_timeout: int = DEFAULT_AUDIT_TIMEOUT
    validate_timeout: int = DEFAULT_VALIDATE_TIMEOUT
    report_timeout: int = DEFAULT_REPORT_TIMEOUT
    price_table: str = ""


@dataclass(frozen=True)
class InfraSettings:
    yasa_source_path: str = DEFAULT_YASA_SOURCE_PATH
    yasa_bin_path: str = DEFAULT_YASA_BIN_PATH
    yasa_init_timeout: int = DEFAULT_YASA_INIT_TIMEOUT
    yasa_status_timeout: int = DEFAULT_YASA_STATUS_TIMEOUT
    yasa_mcp_timeout: int = DEFAULT_YASA_MCP_TIMEOUT
    cwe_archive_path: str = DEFAULT_CWE_ARCHIVE_PATH
    command_timeout: int = DEFAULT_COMMAND_TIMEOUT


@dataclass(frozen=True)
class DockerSettings:
    docker_bin: str = DEFAULT_DOCKER_BIN
    docker_mirror: str = DEFAULT_DOCKER_MIRROR
    docker_memory: str = DEFAULT_DOCKER_MEMORY
    docker_cpus: float = DEFAULT_DOCKER_CPUS
    docker_cleanup: str = DEFAULT_DOCKER_CLEANUP
    docker_build_timeout: int = DEFAULT_DOCKER_BUILD_TIMEOUT
    docker_build_args: tuple[tuple[str, str], ...] = ()
    env_max_rounds: int = DEFAULT_VALIDATE_ENV_MAX_ROUNDS
    env_max_model_calls: int = DEFAULT_VALIDATE_ENV_MAX_MODEL_CALLS
    env_max_build_attempts: int = DEFAULT_VALIDATE_ENV_MAX_BUILD_ATTEMPTS
    env_smoke_continuation_rounds: int = DEFAULT_VALIDATE_ENV_SMOKE_CONTINUATION_ROUNDS
    verifier_batch_size: int = DEFAULT_VALIDATE_VERIFIER_BATCH_SIZE
    max_validate_findings: int = DEFAULT_VALIDATE_MAX_FINDINGS
    env_cache_mode: str = DEFAULT_VALIDATE_ENV_CACHE_MODE
    env_cache_dir: str = DEFAULT_VALIDATE_ENV_CACHE_DIR
    recipe_dir: str = DEFAULT_VALIDATE_RECIPE_DIR
    allow_sidecar: bool = DEFAULT_VALIDATE_ALLOW_SIDECAR
    env_cache_max_images: int = DEFAULT_VALIDATE_ENV_CACHE_MAX_IMAGES
    env_cache_ttl_days: int = DEFAULT_VALIDATE_ENV_CACHE_TTL_DAYS

    @property
    def build_args_dict(self) -> dict[str, str]:
        return dict(self.docker_build_args)


@dataclass(frozen=True)
class Settings:
    llm: LlmSettings = field(default_factory=LlmSettings)
    agent: AgentSettings = field(default_factory=AgentSettings)
    budget: BudgetSettings = field(default_factory=BudgetSettings)
    infra: InfraSettings = field(default_factory=InfraSettings)
    docker: DockerSettings = field(default_factory=DockerSettings)
    report_language: str = DEFAULT_REPORT_LANGUAGE
    report_allow_static: bool = DEFAULT_REPORT_ALLOW_STATIC
    audit_mode: str = DEFAULT_AUDIT_MODE

    # Convenience flat accessors for shared helpers (model.py, yasa, cwe, etc.)
    @property
    def api_key(self) -> str:
        return self.llm.api_key

    @property
    def base_url(self) -> str:
        return self.llm.base_url

    @property
    def model(self) -> str:
        return self.llm.model

    @property
    def request_timeout(self) -> int:
        return self.llm.request_timeout

    @property
    def yasa_source_path(self) -> str:
        return self.infra.yasa_source_path

    @property
    def yasa_bin_path(self) -> str:
        return self.infra.yasa_bin_path

    @property
    def cwe_archive_path(self) -> str:
        return self.infra.cwe_archive_path

    @property
    def usage_price_table(self) -> Path | None:
        raw = self.budget.price_table.strip()
        return resolve_project_path(raw) if raw else None

    def stage_timeout_for(self, stage: str) -> int:
        table = {
            "init": self.budget.init_timeout,
            "discover": self.budget.discover_timeout,
            "audit": self.budget.audit_timeout,
            "validate": self.budget.validate_timeout,
            "report": self.budget.report_timeout,
        }
        return max(1, int(table.get(stage, self.budget.stage_timeout)))

    def safe_dict(self) -> dict[str, Any]:
        """Serialize non-secret configuration for run.json."""
        data = asdict(self)
        data["llm"].pop("api_key", None)
        # Only serialize build-arg keys (values may contain proxy credentials)
        data["docker"]["docker_build_args"] = sorted(k for k, _ in self.docker.docker_build_args)
        # Keep top-level keys read by deterministic init checks (cwe/yasa)
        data["cwe_archive_path"] = self.infra.cwe_archive_path
        data["yasa_source_path"] = self.infra.yasa_source_path
        data["yasa_bin_path"] = self.infra.yasa_bin_path
        data["yasa_init_timeout"] = self.infra.yasa_init_timeout
        data["yasa_status_timeout"] = self.infra.yasa_status_timeout
        data["yasa_mcp_timeout"] = self.infra.yasa_mcp_timeout
        data["model"] = self.llm.model
        data["base_url"] = self.llm.base_url
        return data


def resolve_project_path(value: str | Path) -> Path:
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    return PROJECT_ROOT / path


def parse_dotenv(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        val = raw_value.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def _positive_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = str(env.get(key, "")).strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a positive integer") from exc
    if value <= 0:
        raise ValueError(f"{key} must be a positive integer")
    return value


def _non_negative_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = str(env.get(key, "")).strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a non-negative integer") from exc
    if value < 0:
        raise ValueError(f"{key} must be a non-negative integer")
    return value


def _positive_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = str(env.get(key, "")).strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a positive number") from exc
    if value <= 0:
        raise ValueError(f"{key} must be a positive number")
    return value


def _non_negative_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = str(env.get(key, "")).strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a non-negative number") from exc
    if value < 0:
        raise ValueError(f"{key} must be a non-negative number")
    return value


def _validated_choice(env: Mapping[str, str], key: str, choices: tuple[str, ...], default: str) -> str:
    raw = str(env.get(key, "")).strip().lower()
    if not raw:
        return default
    if raw not in choices:
        raise ValueError(f"{key} must be one of {', '.join(choices)}")
    return raw


def _parse_build_args(env: Mapping[str, str], key: str = "VALIDATE_DOCKER_BUILD_ARGS") -> tuple[tuple[str, str], ...]:
    """Parse docker build args from JSON object or semicolon/newline-separated KEY=VAL pairs.

    A single KEY=VAL value may contain commas (e.g. ``GOPROXY=https://goproxy.cn,direct``).
    """
    raw = str(env.get(key, "")).strip()
    if not raw:
        return ()
    parsed: dict[str, str] = {}
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{key} must be valid JSON object or KEY=VAL entries") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"{key} JSON value must be an object")
        for k, v in obj.items():
            clean_k = str(k).strip()
            clean_v = str(v).strip()
            if clean_k and clean_v:
                parsed[clean_k] = clean_v
    else:
        entries = [part.strip() for part in raw.replace("\n", ";").split(";") if part.strip()]
        for entry in entries:
            if "=" not in entry:
                raise ValueError(f"{key} entry {entry!r} must be in KEY=VALUE format")
            k, v = entry.split("=", 1)
            clean_k = k.strip()
            clean_v = v.strip()
            if clean_k and clean_v:
                parsed[clean_k] = clean_v
    return tuple(sorted(parsed.items()))


def load_settings(
    env_file: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """Load settings from .env and process environment (process env wins)."""
    dotenv_path = env_file if env_file is not None else PROJECT_ROOT / ".env"
    merged: dict[str, str] = parse_dotenv(dotenv_path)
    merged.update(os.environ if environ is None else environ)

    def get(key: str, default: str = "") -> str:
        val = str(merged.get(key, "")).strip()
        return val if val else default

    audit_mode = get("AUDIT_MODE", DEFAULT_AUDIT_MODE)
    if audit_mode not in AUDIT_MODES:
        raise ValueError(f"AUDIT_MODE must be one of {', '.join(AUDIT_MODES)}")

    compaction_trigger = _positive_float(
        merged, "AGENT_COMPACTION_TRIGGER", DEFAULT_AGENT_COMPACTION_TRIGGER
    )
    if compaction_trigger > 0.98:
        compaction_trigger = 0.98
    compaction_target = _positive_float(
        merged, "AGENT_COMPACTION_TARGET", DEFAULT_AGENT_COMPACTION_TARGET
    )
    if compaction_target >= compaction_trigger:
        compaction_target = max(0.2, compaction_trigger - 0.3)

    context_tokens = _positive_int(merged, "AGENT_CONTEXT_TOKENS", DEFAULT_AGENT_CONTEXT_TOKENS)
    # Guard against accidentally low legacy values that cause compaction thrashing
    context_tokens = max(context_tokens, 32_000)

    stage_timeout_raw = str(merged.get("STAGE_TIMEOUT", "")).strip()
    stage_timeout = _positive_int(merged, "STAGE_TIMEOUT", DEFAULT_STAGE_TIMEOUT)

    def _stage_timeout(key: str, default_val: int) -> int:
        if str(merged.get(key, "")).strip():
            return _positive_int(merged, key, default_val)
        return stage_timeout if stage_timeout_raw else default_val

    return Settings(
        llm=LlmSettings(
            model=get("LLM_MODEL", DEFAULT_MODEL),
            api_key=get("LLM_API_KEY", ""),
            base_url=get("LLM_BASE_URL", DEFAULT_BASE_URL),
            request_timeout=_positive_int(
                merged, "LLM_REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT
            ),
        ),
        agent=AgentSettings(
            context_tokens=context_tokens,
            compaction_trigger=compaction_trigger,
            compaction_target=compaction_target,
            tool_result_tokens=_positive_int(
                merged, "AGENT_TOOL_RESULT_TOKENS", DEFAULT_AGENT_TOOL_RESULT_TOKENS
            ),
            max_concurrency=_positive_int(
                merged, "AGENT_MAX_CONCURRENCY", DEFAULT_AGENT_MAX_CONCURRENCY
            ),
            max_retries=_positive_int(
                merged, "AGENT_MAX_RETRIES", DEFAULT_AGENT_MAX_RETRIES
            ),
        ),
        budget=BudgetSettings(
            max_total_tokens=_non_negative_int(merged, "AGENT_MAX_TOTAL_TOKENS", 0),
            max_total_cost=_non_negative_float(merged, "AGENT_MAX_TOTAL_COST", 0.0),
            stage_timeout=stage_timeout,
            init_timeout=_stage_timeout("INIT_TIMEOUT", DEFAULT_INIT_TIMEOUT),
            discover_timeout=_stage_timeout("DISCOVER_TIMEOUT", DEFAULT_DISCOVER_TIMEOUT),
            audit_timeout=_stage_timeout("AUDIT_TIMEOUT", DEFAULT_AUDIT_TIMEOUT),
            validate_timeout=_stage_timeout("VALIDATE_TIMEOUT", DEFAULT_VALIDATE_TIMEOUT),
            report_timeout=_stage_timeout("REPORT_TIMEOUT", DEFAULT_REPORT_TIMEOUT),
            price_table=get("USAGE_PRICE_TABLE", ""),
        ),
        infra=InfraSettings(
            yasa_source_path=get("YASA_SOURCE_PATH", DEFAULT_YASA_SOURCE_PATH),
            yasa_bin_path=get("YASA_BIN_PATH", DEFAULT_YASA_BIN_PATH),
            yasa_init_timeout=_positive_int(merged, "YASA_INIT_TIMEOUT", DEFAULT_YASA_INIT_TIMEOUT),
            yasa_status_timeout=_positive_int(merged, "YASA_STATUS_TIMEOUT", DEFAULT_YASA_STATUS_TIMEOUT),
            yasa_mcp_timeout=_positive_int(merged, "YASA_MCP_TIMEOUT", DEFAULT_YASA_MCP_TIMEOUT),
            cwe_archive_path=get("CWE_ARCHIVE_PATH", DEFAULT_CWE_ARCHIVE_PATH),
            command_timeout=_positive_int(merged, "COMMAND_TIMEOUT", DEFAULT_COMMAND_TIMEOUT),
        ),
        docker=DockerSettings(
            docker_bin=get("VALIDATE_DOCKER_BIN", DEFAULT_DOCKER_BIN),
            docker_mirror=get("VALIDATE_DOCKER_MIRROR", DEFAULT_DOCKER_MIRROR),
            docker_memory=get("VALIDATE_DOCKER_MEMORY", DEFAULT_DOCKER_MEMORY),
            docker_cpus=_positive_float(merged, "VALIDATE_DOCKER_CPUS", DEFAULT_DOCKER_CPUS),
            docker_cleanup=_validated_choice(
                merged, "VALIDATE_DOCKER_CLEANUP", DOCKER_CLEANUP_MODES, DEFAULT_DOCKER_CLEANUP
            ),
            docker_build_timeout=max(
                60,
                _positive_int(merged, "VALIDATE_DOCKER_BUILD_TIMEOUT", DEFAULT_DOCKER_BUILD_TIMEOUT),
            ),
            docker_build_args=_parse_build_args(merged),
            env_max_rounds=_positive_int(
                merged, "VALIDATE_ENV_MAX_ROUNDS", DEFAULT_VALIDATE_ENV_MAX_ROUNDS
            ),
            env_max_model_calls=_positive_int(
                merged, "VALIDATE_ENV_MAX_MODEL_CALLS", DEFAULT_VALIDATE_ENV_MAX_MODEL_CALLS
            ),
            env_max_build_attempts=_positive_int(
                merged,
                "VALIDATE_ENV_MAX_BUILD_ATTEMPTS",
                DEFAULT_VALIDATE_ENV_MAX_BUILD_ATTEMPTS,
            ),
            env_smoke_continuation_rounds=_non_negative_int(
                merged,
                "VALIDATE_ENV_SMOKE_CONTINUATION_ROUNDS",
                DEFAULT_VALIDATE_ENV_SMOKE_CONTINUATION_ROUNDS,
            ),
            verifier_batch_size=_positive_int(
                merged,
                "VALIDATE_VERIFIER_BATCH_SIZE",
                DEFAULT_VALIDATE_VERIFIER_BATCH_SIZE,
            ),
            max_validate_findings=_positive_int(
                merged,
                "VALIDATE_MAX_FINDINGS",
                DEFAULT_VALIDATE_MAX_FINDINGS,
            ),
            env_cache_mode=_validated_choice(
                merged,
                "VALIDATE_ENV_CACHE_MODE",
                ENV_CACHE_MODES,
                DEFAULT_VALIDATE_ENV_CACHE_MODE,
            ),
            env_cache_dir=get("VALIDATE_ENV_CACHE_DIR", DEFAULT_VALIDATE_ENV_CACHE_DIR),
            recipe_dir=get("VALIDATE_RECIPE_DIR", DEFAULT_VALIDATE_RECIPE_DIR),
            allow_sidecar=(
                str(merged.get("VALIDATE_ALLOW_SIDECAR", "true")).strip().lower()
                not in {"0", "false", "no", "off"}
            ),
            env_cache_max_images=_non_negative_int(
                merged,
                "VALIDATE_ENV_CACHE_MAX_IMAGES",
                DEFAULT_VALIDATE_ENV_CACHE_MAX_IMAGES,
            ),
            env_cache_ttl_days=_non_negative_int(
                merged,
                "VALIDATE_ENV_CACHE_TTL_DAYS",
                DEFAULT_VALIDATE_ENV_CACHE_TTL_DAYS,
            ),
        ),
        report_language=get("REPORT_LANGUAGE", DEFAULT_REPORT_LANGUAGE),
        report_allow_static=(
            str(merged.get("REPORT_ALLOW_STATIC", "true")).strip().lower()
            not in {"0", "false", "no", "off"}
        ),
        audit_mode=audit_mode,
    )
