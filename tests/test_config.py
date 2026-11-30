from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from yasa_vulnagent.config import DEFAULT_MODEL, load_settings


class TestConfig(unittest.TestCase):
    def test_defaults_and_safe_dict_redacts_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "LLM_API_KEY=sk-super-secret-12345\n"
                "LLM_MODEL=deepseek-flash\n"
                "AGENT_CONTEXT_TOKENS=10000\n"
                "AGENT_MAX_TOTAL_COST=12.5\n",
                encoding="utf-8",
            )
            settings = load_settings(env_file=env_file, environ={})
            self.assertEqual(settings.model, DEFAULT_MODEL)
            self.assertEqual(settings.api_key, "sk-super-secret-12345")
            # Low legacy value (10000) is clamped to >= 32000 to prevent compaction thrashing
            self.assertGreaterEqual(settings.agent.context_tokens, 32_000)
            self.assertAlmostEqual(settings.budget.max_total_cost, 12.5)
            safe = settings.safe_dict()
            self.assertNotIn("api_key", safe["llm"])
            self.assertEqual(safe["model"], DEFAULT_MODEL)

    def test_process_env_overrides_dotenv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text("LLM_MODEL=from-file\nAUDIT_TIMEOUT=100\n", encoding="utf-8")
            settings = load_settings(
                env_file=env_file,
                environ={"LLM_MODEL": "from-env", "AUDIT_TIMEOUT": "2400"},
            )
            self.assertEqual(settings.model, "from-env")
            self.assertEqual(settings.stage_timeout_for("audit"), 2400)

    def test_invalid_audit_mode_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_settings(env_file=Path(tmp) / "missing.env", environ={"AUDIT_MODE": "bogus"})

    def test_validate_env_limits_defaults_and_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.env"
            defaults = load_settings(env_file=missing, environ={})
            self.assertEqual(defaults.docker.env_max_rounds, 32)
            self.assertEqual(defaults.docker.env_max_model_calls, 48)
            self.assertEqual(defaults.docker.env_max_build_attempts, 4)
            self.assertEqual(defaults.docker.env_smoke_continuation_rounds, 8)

            custom = load_settings(
                env_file=missing,
                environ={
                    "VALIDATE_ENV_MAX_ROUNDS": "40",
                    "VALIDATE_ENV_MAX_MODEL_CALLS": "60",
                    "VALIDATE_ENV_MAX_BUILD_ATTEMPTS": "5",
                    "VALIDATE_ENV_SMOKE_CONTINUATION_ROUNDS": "0",
                },
            )
            self.assertEqual(custom.docker.env_max_rounds, 40)
            self.assertEqual(custom.docker.env_max_model_calls, 60)
            self.assertEqual(custom.docker.env_max_build_attempts, 5)
            self.assertEqual(custom.docker.env_smoke_continuation_rounds, 0)


if __name__ == "__main__":
    unittest.main()
