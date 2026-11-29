"""Clean Docker runtime helper with local image detection, mirror awareness, and identity checks."""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path
from typing import Any

from ...agent.toolboxes import redact_secrets


logger = logging.getLogger(__name__)


def git_head(repository: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


class DockerRuntime:
    def __init__(
        self,
        *,
        docker_bin: str = "docker",
        mirror: str = "",
        memory: str = "2g",
        cpus: float = 2.0,
        command_timeout: int = 300,
    ) -> None:
        self.docker_bin = docker_bin
        self.mirror = mirror.strip().rstrip("/")
        self.memory = memory
        self.cpus = float(cpus)
        self.command_timeout = max(15, int(command_timeout))

    def _exec(self, args: list[str], *, timeout: int | None = None, cwd: Path | None = None) -> dict[str, Any]:
        t = max(10, int(timeout or self.command_timeout))
        try:
            proc = subprocess.run(
                [self.docker_bin, *args],
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                timeout=t,
                check=False,
            )
            out = redact_secrets(proc.stdout or "")
            err = redact_secrets(proc.stderr or "")
            combined = out if not err else f"{out}\n--- stderr ---\n{err}".strip()
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "text": combined[:16_000],
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "returncode": -1, "error": f"docker command timed out after {t}s", "text": ""}
        except OSError as exc:
            return {"ok": False, "returncode": -1, "error": str(exc), "text": ""}

    def preflight(self) -> dict[str, Any]:
        res = self._exec(["info", "--format", "{{.ServerVersion}}"], timeout=15)
        if not res["ok"]:
            return {"available": False, "error": res.get("error") or res.get("text")[:400]}
        local_images = self.list_local_images()
        return {
            "available": True,
            "server_version": res["text"].strip(),
            "local_images": local_images[:30],
            "mirror": self.mirror,
        }

    def list_local_images(self) -> list[str]:
        res = self._exec(["images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=15)
        if not res["ok"]:
            return []
        return [
            line.strip()
            for line in res["text"].splitlines()
            if line.strip() and "<none>" not in line
        ]

    def inspect_image_id(self, image_tag: str) -> str | None:
        res = self._exec(["image", "inspect", "--format", "{{.Id}}", image_tag], timeout=15)
        if not res["ok"]:
            return None
        image_id = res["text"].strip()
        return image_id or None

    def build_image(self, dockerfile: Path, context_dir: Path, image_tag: str, *, timeout: int = 600) -> dict[str, Any]:
        res = self._exec(
            ["build", "-f", str(dockerfile), "-t", image_tag, str(context_dir)],
            timeout=timeout,
        )
        if res["ok"]:
            image_id = self.inspect_image_id(image_tag)
            if image_id:
                res["image_id"] = image_id
        return res

    def run_in_container(
        self,
        image_tag: str,
        command: str,
        *,
        network: str = "none",
        timeout: int = 120,
    ) -> dict[str, Any]:
        return self._exec(
            [
                "run",
                "--rm",
                "--network",
                network,
                "--memory",
                self.memory,
                "--cpus",
                str(self.cpus),
                "--pids-limit",
                "256",
                image_tag,
                "sh",
                "-lc",
                command,
            ],
            timeout=timeout,
        )
