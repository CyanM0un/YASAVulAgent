"""Clean Docker runtime helper with local image detection, mirror awareness, identity checks, and cleanup."""

from __future__ import annotations

import json
import logging
import subprocess
import uuid
from pathlib import Path
from typing import Any

from ...agent.toolboxes import redact_secrets


logger = logging.getLogger(__name__)

MANAGED_LABEL_KEY = "yasa.managed"
MANAGED_LABEL = f"{MANAGED_LABEL_KEY}=true"


def format_bytes(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f}{unit}" if unit != "B" else f"{int(value)}B"
        value /= 1024.0
    return f"{int(size)}B"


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


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _clip_head_tail(text: str, *, limit: int = 16_000, head: int = 4_000) -> str:
    """Keep both the beginning and the tail of long command output so trailing errors are never lost."""
    if len(text) <= limit:
        return text
    tail = max(1_000, limit - head - 48)
    omitted = len(text) - head - tail
    return f"{text[:head]}\n... [{omitted} chars omitted] ...\n{text[-tail:]}"


class DockerRuntime:
    def __init__(
        self,
        *,
        docker_bin: str = "docker",
        mirror: str = "",
        memory: str = "2g",
        cpus: float = 2.0,
        command_timeout: int = 300,
        build_timeout: int = 300,
        build_args: dict[str, str] | None = None,
    ) -> None:
        self.docker_bin = docker_bin
        self.mirror = mirror.strip().rstrip("/")
        self.memory = memory
        self.cpus = float(cpus)
        self.command_timeout = max(15, int(command_timeout))
        self.build_timeout = max(60, int(build_timeout))
        self.build_args: dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (build_args or {}).items()
            if str(k).strip() and str(v).strip()
        }

    def _exec(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        cwd: Path | None = None,
        on_timeout: Any | None = None,
        redact_generic_assignments: bool = True,
    ) -> dict[str, Any]:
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
            out = redact_secrets(
                proc.stdout or "",
                redact_generic_assignments=redact_generic_assignments,
            )
            err = redact_secrets(
                proc.stderr or "",
                redact_generic_assignments=redact_generic_assignments,
            )
            combined = out if not err else f"{out}\n--- stderr ---\n{err}".strip()
            return {
                "ok": proc.returncode == 0,
                "returncode": proc.returncode,
                "text": _clip_head_tail(combined),
            }
        except subprocess.TimeoutExpired as exc:
            if callable(on_timeout):
                try:
                    on_timeout()
                except Exception:
                    pass
            out = redact_secrets(
                _decode_stream(exc.stdout),
                redact_generic_assignments=redact_generic_assignments,
            )
            err = redact_secrets(
                _decode_stream(exc.stderr),
                redact_generic_assignments=redact_generic_assignments,
            )
            combined = out if not err else f"{out}\n--- stderr ---\n{err}".strip()
            return {
                "ok": False,
                "returncode": -1,
                "timed_out": True,
                "error": f"docker command timed out after {t}s",
                "text": _clip_head_tail(combined),
            }
        except OSError as exc:
            return {"ok": False, "returncode": -1, "error": str(exc), "text": ""}

    def preflight(self) -> dict[str, Any]:
        res = self._exec(["info", "--format", "{{.ServerVersion}}"], timeout=15)
        if not res["ok"]:
            return {"available": False, "error": res.get("error") or res.get("text")[:400]}
        all_images = self.list_local_images()
        clean_images: list[str] = []
        managed_clutter: list[str] = []
        for img in all_images:
            low = img.lower()
            if low.startswith("yasa-validate-") or "/arvo:" in low or low.startswith("arvolite-"):
                managed_clutter.append(img)
            else:
                clean_images.append(img)
        prioritized = [*clean_images, *managed_clutter][:30]
        return {
            "available": True,
            "server_version": res["text"].strip(),
            "local_images": prioritized,
            "clean_base_images": clean_images[:20],
            "managed_image_count": len(managed_clutter),
            "mirror": self.mirror,
            "build_timeout": self.build_timeout,
            "configured_build_arg_keys": sorted(self.build_args.keys()),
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

    def inspect_image_info(self, image_tag: str) -> dict[str, Any]:
        res = self._exec(
            ["image", "inspect", "--format", "{{json .}}", image_tag],
            timeout=15,
        )
        if not res["ok"]:
            return {}
        try:
            data = json.loads(res["text"])
        except json.JSONDecodeError:
            image_id = self.inspect_image_id(image_tag)
            return {"image_id": image_id} if image_id else {}
        if not isinstance(data, dict):
            return {}
        size_bytes = int(data.get("Size") or 0)
        return {
            "image_id": str(data.get("Id") or ""),
            "size_bytes": size_bytes,
            "size_human": format_bytes(size_bytes) if size_bytes else "",
        }

    def build_image(
        self,
        dockerfile: Path,
        context_dir: Path,
        image_tag: str,
        *,
        timeout: int | None = None,
        labels: dict[str, str] | None = None,
        build_args: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cmd = ["build", "--progress=plain", "-f", str(dockerfile), "-t", image_tag, "--label", MANAGED_LABEL]
        for key, value in sorted((labels or {}).items()):
            clean_key = str(key).strip()
            clean_val = str(value).strip()
            if clean_key and clean_val:
                cmd.extend(["--label", f"{clean_key}={clean_val}"])
        merged_args = {**self.build_args, **(build_args or {})}
        for key, value in sorted(merged_args.items()):
            clean_key = str(key).strip()
            clean_val = str(value).strip()
            if clean_key and clean_val:
                cmd.extend(["--build-arg", f"{clean_key}={clean_val}"])
        cmd.append(str(context_dir))
        res = self._exec(cmd, timeout=int(timeout or self.build_timeout))
        if res["ok"]:
            info = self.inspect_image_info(image_tag)
            if info.get("image_id"):
                res["image_id"] = info["image_id"]
            if info.get("size_bytes"):
                res["size_bytes"] = info["size_bytes"]
                res["size_human"] = info["size_human"]
        return res

    def remove_image(self, image_ref: str) -> dict[str, Any]:
        ref = str(image_ref or "").strip()
        if not ref:
            return {"ok": False, "error": "empty image reference"}
        return self._exec(["rmi", "-f", ref], timeout=30)

    def list_managed_images(self, *, run_id: str | None = None) -> list[dict[str, Any]]:
        cmd = ["images", "--no-trunc", "--filter", f"label={MANAGED_LABEL}"]
        if run_id is not None:
            clean_run_id = str(run_id).strip()
            if not clean_run_id:
                raise ValueError("run_id filter must be non-empty when provided")
            cmd.extend(["--filter", f"label=yasa.run_id={clean_run_id}"])
        cmd.extend(["--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedAt}}"])
        res = self._exec(cmd, timeout=15)
        if not res["ok"]:
            return []
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for line in res["text"].splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            tag = parts[0].strip()
            image_id = parts[1].strip()
            size = parts[2].strip() if len(parts) > 2 else ""
            created = parts[3].strip() if len(parts) > 3 else ""
            ref = image_id if "<none>" in tag else tag
            if not ref or ref in seen:
                continue
            seen.add(ref)
            items.append(
                {
                    "tag": tag,
                    "ref": ref,
                    "image_id": image_id,
                    "size": size,
                    "created_at": created,
                }
            )
        return items

    def run_in_container(
        self,
        image_tag: str,
        command: str,
        *,
        network: str = "none",
        timeout: int = 120,
        run_id: str = "",
    ) -> dict[str, Any]:
        container_name = f"yasa-exec-{uuid.uuid4().hex[:10]}"
        cmd = [
            "run",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--label",
            MANAGED_LABEL,
        ]
        if run_id:
            cmd.extend(["--label", f"yasa.run_id={run_id}"])
        cmd.extend(
            [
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
            ]
        )

        def _force_remove() -> None:
            logger.warning("docker run timed out; force-removing container %s", container_name)
            self._exec(["rm", "-f", container_name], timeout=15)

        return self._exec(
            cmd,
            timeout=timeout,
            on_timeout=_force_remove,
            redact_generic_assignments=False,
        )

    def create_internal_network(self, name: str, *, run_id: str = "") -> dict[str, Any]:
        """Create a Docker internal bridge network (blocks external internet while permitting sidecar traffic)."""
        cmd = ["network", "create", "--internal", "--label", MANAGED_LABEL]
        if run_id:
            cmd.extend(["--label", f"yasa.run_id={run_id}"])
        cmd.append(name)
        return self._exec(cmd, timeout=20)

    def remove_network(self, name: str) -> dict[str, Any]:
        return self._exec(["network", "rm", name], timeout=20)

    def start_container(
        self,
        name: str,
        image_tag: str,
        *,
        network: str = "none",
        command: str = "sleep infinity",
        env: dict[str, str] | None = None,
        aliases: list[str] | None = None,
        run_id: str = "",
    ) -> dict[str, Any]:
        """Start a detached long-lived managed container for persistent PoC/sidecar execution."""
        cmd = [
            "run",
            "-d",
            "--init",
            "--name",
            name,
            "--label",
            MANAGED_LABEL,
            "--network",
            network,
            "--memory",
            self.memory,
            "--cpus",
            str(self.cpus),
            "--pids-limit",
            "256",
        ]
        if run_id:
            cmd.extend(["--label", f"yasa.run_id={run_id}"])
        for alias in aliases or []:
            clean_alias = str(alias).strip()
            if clean_alias:
                cmd.extend(["--network-alias", clean_alias])
        for key, val in sorted((env or {}).items()):
            clean_k = str(key).strip()
            if clean_k:
                cmd.extend(["-e", f"{clean_k}={val}"])
        cmd.append(image_tag)
        if command and command.strip():
            cmd.extend(["sh", "-lc", command])
        return self._exec(cmd, timeout=60, redact_generic_assignments=False)

    def exec_in_container(
        self,
        container_name: str,
        command: str,
        *,
        timeout: int = 120,
    ) -> dict[str, Any]:
        """Run a command inside an already-running persistent validation container."""
        return self._exec(
            ["exec", container_name, "sh", "-lc", command],
            timeout=timeout,
            redact_generic_assignments=False,
        )

    def remove_container(self, container_name: str) -> dict[str, Any]:
        return self._exec(["rm", "-f", container_name], timeout=20)

    def teardown_session(self, *, containers: list[str], network: str = "") -> None:
        """Best-effort cleanup of persistent validation containers and internal network."""
        for cname in reversed(containers):
            if cname:
                self.remove_container(cname)
        if network:
            self.remove_network(network)
