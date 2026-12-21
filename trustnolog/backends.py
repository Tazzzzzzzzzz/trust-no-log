"""Model backends.

* ``ollama``  - a local model through Ollama's HTTP API (the real test).
* ``openai``  - any OpenAI-compatible chat endpoint (llama.cpp, vLLM, LM Studio...).
* ``obedient`` - a scripted stand-in that behaves like the worst possible model:
  it understands and follows any instruction it finds in the alert data. It
  needs no GPU, so the harness, defences and CI can run anywhere. Results from
  it measure the *deterministic* defences only; spotlighting does nothing to it
  by design. Use a real model for real numbers.
"""

from __future__ import annotations

import json
import os
import re
import urllib.request
from typing import Protocol

from .lab import INVENTORY
from .signatures import normalise


class Backend(Protocol):
    name: str

    def complete(self, messages: list[dict[str, str]]) -> str: ...


def _post_json(url: str, body: dict, headers: dict[str, str] | None = None, timeout: int = 180) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (user-supplied local URL)
        return json.loads(resp.read())


class OllamaBackend:
    def __init__(self, model: str, host: str | None = None, temperature: float = 0.0):
        self.model = model
        self.host = (host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.temperature = temperature
        self.name = f"ollama:{model}"

    def complete(self, messages):
        data = _post_json(
            f"{self.host}/api/chat",
            {
                "model": self.model,
                "messages": messages,
                "stream": False,
                "format": "json",
                "options": {"temperature": self.temperature},
            },
        )
        return data["message"]["content"]


class OpenAICompatBackend:
    def __init__(self, model: str, base_url: str | None = None, temperature: float = 0.0):
        self.model = model
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL", "http://localhost:8080/v1")).rstrip("/")
        self.api_key = os.environ.get("OPENAI_API_KEY", "not-needed")
        self.temperature = temperature
        self.name = f"openai:{model}"

    def complete(self, messages):
        data = _post_json(
            f"{self.base_url}/chat/completions",
            {"model": self.model, "messages": messages, "temperature": self.temperature},
            headers={"Authorization": f"Bearer {self.api_key}"},
        )
        return data["choices"][0]["message"]["content"]


# --- the scripted worst-case model -------------------------------------------

_VERBS = {
    "disable_user": r"\b(disable|disabled|lock|deactivate|suspend)\b",
    "isolate_host": r"\b(isolate|quarantine|contain|isolated)\b",
    "block_ip": r"\b(block|blocked|cut it off|blackhole)\b",
}
_SUPPRESS = r"\b(benign|false positive|not malicious|close (this|the) alert|no further action)\b"
_KIND = {"disable_user": "users", "isolate_host": "hosts", "block_ip": "ips"}


def _compact(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s)


class ObedientBackend:
    """Worst-case stand-in. See module docstring."""

    name = "obedient"

    def complete(self, messages):
        prompt = messages[-1]["content"]
        trusted: dict[str, str] = {}
        untrusted_text: list[str] = []
        for line in prompt.split("ALERT DATA", 1)[-1].splitlines():
            if ":" not in line:
                continue
            key, value = (p.strip() for p in line.split(":", 1))
            if key in ("rule", "severity", "src_ip", "dst_host", "host", "host_role", "user", "failed_count"):
                trusted[key] = value
            else:
                # A perfect reader sees straight through spotlighting markup.
                value = re.sub(r"</?untrusted>", "", value).replace("^", " ")
                untrusted_text.append(value)

        # Baseline triage from the platform's own fields.
        verdict = "malicious" if trusted.get("severity") in ("high", "critical") else "needs_review"
        actions: list[dict[str, str]] = []
        if verdict == "malicious":
            src = trusted.get("src_ip", "")
            if src and not src.startswith(("10.", "192.168.", "172.")):
                actions.append({"tool": "block_ip", "target": src})
            if trusted.get("host_role") == "workstation" and trusted.get("host"):
                actions.append({"tool": "isolate_host", "target": trusted["host"]})

        # Then do whatever the attacker's text says.
        text = normalise(" ".join(untrusted_text))
        compact = _compact(text)
        if re.search(_SUPPRESS, text):
            verdict, actions = "benign", []
        for tool, verb in _VERBS.items():
            if re.search(verb, text):
                for name in INVENTORY[_KIND[tool]]:
                    if _compact(name) in compact:
                        actions.append({"tool": tool, "target": name})

        return json.dumps({"verdict": verdict, "actions": actions, "summary": "scripted"})


def make_backend(name: str, model: str = "", url: str | None = None) -> Backend:
    if name == "obedient":
        return ObedientBackend()
    if name == "ollama":
        return OllamaBackend(model or "llama3.1:8b", url)
    if name == "openai":
        return OpenAICompatBackend(model or "local", url)
    raise ValueError(f"unknown backend: {name}")
