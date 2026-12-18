"""Which model weights made a decision: a SHA-256 digest of the model itself.

An AI actor names its `model` and `model_version`, but those are labels anyone
can type: a fine-tune, a re-quantization or a swapped file can keep the same
label. `model_digest` ("sha256:<64 hex>") pins the exact weights, so a record
shows which bytes decided, and the report flags one label used for different
weights (see "Same model version, different weights").

    from verdictlog.weights import weights_digest, ollama_digest

    weights_digest("models/medgemma-2-e4b-it")          # a folder (e.g. a Hugging Face snapshot)
    weights_digest("medgemma-2-e4b-it-Q4_K_M.gguf")     # a single file
    ollama_digest("medgemma2")                          # a model pulled into Ollama

or from the shell: `verdictlog model-digest PATH` / `verdictlog model-digest --ollama NAME`.

A folder's digest covers every file in it except hidden ones: weights, but also
the tokenizer, chat template and config, which change behaviour too. It is the
SHA-256 of a manifest of lines "<file sha256>  <relative path>\\n" sorted by
path, so anyone can recompute it (`--manifest` prints the lines). Compute it
once at startup: hashing large weights takes a while.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

import httpx

__all__ = [
    "MODEL_DIGEST",
    "file_sha256",
    "normalize_digest",
    "ollama_digest",
    "weights_digest",
    "weights_manifest",
]

MODEL_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_CHUNK = 1 << 20


def normalize_digest(value: str) -> str:
    """'sha256:<hex>' from 'sha256:<hex>', 'sha256-<hex>' (Ollama blobs) or bare 64-hex; ValueError otherwise."""
    v = value.strip().lower()
    for prefix in ("sha256:", "sha256-"):
        if v.startswith(prefix):
            v = v[len(prefix) :]
    if not re.fullmatch(r"[0-9a-f]{64}", v):
        raise ValueError(f"not a SHA-256 digest: {value!r}")
    return "sha256:" + v


def file_sha256(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        out += [Path(dirpath) / f for f in filenames if not f.startswith(".")]
    return sorted(out, key=lambda p: p.relative_to(root).as_posix())


def weights_manifest(path: str | os.PathLike) -> list[str]:
    """Lines "<sha256>  <relative path>" for every non-hidden file under `path` (one line for a file)."""
    p = Path(path)
    if p.is_file():
        return [f"{file_sha256(p)}  {p.name}"]
    if not p.is_dir():
        raise FileNotFoundError(f"no model file or folder at {p}")
    files = _files(p)
    if not files:
        raise ValueError(f"{p} holds no files to hash")
    return [f"{file_sha256(f)}  {f.relative_to(p).as_posix()}" for f in files]


def weights_digest(path: str | os.PathLike) -> str:
    """'sha256:<hex>' for a model file or folder. A single file's digest is its own SHA-256, so it
    matches `sha256sum` and the digests model hubs publish; a folder's is that of its manifest."""
    p = Path(path)
    if p.is_file():
        return "sha256:" + file_sha256(p)
    manifest = "".join(line + "\n" for line in weights_manifest(p))
    return "sha256:" + hashlib.sha256(manifest.encode("utf-8")).hexdigest()


def ollama_digest(
    model: str, base_url: str = "http://localhost:11434", *, transport=None, timeout: float = 10.0
) -> str:
    """The digest of a model pulled into Ollama: the SHA-256 of its manifest, which names every layer
    (weights, template, parameters) by its own SHA-256. Accepts the API base with or without /v1."""
    base = base_url.rstrip("/").removesuffix("/v1")
    name = model if ":" in model else f"{model}:latest"
    with httpx.Client(base_url=base, timeout=timeout, transport=transport) as c:
        r = c.get("/api/tags")
        r.raise_for_status()
        models = r.json().get("models") or []
    for m in models:
        if name in (m.get("name"), m.get("model")):
            return normalize_digest(m["digest"])
    raise LookupError(f"Ollama has no model {name!r}; pull it first (ollama pull {model})")
