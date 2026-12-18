"""Model weights digests: hashing, Ollama lookup, the event field, the recorder and the report."""

import hashlib

import httpx
import pytest
from pydantic import ValidationError

from verdictlog.cli import main
from verdictlog.integrations._recorder import Recorder
from verdictlog.profiles import PROFILES, summarize
from verdictlog.schema import Event
from verdictlog.weights import normalize_digest, ollama_digest, weights_digest, weights_manifest

D1, D2 = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def model_dir(tmp_path):
    d = tmp_path / "model"
    (d / "tokenizer").mkdir(parents=True)
    (d / "model.safetensors").write_bytes(b"\x00\x01weights" * 1000)
    (d / "config.json").write_text('{"layers": 2}')
    (d / "tokenizer" / "template.jinja").write_text("{{ messages }}")
    (d / ".cache").mkdir()
    (d / ".cache" / "noise.lock").write_text("ignored")
    (d / ".DS_Store").write_text("ignored")
    return d


# ---------------------------------------------------------------- hashing
def test_file_digest_is_plain_sha256(tmp_path):
    f = tmp_path / "m.gguf"
    f.write_bytes(b"gguf weights")
    assert weights_digest(f) == "sha256:" + hashlib.sha256(b"gguf weights").hexdigest()


def test_folder_digest_covers_every_visible_file_and_nothing_hidden(tmp_path):
    d = model_dir(tmp_path)
    manifest = weights_manifest(d)
    assert [line.split("  ")[1] for line in manifest] == [
        "config.json",
        "model.safetensors",
        "tokenizer/template.jinja",
    ]
    expected = hashlib.sha256("".join(line + "\n" for line in manifest).encode()).hexdigest()
    assert weights_digest(d) == "sha256:" + expected

    before = weights_digest(d)
    (d / ".cache" / "noise.lock").write_text("changed")  # hidden: no effect
    assert weights_digest(d) == before
    (d / "tokenizer" / "template.jinja").write_text("{{ other }}")  # the chat template changes behaviour too
    assert weights_digest(d) != before


def test_one_flipped_byte_changes_the_digest(tmp_path):
    d = model_dir(tmp_path)
    before = weights_digest(d)
    w = d / "model.safetensors"
    data = bytearray(w.read_bytes())
    data[1234] ^= 1
    w.write_bytes(bytes(data))
    assert weights_digest(d) != before


def test_missing_or_empty_model(tmp_path):
    with pytest.raises(FileNotFoundError):
        weights_digest(tmp_path / "nope")
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError):
        weights_digest(tmp_path / "empty")


def test_normalize_digest():
    hexd = "c" * 64
    assert (
        normalize_digest(hexd)
        == normalize_digest("sha256-" + hexd)
        == normalize_digest("SHA256:" + hexd.upper())
        == "sha256:" + hexd
    )
    for bad in ("sha256:abc", "md5:" + hexd, "", "sha256:" + "g" * 64):
        with pytest.raises(ValueError):
            normalize_digest(bad)


def test_ollama_digest_reads_the_tag_list():
    seen = []

    def handler(request):
        seen.append(request.url.path)
        return httpx.Response(
            200,
            json={
                "models": [
                    {"name": "medgemma2:latest", "model": "medgemma2:latest", "digest": "d" * 64},
                    {"name": "medgemma2:26b", "model": "medgemma2:26b", "digest": "e" * 64},
                ]
            },
        )

    t = httpx.MockTransport(handler)
    assert ollama_digest("medgemma2", "http://localhost:11434/v1", transport=t) == "sha256:" + "d" * 64
    assert ollama_digest("medgemma2:26b", transport=t) == "sha256:" + "e" * 64
    assert seen == ["/api/tags", "/api/tags"]  # /v1 stripped: the native API
    with pytest.raises(LookupError):
        ollama_digest("llama9", transport=t)


# ---------------------------------------------------------------- event field
def ai(**kw):
    return {"type": "ai", "id": "pa-agent", "model": "medgemma2", "model_version": "e4b", **kw}


def test_event_accepts_a_digest_on_ai_actors_only():
    ev = Event.model_validate(
        {"type": "decision.proposed", "subject": "case-1", "outcome": "deny", "actor": ai(model_digest=D1)}
    )
    assert ev.payload()["actor"]["model_digest"] == D1
    assert (
        "model_digest"
        not in Event.model_validate(
            {"type": "decision.proposed", "subject": "case-1", "outcome": "deny", "actor": ai()}
        ).payload()["actor"]
    )
    for actor in (
        ai(model_digest="sha256:short"),
        ai(model_digest="a" * 64),
        {"type": "human", "id": "dr-lee", "role": "physician", "model_digest": D1},
    ):
        with pytest.raises(ValidationError):
            Event.model_validate(
                {
                    "type": "decision.proposed" if actor["type"] == "ai" else "decision.reviewed",
                    "subject": "case-1",
                    "outcome": "deny",
                    "actor": actor,
                }
            )


# ---------------------------------------------------------------- recorder
def test_recorder_puts_the_digest_on_its_own_model_only():
    rec = Recorder(
        client=None,
        stream="s",
        agent_id="pa-agent",
        model="medgemma2",
        model_version="e4b",
        model_digest="sha256-" + "a" * 64,
    )
    assert rec.ai_actor()["model_digest"] == D1
    assert rec.ai_actor("medgemma2")["model_digest"] == D1
    assert "model_digest" not in rec.ai_actor("gpt-4.1-mini")  # another model: not these weights
    assert "model_digest" not in rec.ai_actor(model_version="26b")
    assert "model_digest" not in Recorder(client=None, stream="s", model="m", model_version="1").ai_actor()
    with pytest.raises(ValueError):
        Recorder(client=None, stream="s", model="m", model_version="1", model_digest="not-a-digest")


# ---------------------------------------------------------------- report
def proposal(seq, subject, version="e4b", digest=None):
    return {
        "seq": seq,
        "received_at": "2026-12-16T10:00:00Z",
        "event": {
            "type": "decision.proposed",
            "subject": subject,
            "outcome": "approve",
            "actor": ai(model_version=version, **({"model_digest": digest} if digest else {})),
        },
    }


def test_report_flags_one_label_with_different_weights():
    events = [
        proposal(1, "case-1", digest=D1),
        proposal(2, "case-2", digest=D1),
        proposal(3, "case-3", digest=D2),
        proposal(4, "case-4", version="26b", digest=D2),
        proposal(5, "case-5"),
    ]
    r = summarize(PROFILES["generic.v1"], events)
    assert r["model_digests"] == {"medgemma2 e4b": {D1: 2, D2: 1}, "medgemma2 26b": {D2: 1}}
    assert r["ai_proposals_with_model_digest"] == 4
    f = [x for x in r["findings"] if x["rule"] == "model_weights_changed"]
    assert len(f) == 1 and f[0]["count"] == 1 and f[0]["subjects"] == ["case-3"]


def test_report_without_digests_is_unchanged():
    r = summarize(PROFILES["generic.v1"], [proposal(1, "case-1"), proposal(2, "case-2")])
    assert r["model_digests"] == {} and r["ai_proposals_with_model_digest"] == 0
    assert not any(x["rule"] == "model_weights_changed" for x in r["findings"])


# ---------------------------------------------------------------- CLI
def test_cli_model_digest(tmp_path, capsys):
    d = model_dir(tmp_path)
    assert main(["model-digest", str(d)]) == 0
    assert capsys.readouterr().out.strip() == weights_digest(d)
    assert main(["model-digest", str(d), "--manifest"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 4 and lines[-1] == weights_digest(d)
    assert main(["model-digest", str(tmp_path / "missing")]) == 1
    with pytest.raises(SystemExit):
        main(["model-digest"])
