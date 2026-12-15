"""Zero-dependency framework convenience adapters for TRL, verl, Inspect, and OpenRLHF."""

from __future__ import annotations

from typing import Any


def _split_tasks(bundle: dict[str, Any], split: str | None) -> list[dict[str, Any]]:
    tasks = list(bundle.get("tasks", []))
    if split is None:
        return tasks
    return [t for t in tasks if t.get("split") == split]


def to_trl_records(bundle: dict[str, Any], *, split: str | None = None) -> list[dict[str, Any]]:
    """Convert a VTB v1 bundle into TRL `GRPOTrainer` / SFT-ready record dicts."""
    return [
        {
            "task_id": t["id"],
            "split": t["split"],
            "domain": t["domain"],
            "prompt": t["prompt"],
            "solution": t["reference"],
            "input_context": t.get("input_context"),
            "origin": t["provenance"]["origin"],
            "human_verified": t["provenance"]["human_verified"],
            "grader": t["grader"],
        }
        for t in _split_tasks(bundle, split)
    ]


def to_verl_records(bundle: dict[str, Any], *, split: str | None = None) -> list[dict[str, Any]]:
    """Convert a VTB v1 bundle into `verl`-compatible RLVR records."""
    suite = bundle.get("task_suite", "hardground")
    return [
        {
            "data_source": suite,
            "prompt": [{"role": "user", "content": t["prompt"]}],
            "ability": t["domain"],
            "reward_model": {"style": "rule", "ground_truth": t["reference"]},
            "extra_info": {
                "split": t["split"],
                "task_id": t["id"],
                "origin": t["provenance"]["origin"],
                "human_verified": t["provenance"]["human_verified"],
                "content_sha256": t["digests"]["content_sha256"],
                "content_blake3": t["digests"]["content_blake3"],
            },
        }
        for t in _split_tasks(bundle, split)
    ]


def to_openrlhf_records(
    bundle: dict[str, Any], *, split: str | None = None
) -> list[dict[str, Any]]:
    """Convert a VTB v1 bundle into OpenRLHF prompt/label records."""
    return [
        {
            "id": t["id"],
            "context_messages": [{"role": "user", "content": t["prompt"]}],
            "label": t["reference"],
            "domain": t["domain"],
            "split": t["split"],
            "grader": t["grader"],
        }
        for t in _split_tasks(bundle, split)
    ]


def to_inspect_samples(bundle: dict[str, Any], *, split: str | None = None) -> list[dict[str, Any]]:
    """Convert a VTB v1 bundle into Inspect AI `Sample`-compatible dicts."""
    return [
        {
            "id": t["id"],
            "input": t["prompt"],
            "target": t["reference"],
            "metadata": {
                "split": t["split"],
                "domain": t["domain"],
                "input_context": t.get("input_context"),
                "origin": t["provenance"]["origin"],
                "human_verified": t["provenance"]["human_verified"],
                "grader": t["grader"],
            },
        }
        for t in _split_tasks(bundle, split)
    ]


def to_hf_dataset(bundle: dict[str, Any], *, split: str | None = None) -> Any:
    """Convert a VTB v1 bundle to a `datasets.Dataset` if `datasets` is installed."""
    try:
        from datasets import Dataset
    except ImportError as exc:
        raise ImportError(
            "to_hf_dataset() requires the optional 'datasets' package: pip install datasets"
        ) from exc
    return Dataset.from_list(to_trl_records(bundle, split=split))
