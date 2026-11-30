# Copyright (c) 2026 EazyWhale (https://github.com/lonion-1)
# SPDX-License-Identifier: MIT
"""Registry & Eksekutor Harvester Independen per Target + Slow-Lane CT Logs (Python 3.14+)."""

from __future__ import annotations

from ...config_loader import WhaleScopeConfig
from ...core.models import Ctx, Deadline, HarvesterResult
from ...output.storage import WhaleScopeStorage
from .base import BaseHarvester
from .comic import ComicHarvester
from .ct_logs import CtLogsHarvester
from .judol_gate import JudolGateHarvester
from .media_stream import MediaStreamHarvester
from .phish_typo import PhishTypoHarvester
from .warez import WarezHarvester

HARVESTER_REGISTRY: dict[str, type[BaseHarvester]] = {
    "comic": ComicHarvester,
    "media_stream": MediaStreamHarvester,
    "warez": WarezHarvester,
    "judol_gate": JudolGateHarvester,
    "phish_typo": PhishTypoHarvester,
}


def build_target_harvester(
    cfg: WhaleScopeConfig,
    storage: WhaleScopeStorage,
    target: str,
) -> BaseHarvester | None:
    """Bangun instance harvester sesuai konfigurasi [harvester].kind pada target TOML."""
    crule = cfg.categories.get(target)
    if crule is None or not crule.enabled:
        return None
    hcfg = crule.harvester
    if not hcfg or not bool(hcfg.get("enabled", True)):
        return None
    kind = str(hcfg.get("kind") or "").strip().lower()
    cls = HARVESTER_REGISTRY.get(kind)
    if cls is None:
        return None
    return cls(cfg, storage, target)


async def run_target_harvester(
    cfg: WhaleScopeConfig,
    storage: WhaleScopeStorage,
    ctx: Ctx,
    target: str,
    deadline: Deadline,
) -> HarvesterResult:
    """Jalankan satu harvester target secara independen."""
    harvester = build_target_harvester(cfg, storage, target)
    if harvester is None:
        return HarvesterResult(
            name="none",
            target=target,
            error=f"harvester_tidak_aktif_atau_tidak_ditemukan:{target}",
        )
    return await harvester.run(ctx, deadline)


async def run_all_harvesters(
    cfg: WhaleScopeConfig,
    storage: WhaleScopeStorage,
    ctx: Ctx,
    deadline: Deadline,
    *,
    include_ct_last: bool = True,
    ct_budget_ratio: float = 0.25,
) -> list[HarvesterResult]:
    """Jalankan seluruh harvester target aktif secara berurutan, lalu CT Logs di tahap paling akhir."""
    results: list[HarvesterResult] = []
    active_targets = [
        name
        for name, crule in cfg.categories.items()
        if crule.enabled and crule.harvester and bool(crule.harvester.get("enabled", True))
    ]

    if active_targets:
        ct_reserve = (deadline.left() * ct_budget_ratio) if include_ct_last else 0.0
        active_budget = max(5.0, deadline.left() - ct_reserve)
        per_target_sec = active_budget / len(active_targets)

        for target in active_targets:
            if deadline.expired(2.0):
                break
            res = await run_target_harvester(
                cfg, storage, ctx, target, deadline.sub(per_target_sec)
            )
            results.append(res)

    # Tahap paling akhir (slow-lane): crt.sh & sumber CT pasif lainnya
    if include_ct_last and not deadline.expired(4.0):
        ct_harvester = CtLogsHarvester(cfg, storage)
        ct_res = await ct_harvester.run(ctx, deadline)
        results.append(ct_res)

    return results


__all__ = [
    "BaseHarvester",
    "ComicHarvester",
    "CtLogsHarvester",
    "HARVESTER_REGISTRY",
    "JudolGateHarvester",
    "MediaStreamHarvester",
    "PhishTypoHarvester",
    "WarezHarvester",
    "build_target_harvester",
    "run_all_harvesters",
    "run_target_harvester",
  ]
