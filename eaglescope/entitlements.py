"""What an installation may do. Shared by both builds: EagleScope Pro reads these from a signed
licence, and EagleScope Trail always uses TRIAL. Nothing here imports the Pro package."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

FEATURES = ("verify", "quickscan", "schedules")
# Licence features that no longer exist. Older licences may still name them: they are accepted and ignored.
RETIRED_FEATURES = ("advancedscan",)
TRIAL_DOMAIN_CAP = 1


@dataclass(frozen=True)
class Entitlements:
    mode: str                     # "licensed" or "trial"
    company: str
    tier: str
    features: frozenset[str]
    domain_cap: int | None        # None means no cap
    expires: str                  # "" for trial
    message: str                  # why trial, or the licence's status

    def allows(self, feature: str) -> bool:
        return feature in self.features

    def as_dict(self) -> dict[str, Any]:
        return {"mode": self.mode, "company": self.company, "tier": self.tier,
                "features": sorted(self.features), "all_features": list(FEATURES),
                "domain_cap": self.domain_cap, "expires": self.expires, "message": self.message,
                "trial_domain_cap": TRIAL_DOMAIN_CAP}


TRIAL = Entitlements(mode="trial", company="", tier="trial", features=frozenset(), domain_cap=TRIAL_DOMAIN_CAP,
                     expires="", message="Free trial: one apex domain and basic scans.")
