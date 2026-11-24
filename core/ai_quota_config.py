"""Owner-approved request quota ceilings; effective limits remain database-owned."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class QuotaSettings:
    org_daily: int = 10000
    org_monthly: int = 100000
    user_daily: int = 1000

    @classmethod
    def from_env(cls):
        values = {
            field: int(os.environ.get("PROTEUS_AI_HARD_MAX_" + suffix, str(default)))
            for field, suffix, default in (
                ("org_daily", "ORG_DAILY_REQUESTS", 10000),
                ("org_monthly", "ORG_MONTHLY_REQUESTS", 100000),
                ("user_daily", "USER_DAILY_REQUESTS", 1000),
            )
        }
        if any(not minimum <= values[field] <= maximum for field, minimum, maximum in (
            ("org_daily", 100, 10000), ("org_monthly", 1000, 100000), ("user_daily", 25, 1000),
        )):
            raise ValueError("Quota hard maxima must contain the provisioning defaults and not exceed owner-approved ceilings")
        return cls(**values)

    def permits(self, quota) -> bool:
        return all(isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= cap
                   for value, cap in (
                       (quota.daily_requests, self.org_daily),
                       (quota.monthly_requests, self.org_monthly),
                       (quota.user_daily_requests, self.user_daily),
                   ))
