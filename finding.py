"""Read GuardDuty field names in API or EventBridge casing."""


def _cig(d, *names):
    """Return the first non-null value using case-insensitive field names."""
    if not isinstance(d, dict):
        return None
    lowered = {k.lower(): v for k, v in d.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value is not None:
            return value
    return None
