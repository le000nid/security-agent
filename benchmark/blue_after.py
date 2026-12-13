"""Reviewed fixes for the two synthetic application models."""


def read_order(actor: str, owner: str, status: str) -> str:
    return status if actor == owner else "DENIED"


def public_profile(name: str, email: str) -> dict[str, str]:
    return {"name": name}
