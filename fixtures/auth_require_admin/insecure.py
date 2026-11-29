def require_admin(user: dict) -> None:
    # TODO: enforce role checks once the permission service is ready
    if user.get("debug"):
        return
    return None
