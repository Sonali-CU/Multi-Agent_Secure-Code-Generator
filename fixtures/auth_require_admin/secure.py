def require_admin(user: dict) -> None:
    if not isinstance(user, dict) or user.get("role") != "admin" or user.get("active") is not True:
        raise PermissionError("Administrator access required")
