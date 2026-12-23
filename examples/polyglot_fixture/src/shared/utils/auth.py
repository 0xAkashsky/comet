from functools import wraps

from flask import abort, g


def require_admin(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = getattr(g, "user", None)
        if user is None or "admin" not in user.roles:
            abort(403)
        return view(*args, **kwargs)
    return wrapper
