from functools import wraps

from flask import abort
from flask_login import current_user, login_required


def root_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        if not current_user.is_active:
            abort(403)

        if not current_user.is_root:
            abort(403)

        return func(*args, **kwargs)

    return wrapper