from flask import render_template
from flask_login import current_user

from app.blueprints.admin import admin_bp
from app.blueprints.admin.decorators import root_required


@admin_bp.get("/dashboard")
@root_required
def dashboard():

    return render_template(
        "admin/dashboard.html",
        usuario=current_user
    )