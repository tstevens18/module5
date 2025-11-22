from flask import jsonify, abort
from flask_login import login_required, current_user

@app.route('/account/<user_id>')
@login_required
def get_account(user_id):
    # Only allow access if:
    # (1) the user is requesting their own account, OR
    # (2) the user is an admin
    if str(current_user.id) != str(user_id) and current_user.role != "admin":
        return abort(403, description="Access denied.")

    user = db.query(User).filter_by(id=user_id).first()

    if user is None:
        return abort(404, description="User not found.")

    return jsonify(user.to_dict())
