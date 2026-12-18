"""What a test puts in the website session to be signed in: the id plus the password mark (User.get_id)."""


def login_id(user, app=None):
    """`user` is a User, or its id (int or str); `app` is the app under test when it isn't app.app."""
    from extensions import db
    from models import User
    if isinstance(user, User):
        return user.get_id()
    if app is None:
        # The tests share one copy of the production app, loaded by test_task_ownership with its own database.
        import test_task_ownership
        production = getattr(test_task_ownership.TaskOwnershipTests, 'production', None)
        if production is not None:
            app = production.app
        else:
            from app import app
    with app.app_context():
        return db.session.get(User, int(user)).get_id()
