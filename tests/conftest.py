import os

# Run Qt tests without a display (CI runners have none) and without touching the
# user's real screen.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
