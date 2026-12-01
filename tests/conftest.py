import os

import pytest

# Modal's SDK reads its profile file when imported. Tests never load the user's profile.
os.environ["MODAL_CONFIG_PATH"] = os.path.join(os.path.dirname(__file__), "no-modal-profile.toml")


@pytest.fixture(autouse=True)
def free_disk_minimum(monkeypatch):
    """A test run's records are small, so the free-space floor applies only where a test sets it."""
    monkeypatch.setattr("nudi.run_state.FREE_DISK_MINIMUM", 0)


@pytest.fixture(autouse=True)
def no_retry(monkeypatch):
    """A scripted provider or Modal failure ends its call at once, unless a test sets the waits before each retry."""
    monkeypatch.setattr("nudi.run_state.RETRY_WAITS", ())


@pytest.fixture(autouse=True)
def one_hack_session(monkeypatch):
    """A scripted model plays one hack inspector session, unless a test sets the number of sessions. Returns the count a
    run gives, for a test that restores it."""
    from nudi import inspection
    count = inspection.hack_sessions
    monkeypatch.setattr(inspection, "hack_sessions", lambda run: 1)
    return count
