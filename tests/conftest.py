import os

import pytest

# Modal's SDK reads its profile file when imported. Tests never load the user's profile.
os.environ["MODAL_CONFIG_PATH"] = os.path.join(os.path.dirname(__file__), "no-modal-profile.toml")
# LiteLLM reads its price map once, when first imported, from the network unless this is set. Set before any test module
# imports it, so every test prices calls with the map installed with LiteLLM, whatever the module order.
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"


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
    """A scripted model plays one hack inspector session, unless a test sets the number of sessions."""
    from nudi import inspection
    monkeypatch.setitem(inspection.inspect_hacks.__kwdefaults__, "sessions", 1)
