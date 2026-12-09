import os

os.environ["WARDEN_TELEMETRY"] = "0"        # tests never write to the real events log; test_telemetry opts back in
# Tests read the packaged defaults, never the machine's ~/.config/warden.
os.environ["WARDEN_CONFIG_DIR"] = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "warden", "defaults")
# Keys and taint files the tests create go to a throwaway directory, never ~/.local/state/warden.
import tempfile as _tempfile
os.environ.setdefault("WARDEN_STATE_DIR", _tempfile.mkdtemp(prefix="warden-test-state-"))
