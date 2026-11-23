import json
from copy import deepcopy
from pathlib import Path

_SEED = json.loads(Path(__file__).with_name("mock_data.json").read_text(encoding="utf-8"))


def create_state():
    state = deepcopy(_SEED)
    state["blocklist"] = set()
    return state


state = create_state()


def reset_state():
    state.clear()
    state.update(create_state())
