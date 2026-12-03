import os, sys
from pathlib import Path

FROZEN = getattr(sys, 'frozen', False)
BASE = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parents[2]))


def resource(rel):
    """Bundled file (inside the executable) or the repository copy when run from source."""
    return BASE / rel


def config_dir():
    if sys.platform == 'win32':
        d = Path(os.environ.get('APPDATA') or Path.home() / 'AppData' / 'Roaming') / 'Capsight Live'
    elif sys.platform == 'darwin':
        d = Path.home() / 'Library' / 'Application Support' / 'Capsight Live'
    else:
        d = Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'capsight-live'
    d.mkdir(parents=True, exist_ok=True)
    return d


def captures_dir():
    return Path.home() / 'Capsight' / 'Live'
