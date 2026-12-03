import os, sys
from pathlib import Path

FROZEN = getattr(sys, 'frozen', False)
BASE = Path(getattr(sys, '_MEIPASS', Path(__file__).resolve().parents[2]))


def clean_child_env():
    """A frozen Linux build points LD_LIBRARY_PATH at its own bundled libraries. Programs we start (tcpdump,
    sudo, the package manager, the browser) must load the system's libraries instead."""
    if FROZEN and sys.platform.startswith('linux'):
        orig = os.environ.get('LD_LIBRARY_PATH_ORIG')
        if orig is not None:
            os.environ['LD_LIBRARY_PATH'] = orig
        else:
            os.environ.pop('LD_LIBRARY_PATH', None)


clean_child_env()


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
