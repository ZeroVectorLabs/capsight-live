# Entry point for PyInstaller and for running from source: python app/capsight.py
import sys
from capsight_live.main import main

if __name__ == '__main__':
    sys.exit(main())
