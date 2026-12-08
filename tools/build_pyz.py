"""Build docs/scen.pyz: SCEN as one runnable file (needs only Python 3.8+).

Run from the repository root:  python3 tools/build_pyz.py
The website serves the file at https://scen.buildonhq.org/scen.pyz and the
one-line installers download it from there.
"""

import os
import shutil
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build(target=os.path.join(ROOT, "docs", "scen.pyz")):
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copytree(os.path.join(ROOT, "scen"), os.path.join(tmp, "scen"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        with open(os.path.join(tmp, "__main__.py"), "w") as fh:
            fh.write("import sys\nfrom scen.cli import main\nsys.exit(main())\n")
        zipapp.create_archive(tmp, target=target, interpreter="/usr/bin/env python3", compressed=True)
    return target


if __name__ == "__main__":
    print("built", build())
