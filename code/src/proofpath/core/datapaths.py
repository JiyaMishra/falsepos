"""Where ProofPath finds its data. Local files only: nothing here ever touches the network."""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parents[1]  # code/src/proofpath
DATA_DIR = PACKAGE_DIR.parent / "data"  # code/src/data (team-created synthetic)
REPOS_DIR = DATA_DIR / "repos"

OFFICIAL_ZIP_NAME = "Campus_Grad_AI_Vulnerability_Investigator_upload.zip"


def official_zip() -> Path | None:
    """Locate the organisers' data zip without copying or changing it.

    Search the explicit override, the organiser's folder in the team repository, the
    optional local override directory, and the data packaged in the Docker image.
    Returns None when it is absent: the app then runs on the team-created synthetic data only.
    """
    candidates = []
    if os.environ.get("PROOFPATH_OFFICIAL_ZIP"):
        candidates.append(Path(os.environ["PROOFPATH_OFFICIAL_ZIP"]))
    root = PACKAGE_DIR.parents[2]
    candidates.append(root / "docs" / "Data and FAQs" / OFFICIAL_ZIP_NAME)
    candidates.append(root / "official_data" / OFFICIAL_ZIP_NAME)
    candidates.append(Path("/app/official") / OFFICIAL_ZIP_NAME)
    for path in candidates:
        if path.is_file():
            return path
    return None


def has_official_data() -> bool:
    return official_zip() is not None


OFFICIAL_MISSING = (
    "official data zip not found: set PROOFPATH_OFFICIAL_ZIP to its path, or put "
    f"{OFFICIAL_ZIP_NAME} in official_data/ (see README, 'Official data')"
)
