"""CWE taxonomy hierarchy and weakness classification."""

from backend.intelligence.cwe.taxonomy import (
    CWEEntry,
    CWETaxonomy,
    WeaknessCategory,
    get_default_cwe_taxonomy,
)

__all__ = [
    "CWEEntry",
    "CWETaxonomy",
    "WeaknessCategory",
    "get_default_cwe_taxonomy",
]
