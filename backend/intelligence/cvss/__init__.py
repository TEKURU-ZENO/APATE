"""CVSS v3.1 and v4.0 vector parsing and contextual severity scoring."""

from backend.intelligence.cvss.parser import (
    CVSSMetadata,
    parse_cvss_vector,
    score_to_severity,
)

__all__ = ["CVSSMetadata", "parse_cvss_vector", "score_to_severity"]
