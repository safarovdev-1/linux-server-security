
"""
Security Finding Model
Standardized security audit finding representation.

Python: 3.12
"""

from dataclasses import asdict, dataclass


VALID_SEVERITIES = frozenset({
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "WARNING",
    "INFO",
    "PASS",
})


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    """Represent one structured Linux security audit finding."""

    severity: str
    category: str
    title: str
    message: str
    recommendation: str

    def __post_init__(self) -> None:
        """Validate and normalize finding fields."""

        if not isinstance(self.severity, str):
            raise TypeError("Severity must be a string.")

        severity = self.severity.strip().upper()

        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"Invalid severity: {self.severity}"
            )

        object.__setattr__(self, "severity", severity)

        fields = {
            "category": self.category,
            "title": self.title,
            "message": self.message,
            "recommendation": self.recommendation,
        }

        for field_name, value in fields.items():
            if not isinstance(value, str):
                raise TypeError(
                    f"{field_name} must be a string."
                )

            if not value.strip():
                raise ValueError(
                    f"{field_name} cannot be empty."
                )

            object.__setattr__(
                self,
                field_name,
                value.strip()
            )

    def to_dict(self) -> dict[str, str]:
        """Convert finding into a JSON-compatible dictionary."""

        return asdict(self)
      
