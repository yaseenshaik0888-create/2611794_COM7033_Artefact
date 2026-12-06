# Yaseen Shaik
# STUDENT ID-2611794

"""Data access layer. All SQL lives here and every query is parameterised.

Rule for this package: values from users are ONLY passed as parameters (the ? placeholders),
never joined into the SQL text. Where the shape of a query changes (for example optional
filters), only fixed SQL fragments written in this code are added, and the values still go
in as parameters. This is the main defence against SQL injection (threat T-05).
"""
from dataclasses import dataclass, field
from math import ceil


@dataclass
class Page:
    """One page of results plus the numbers needed to draw page links."""

    items: list = field(default_factory=list)
    page: int = 1
    per_page: int = 15
    total: int = 0

    @property
    def pages(self):
        return max(1, ceil(self.total / self.per_page)) if self.per_page else 1

    @property
    def has_prev(self):
        return self.page > 1

    @property
    def has_next(self):
        return self.page < self.pages


def clamp_page(page):
    """Page numbers come from the query string, so keep them in a safe range."""
    try:
        page = int(page)
    except (TypeError, ValueError):
        return 1
    return min(max(page, 1), 10_000)


def placeholders(count):
    """Build '?, ?, ?' for an IN (...) clause. Only the number of ? marks changes, never values."""
    return ", ".join("?" for _ in range(count))


def like_pattern(text):
    """Escape % and _ so that a search term is matched literally inside LIKE."""
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
