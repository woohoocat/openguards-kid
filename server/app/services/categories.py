"""Default category table and ``web.domains`` compile (CONTRACT §1, §7f, §7S1).

The table lives in ``common/data/categories.csv`` (header ``domain,category,subdomains``).
``compile_domains`` merges it with the parent's own rules: parent rows are kept
verbatim and first, default rows follow sorted by domain.
"""

from __future__ import annotations

import copy
import csv
import functools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from common import models as _common_models
from common.models import Action, Category, DomainRule

__all__ = [
    "CATEGORIES_CSV",
    "CategoryEntry",
    "compile_domains",
    "load_category_table",
]

CATEGORIES_CSV: Path = Path(str(_common_models.__file__)).resolve().parent / "data" / "categories.csv"

_HEADER: tuple[str, ...] = ("domain", "category", "subdomains")


@dataclass(frozen=True)
class CategoryEntry:
    """One row of the default category table."""

    domain: str
    category: Category
    subdomains: bool


def _read_table(path: Path) -> tuple[CategoryEntry, ...]:
    entries: list[CategoryEntry] = []
    seen: set[str] = set()
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header is None or tuple(header) != _HEADER:
            raise ValueError(f"{path.name}: header must be {','.join(_HEADER)}")
        for row in reader:
            where = f"{path.name}:{reader.line_num}"
            if len(row) != len(_HEADER):
                raise ValueError(f"{where}: expected {len(_HEADER)} fields, got {len(row)}")
            domain, raw_category, raw_subdomains = row
            try:
                category = Category(raw_category)
            except ValueError as exc:
                raise ValueError(f"{where}: unknown category {raw_category!r}") from exc
            if raw_subdomains == "true":
                subdomains = True
            elif raw_subdomains == "false":
                subdomains = False
            else:
                raise ValueError(f"{where}: subdomains must be 'true' or 'false'")
            if domain in seen:
                raise ValueError(f"{where}: duplicate domain {domain!r}")
            try:
                rule = DomainRule.model_validate(
                    {
                        "domain": domain,
                        "category": category,
                        "action": Action.ALLOW,
                        "subdomains": subdomains,
                        "source": "default",
                    }
                )
            except ValidationError as exc:
                raise ValueError(f"{where}: invalid domain {domain!r}") from exc
            seen.add(domain)
            entries.append(CategoryEntry(rule.domain, category, subdomains))
    return tuple(entries)


@functools.lru_cache(maxsize=None)
def _default_table() -> tuple[CategoryEntry, ...]:
    return _read_table(CATEGORIES_CSV)


def load_category_table(path: Path = CATEGORIES_CSV) -> tuple[CategoryEntry, ...]:
    """Load and strictly validate a category table; the default file is cached.

    Raises ``ValueError`` on a wrong header, an unknown category, a ``subdomains``
    value other than ``true``/``false``, a duplicate domain or a domain that
    ``DomainRule`` rejects. No minimum row count is enforced.
    """
    if path == CATEGORIES_CSV:
        return _default_table()
    return _read_table(path)


def compile_domains(
    category_actions: Mapping[str, str],
    parent_rows: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Compile the full ``web.domains`` list (CONTRACT 7S1).

    Only input rows with ``source == "parent"`` are kept, verbatim and in their
    given order. Default rows (``source: "default"``, action taken from
    ``category_actions``) follow, sorted by domain, skipping any domain that a
    parent row already has. Returns new plain dicts; the inputs are not mutated.
    Raises ``ValueError`` if ``category_actions`` lacks a category or holds an
    invalid action, or if two parent rows share a domain.
    """
    missing = [c.value for c in Category if c.value not in category_actions]
    if missing:
        raise ValueError(f"category_actions is missing categories: {missing}")
    actions: dict[str, str] = {}
    for category in Category:
        try:
            actions[category.value] = Action(category_actions[category.value]).value
        except ValueError as exc:
            raise ValueError(f"category_actions[{category.value!r}] is not a valid action") from exc

    parents: list[dict[str, Any]] = []
    parent_domains: set[str] = set()
    for index, row in enumerate(parent_rows):
        if not isinstance(row, Mapping):
            raise ValueError(f"parent_rows[{index}] is not a mapping")
        if row.get("source") != "parent":
            continue
        domain = row.get("domain")
        if not isinstance(domain, str):
            raise ValueError(f"parent_rows[{index}]: domain must be a string")
        if domain in parent_domains:
            raise ValueError(f"parent_rows[{index}]: duplicate parent domain")
        parent_domains.add(domain)
        parents.append(copy.deepcopy(dict(row)))

    defaults = [
        {
            "domain": entry.domain,
            "category": entry.category.value,
            "action": actions[entry.category.value],
            "subdomains": entry.subdomains,
            "source": "default",
        }
        for entry in sorted(_default_table(), key=lambda e: e.domain)
        if entry.domain not in parent_domains
    ]
    return parents + defaults