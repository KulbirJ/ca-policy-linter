"""Rule package. Importing a rule module registers its rules as a side effect.

Rule modules (breakglass, legacyauth, coverage, hygiene, controls) are
imported here so that `import ca_linter.rules` populates the registry in
rules.base. Keep this import list in sync as rule modules are added.
"""

# base holds the registry; the themed modules register their rules on import.
from . import (  # noqa: F401
    base,
    breakglass,
    controls,
    coverage,
    hygiene,
    legacyauth,
)
