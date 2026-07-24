"""Rule package. Importing a rule module registers its rules as a side effect.

Rule modules (breakglass, legacyauth, coverage, hygiene, controls) are
imported here so that `import ca_linter.rules` populates the registry in
rules.base. Keep this import list in sync as rule modules are added.
"""

from . import base  # noqa: F401  (registry lives here)

# Rule modules register on import. Added as each is built:
# from . import breakglass, legacyauth, coverage, hygiene, controls
