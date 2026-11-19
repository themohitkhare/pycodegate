"""Read the native scanner's file list and emit Vulture's structured findings."""

import json
import sys

try:
    from vulture import Vulture
except ModuleNotFoundError as error:
    if error.name == "vulture":
        sys.exit(80)
    raise

engine = Vulture()
engine.scavenge(json.load(sys.stdin))
print(
    json.dumps(
        [
            {
                "kind": item.typ,
                "name": item.name,
                "path": str(item.filename),
                "line": item.first_lineno,
                "confidence": item.confidence,
            }
            for item in engine.get_unused_code(min_confidence=60)
        ]
    )
)
