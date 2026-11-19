#!/bin/sh
# pycodegate pre-commit hook
SCORE=$(pycodegate . --score 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "pycodegate not found. Install with: uvx pycodegate"
    exit 0
fi
if [ "$SCORE" -lt @MIN_SCORE@ ]; then
    echo "pycodegate: score $SCORE is below minimum @MIN_SCORE@. Fix issues before committing."
    pycodegate . 2>/dev/null
    exit 1
fi
echo "pycodegate: score $SCORE/@MIN_SCORE@ — passed"
