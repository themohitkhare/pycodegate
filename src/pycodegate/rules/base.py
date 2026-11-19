"""Base class for rule sets."""

from __future__ import annotations

import ast
from abc import ABC, abstractmethod

from pycodegate.types import Diagnostic


class BaseRules(ABC):
    """Base class that all rule sets inherit from."""

    @abstractmethod
    def check(self, source: str, filename: str) -> list[Diagnostic]:
        """Analyze source code and return diagnostics."""

    def check_parsed(self, tree: ast.Module | None, source: str, filename: str) -> list[Diagnostic]:
        return self.check(source, filename)

    def _parse(self, source: str) -> ast.Module | None:
        """Safely parse Python source into AST."""
        try:
            return ast.parse(source)
        except SyntaxError:
            return None


class AstRules(BaseRules):
    def check(self, source: str, filename: str) -> list[Diagnostic]:
        return self.check_parsed(self._parse(source), source, filename)

    def check_parsed(self, tree: ast.Module | None, source: str, filename: str) -> list[Diagnostic]:
        if tree is None:
            return []
        return self.check_tree(tree, source, filename)

    @abstractmethod
    def check_tree(self, tree: ast.Module, source: str, filename: str) -> list[Diagnostic]:
        """Inspect the shared, read-only syntax tree for one file."""
