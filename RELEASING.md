# Releasing

1. Bump `__version__` in `src/lockattest/__init__.py` and add a CHANGELOG entry.
2. Merge to `main` with CI green.
3. Publish a GitHub release with tag `vX.Y.Z`. `.github/workflows/release.yml`
   builds the sdist and wheel and uploads them to PyPI with trusted publishing
   (environment `pypi`), which also attaches PEP 740 attestations.
