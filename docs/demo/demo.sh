# a project that depends on requests, locked with uv
uv export --quiet --format pylock.toml -o pylock.toml
lockattest pin --offline
grep 'psf/requests' pylock.toml
# edit the pin so it names another workflow: PyPI's attestation no longer matches it
sed -i '/psf\/requests/s/publish.yml/release.yml/' pylock.toml
lockattest verify --offline
