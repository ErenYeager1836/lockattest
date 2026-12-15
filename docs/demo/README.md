# Demo

`docs/demo.gif` is a real run of `demo.sh` against live PyPI, rendered with `termgif.py` (needs Pillow).

```sh
mkdir /tmp/app && cd /tmp/app && uv init --bare --name app && uv add requests
python path/to/termgif.py path/to/demo.sh demo.gif --cwd . --cols 104 --rows 24
```

`--offline` uses Sigstore's bundled trust root, because the machine that recorded it could not reach the TUF CDN.
Without it, lockattest refreshes the trust root first.
