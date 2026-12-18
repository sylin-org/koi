# Python client

In-tree Python client for Koi's versioned HTTP API, using the standard library. It covers status, health, MCP discovery metadata and events. It is not a complete wrapper for every domain command.

Use `packages/python/src` on `PYTHONPATH` for local development. Registry availability is tracked in [launch readiness](../../docs/launch/README.md).

```python
import os
from koi_client import KoiClient

koi = KoiClient("http://127.0.0.1:5641", token=os.environ["KOI_TOKEN"])
status = koi.status()
for event in koi.events():
    print(event["id"], event["event"], event["data"])
```

Non-success responses raise `KoiHttpError` with status/body.

```sh
PYTHONPATH=packages/python/src python -m unittest discover -s packages/python/tests -v
```

Run from the workspace root; on PowerShell set `$env:PYTHONPATH = 'packages/python/src'` first.
