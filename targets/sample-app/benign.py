"""Source-only controls for the Sample SAST rules."""

import json
import os
import subprocess

import requests


def examples(app, request):
    app.run(debug=False)
    subprocess.run(["printf", "training"], shell=False)
    json.loads(request.get_data())
    api_key = os.environ.get("TRAINING_API_KEY")
    requests.get("https://localhost", verify=True)
    return api_key
