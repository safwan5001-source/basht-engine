"""usage: <office venv python> -I make_corpus.py <empty dir>  -> prints the generated cases as JSON (used by the Node tests)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import corpus  # noqa: E402

cases, truth = corpus.build(sys.argv[1])
print(json.dumps({"cases": [c._asdict() for c in cases], "truth": truth}, ensure_ascii=False))
