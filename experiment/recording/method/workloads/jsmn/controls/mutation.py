"""The planted jsmn defect includes a string's opening quote in its token span."""
from pathlib import Path
import sys

WORKLOAD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORKLOAD.parents[1] / 'harness'))
from source_mutation import main

if __name__ == '__main__':
    main(WORKLOAD, 'opening_quote_in_token', 'upstream/jsmn.h',
         'jsmn_fill_token(token, JSMN_STRING, start + 1, parser->pos);',
         'jsmn_fill_token(token, JSMN_STRING, start, parser->pos);')
