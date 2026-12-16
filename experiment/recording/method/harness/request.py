"""Submit or resume one tagged model request for this workload."""
import json
import os
import re
import time
import uuid

import transport
import bench
MODEL_IDS = {slot: {'terra': 'gpt-6.1-terra', 'sol': 'gpt-6.2-sol'}[slot.split('-')[0]] for slot in (*bench.prompts.HISTORICAL, *bench.prompts.SLOTS)}
MATCHED_REASONING = {'effort': 'max', 'mode': 'pro'}
CONDITION = 'nine-benchmarks-publication'


def verify_response_settings(receipt, model):
    if not receipt.get('response_id'):
        if receipt['status'] != 'http_error' or not 300 <= receipt['http_status'] < 600:
            raise ValueError('missing provider response ID')
        return
    returned = receipt.get('reasoning_returned') or {}
    if (receipt.get('model_returned') != MODEL_IDS[model] or
            any(returned.get(k) != v for k, v in MATCHED_REASONING.items())):
        raise ValueError('provider response differs from the registered model or matched Pro/max settings')


def unique_json(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError(f'duplicate response key: {key}')
        result[key]=value
    return result


def parse_solution(text, names):
    answer=json.loads(text,object_pairs_hook=unique_json)
    if not isinstance(answer,dict) or set(answer)!={'functions','reason'} or not isinstance(answer['reason'],str) or not answer['reason'].strip():
        raise ValueError('expected JSON fields reason and functions')
    selected=answer['functions']
    if not isinstance(selected,dict) or not selected or selected.keys()-set(names):
        raise ValueError('select an eligible function from the request')
    if any(not isinstance(code,str) or not code.strip() or not code.isascii() for code in selected.values()):
        raise ValueError('each selected function needs nonempty ASCII assembly')
    answer['reason'].encode('utf-8')
    return answer


def decode_functions(text, names):
    try:
        answer = parse_solution(text, names)
    except (ValueError, RecursionError) as exc:
        return {'status': 'invalid_output', 'diagnostic': str(exc)[:240]}, None
    chosen = [name for name in names if name in answer['functions']]
    return {'status': 'solution', 'selected_functions': chosen, 'reason': answer['reason'],
            'assembly_sha256': {n: transport.digest(answer['functions'][n].encode()) for n in chosen}}, answer


def prepare(args):
    start = time.monotonic()
    system, listing = args.instructions_file.read_text(), args.input_file.read_text()
    if not system or not listing or not all(re.fullmatch(r'\w+', n) for n in args.functions):
        raise ValueError('empty prompt or invalid function roster')
    if len(set(args.functions)) != len(args.functions):
        raise ValueError('duplicate function in roster')
    with transport._lock(args.slot):
        request_path = args.slot / 'request.json'
        previous = transport._read(request_path) if request_path.exists() else None
        client_id = previous['metadata']['run'] if previous else str(uuid.uuid4())
        project = os.environ['OPENAI_PROJECT_ID']
        body = {'model': MODEL_IDS[args.model], 'instructions': system, 'input': listing,
                'reasoning': dict(MATCHED_REASONING), 'max_output_tokens': transport.CAP, 'service_tier': 'default',
                'background': True, 'store': True, 'truncation': 'disabled', 'tools': [],
                'metadata': {'experiment': transport.DEFAULT_TAG, 'condition': args.condition,
                             'workload': args.workload, 'draw': args.model, 'run': client_id}}
        payload = transport._json(body)
        plan = {'project': project, 'experiment': transport.DEFAULT_TAG, 'functions': args.functions,
                'answer_format': args.format, 'request_sha256': transport.digest(payload),
                'system_sha256': transport.digest(system.encode()), 'input_sha256': transport.digest(listing.encode()),
                'client_request_id': client_id}
        plan_path = args.slot / 'plan.json'
        if (previous and previous != body) or (plan_path.exists() and transport._read(plan_path) != plan):
            raise ValueError('slot is bound to a different request, project, roster or answer format')
        transport._save(request_path, payload)
        transport.save_json(plan_path, plan)
        if not (args.slot / 'prepare-timing.json').exists():
            transport.save_json(args.slot / 'prepare-timing.json', {'seconds': time.monotonic() - start})
    return body, plan


def run(args):
    recovered_id = getattr(args, 'known_response_id', None)
    if recovered_id and (args.prepare_only or not (args.slot/'attempt.json').is_file()):
        raise ValueError('recover only a previously submitted request with its original output slot')
    body, plan = prepare(args)
    if args.prepare_only:
        return {'status': 'prepared', 'request_sha256': plan['request_sha256']}
    if recovered_id:
        return transport.poll_slot(args.slot, plan, body, plan['request_sha256'], False, 15,
                                   known_id=recovered_id, decode_answer=decode_functions)
    if not (args.slot / 'attempt.json').exists():
        status, headers, data = transport._exchange(
            'GET', '/v1/models/' + body['model'], transport._headers(plan))
        if status != 200 or json.loads(data).get('id') != body['model'] or headers['project_returned'] not in (None, plan['project']):
            raise RuntimeError(f'{body["model"]} preflight failed (HTTP {status})')
    decoder = decode_functions
    result = transport.submit_slot(args.slot, args.condition, plan, body, decode_answer=decoder)
    if result['status'] in transport.PENDING | {'ready_to_poll'}:
        result = transport.poll_slot(args.slot, plan, body, plan['request_sha256'], False, 15, decode_answer=decoder)
    return result
