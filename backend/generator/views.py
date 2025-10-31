from django.shortcuts import render

import os
import math
import csv
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.conf import settings
from django.utils.encoding import smart_str
import json

DEFAULT_M = 2**21 - 1
DEFAULT_A = 8**3
DEFAULT_C = 144
DEFAULT_X0 = 3

from django.shortcuts import render

def generator_page(request):
    return render(request, 'generator/generator.html')


def lcg_sequence(m, a, c, x0, n):
    seq = []
    x = x0 % m
    for _ in range(n):
        seq.append(x)
        x = (a * x + c) % m
    return seq

def gcd_euclid(a, b):
    while b:
        a, b = b, a % b
    return abs(a)

def cesaro_pi_estimate(seq):
    pairs_checked = 0
    coprime = 0
    n = len(seq)
    for i in range(0, n - 1, 2):
        x, y = seq[i], seq[i+1]
        pairs_checked += 1
        if gcd_euclid(x, y) == 1:
            coprime += 1
    if pairs_checked == 0:
        return (0, 0, None)
    p = coprime / pairs_checked
    if p == 0:
        pi_est = None
    else:
        pi_est = math.sqrt(6.0 / p)
    return (pairs_checked, coprime, pi_est)

def find_period(m, a, c, x0, max_checks=10_000_000):
    seen = {}
    x = x0 % m
    i = 0
    while i < max_checks:
        if x in seen:
            first = seen[x]
            period = i - first
            return {'period': period, 'first_index': first, 'repeat_index': i, 'value': x, 'checked': i}
        seen[x] = i
        x = (a * x + c) % m
        i += 1
    return {'period': None, 'checked': max_checks}

@csrf_exempt
def api_generate(request):
    import random

    def system_random_test(n, m):
        seq = [random.randint(0, m - 1) for _ in range(n)]
        pairs_checked, coprime, pi_est = cesaro_pi_estimate(seq)
        return {
            'pairs_checked': pairs_checked,
            'coprime_count': coprime,
            'pi_estimate': pi_est
        }

    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)
    payload = json.loads(request.body.decode('utf-8'))
    n = int(payload.get('n', 1000))
    m = int(payload.get('m', DEFAULT_M))
    a = int(payload.get('a', DEFAULT_A))
    c = int(payload.get('c', DEFAULT_C))
    x0 = int(payload.get('x0', DEFAULT_X0))
    save_filename = payload.get('save_filename', None)

    seq = lcg_sequence(m, a, c, x0, n)

    download_url = None
    if save_filename:
        out_dir = os.path.join(settings.BASE_DIR, 'generated')
        os.makedirs(out_dir, exist_ok=True)
        safe_name = os.path.basename(save_filename)
        out_path = os.path.join(out_dir, safe_name)
        with open(out_path, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['index', 'value'])
            for i, val in enumerate(seq):
                writer.writerow([i, val])
        download_url = f'/generator/download/{safe_name}'

    period_info = find_period(m, a, c, x0, max_checks=2000000)

    pairs_checked, coprime_count, pi_est = cesaro_pi_estimate(seq)

    system_test = system_random_test(n, m)
    pi_difference = None
    if pi_est is not None and system_test.get('pi_estimate'):
        pi_difference = {
            'abs_difference': abs(pi_est - system_test['pi_estimate']),
            'percent_difference': abs(pi_est - system_test['pi_estimate']) / math.pi * 100
        }

    resp = {
        'n_generated': n,
        'params': {'m': m, 'a': a, 'c': c, 'x0': x0},
        'sample_head': seq[:10],
        'period_info': period_info,
        'cesaro': {
            'pairs_checked': pairs_checked,
            'coprime_count': coprime_count,
            'pi_estimate': pi_est
        },
        'system_test': system_test,
        'pi_difference': pi_difference,
        'download_url': download_url
    }

    return JsonResponse(resp)

def download_generated(request, filename):
    out_dir = os.path.join(settings.BASE_DIR, 'generated')
    path = os.path.join(out_dir, os.path.basename(filename))
    if not os.path.exists(path):
        return HttpResponse("File not found", status=404)
    with open(path, 'rb') as f:
        data = f.read()
    response = HttpResponse(data, content_type='text/csv')
    response['Content-Disposition'] = f'attachment; filename="{smart_str(filename)}"'
    return response
