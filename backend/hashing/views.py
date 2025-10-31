from django.shortcuts import render
from django.http import JsonResponse, FileResponse
from django.views.decorators.csrf import csrf_exempt
from django.conf import settings
from django.core.files.storage import default_storage
import os
import json
import math


MD5_INIT = (
    0x67452301,# A
    0xEFCDAB89,# B
    0x98BADCFE,# C
    0x10325476 # D
)

MD5_MASK_32 = 0xFFFFFFFF

def _left_rotate(x, amount):
    x &= MD5_MASK_32
    return ((x << amount) | (x >> (32 - amount))) & MD5_MASK_32


def custom_md5(data: bytes) -> str:
    A, B, C, D = MD5_INIT

    K = [int((1 << 32) * abs(math.sin(i + 1))) & MD5_MASK_32 for i in range(64)]
    s = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ]

    original_len_bits = (len(data) * 8) & 0xffffffffffffffff
    msg = bytearray(data)
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg += original_len_bits.to_bytes(8, byteorder='little')

    for chunk_offset in range(0, len(msg), 64):
        chunk = msg[chunk_offset:chunk_offset + 64]
        M = [int.from_bytes(chunk[i:i + 4], byteorder='little') for i in range(0, 64, 4)]

        a, b, c, d = A, B, C, D
        for i in range(64):
            if 0 <= i <= 15:
                f = (b & c) | ((~b) & d)
                g = i
            elif 16 <= i <= 31:
                f = (d & b) | ((~d) & c)
                g = (5 * i + 1) % 16
            elif 32 <= i <= 47:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * i) % 16

            f = (f + a + K[i] + M[g]) & MD5_MASK_32
            a = d
            d = c
            c = b
            b = (b + _left_rotate(f, s[i])) & MD5_MASK_32

        A = (A + a) & MD5_MASK_32
        B = (B + b) & MD5_MASK_32
        C = (C + c) & MD5_MASK_32
        D = (D + d) & MD5_MASK_32

    digest = (A.to_bytes(4, 'little') +
              B.to_bytes(4, 'little') +
              C.to_bytes(4, 'little') +
              D.to_bytes(4, 'little'))
    return digest.hex().upper()


def md5_of_string(text: str) -> str:
    return custom_md5(text.encode('utf-8'))


def md5_of_file(file_path: str, chunk_size: int = 8192) -> str:
    md5 = 0
    h = custom_md5(b'')
    md5_instance = None

    with open(file_path, 'rb') as f:
        data = f.read()
    return custom_md5(data)


def verify_file_integrity(file_path: str, md5_file_path: str) -> dict:
    calculated = md5_of_file(file_path)
    try:
        with open(md5_file_path, 'r') as f:
            stored = f.read().strip().upper()
    except Exception as e:
        return {'ok': False, 'error': f'Не вдалося прочитати MD5-файл: {e}'}

    return {
        'ok': calculated == stored,
        'calculated': calculated,
        'stored': stored
    }


@csrf_exempt
def api_md5_text(request):
    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    payload = json.loads(request.body.decode('utf-8'))
    text = payload.get('text', '')
    encoded = text.encode('utf-8')
    text_size = len(encoded)
    result = custom_md5(encoded)

    return JsonResponse({
        'input': text,
        'md5': result,
        'size_bytes': text_size
    })


@csrf_exempt
def api_md5_file(request):
    if request.method != "POST" or 'file' not in request.FILES:
        return JsonResponse({'error': 'Очікується файл'}, status=400)

    uploaded = request.FILES['file']
    save_path = os.path.join(settings.MEDIA_ROOT, uploaded.name)
    os.makedirs(settings.MEDIA_ROOT, exist_ok=True)

    with default_storage.open(save_path, 'wb+') as dest:
        for chunk in uploaded.chunks():
            dest.write(chunk)

    file_hash = md5_of_file(save_path)
    file_size = os.path.getsize(save_path)

    def format_size(size):
        for unit in ['Б', 'КБ', 'МБ', 'ГБ']:
            if size < 1024:
                return f"{size:.2f} {unit}"
            size /= 1024
        return f"{size:.2f} ТБ"

    md5_path = save_path + ".md5"
    with open(md5_path, "w") as f:
        f.write(file_hash)

    return JsonResponse({
        'filename': uploaded.name,
        'filesize': format_size(file_size),
        'md5': file_hash,
        'md5_file': f"http://127.0.0.1:8000/lab2/download_md5/{uploaded.name}.md5"
    })


@csrf_exempt
def api_verify_md5(request):
    if request.method != "POST" or 'file' not in request.FILES or 'md5file' not in request.FILES:
        return JsonResponse({'error': 'Очікуються два файли: основний і .md5'}, status=400)

    file1 = request.FILES['file']
    file2 = request.FILES['md5file']

    temp_dir = os.path.join(settings.MEDIA_ROOT, 'temp')
    os.makedirs(temp_dir, exist_ok=True)

    f1_path = os.path.join(temp_dir, file1.name)
    f2_path = os.path.join(temp_dir, file2.name)

    with open(f1_path, 'wb') as f1:
        for chunk in file1.chunks():
            f1.write(chunk)
    with open(f2_path, 'wb') as f2:
        for chunk in file2.chunks():
            f2.write(chunk)

    result = verify_file_integrity(f1_path, f2_path)
    return JsonResponse(result)


def download_md5(request, filename):
    file_path = os.path.join(settings.MEDIA_ROOT, filename)
    if not os.path.exists(file_path):
        return JsonResponse({'error': 'Файл не знайдено'}, status=404)
    return FileResponse(open(file_path, 'rb'), as_attachment=True)
