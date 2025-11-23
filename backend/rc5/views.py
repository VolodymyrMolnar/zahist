from django.shortcuts import render
from django.http import JsonResponse, FileResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.conf import settings
import os, json, struct, time, math, uuid

from generator.views import lcg_sequence
from hashing.views import custom_md5

class RC5:
    def __init__(self, w=64, r=20, key: bytes = b"default_key_123456"):
        self.w = w
        self.r = r
        self.mod = 2 ** self.w
        self.Pw = 0xB7E151628AED2A6B
        self.Qw = 0x9E3779B97F4A7C15
        self.S = self.key_expansion(key)

    def _rotl(self, x, y):
        y %= self.w
        return ((x << y) & (self.mod - 1)) | (x >> (self.w - y))

    def _rotr(self, x, y):
        y %= self.w
        return ((x >> y) | (x << (self.w - y))) & (self.mod - 1)

    def key_expansion(self, key: bytes):
        u = self.w // 8
        c = max(1, len(key) // u)
        L = [0] * c
        for i in range(len(key) - 1, -1, -1):
            L[i // u] = ((L[i // u] << 8) + key[i]) % self.mod

        S = [self.Pw]
        for i in range(1, 2 * self.r + 2):
            S.append((S[i - 1] + self.Qw) % self.mod)

        A = B = 0
        i = j = 0
        n = 3 * max(c, 2 * self.r + 2)
        for k in range(n):
            A = S[i] = self._rotl((S[i] + A + B) % self.mod, 3)
            B = L[j] = self._rotl((L[j] + A + B) % self.mod, (A + B) % self.w)
            i = (i + 1) % (2 * self.r + 2)
            j = (j + 1) % c
        return S

    def encrypt_block(self, plaintext: bytes) -> bytes:
        A, B = struct.unpack("<2Q", plaintext)
        A = (A + self.S[0]) % self.mod
        B = (B + self.S[1]) % self.mod
        for i in range(1, self.r + 1):
            A = (self._rotl(A ^ B, B) + self.S[2 * i]) % self.mod
            B = (self._rotl(B ^ A, A) + self.S[2 * i + 1]) % self.mod
        return struct.pack("<2Q", A, B)

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        A, B = struct.unpack("<2Q", ciphertext)
        for i in range(self.r, 0, -1):
            B = self._rotr((B - self.S[2 * i + 1]) % self.mod, A) ^ A
            A = self._rotr((A - self.S[2 * i]) % self.mod, B) ^ B
        A = (A - self.S[0]) % self.mod
        B = (B - self.S[1]) % self.mod
        return struct.pack("<2Q", A, B)

def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        return b''
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid PKCS#7 padding.")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding.")
    return data[:-pad_len]

def derive_key_from_password(password: str) -> bytes:
    md5_hex = custom_md5(password.encode('utf-8'))
    return bytes.fromhex(md5_hex)[:16]

def generate_iv_via_lcg(num_bytes: int = 16) -> bytes:
    m = 2**21 - 1
    a = 83
    c = 144
    seed = int(time.time()) % 100000
    seq = lcg_sequence(m, a, c, seed, max(32, num_bytes))
    out = bytearray()
    i = 0
    while len(out) < num_bytes:
        val = seq[i % len(seq)]
        out.append(val & 0xFF)
        out.append((val >> 8) & 0xFF)
        out.append((val >> 16) & 0xFF)
        i += 1
    return bytes(out[:num_bytes])

def rc5_page(request):
    return render(request, 'rc5/rc5.html')

@csrf_exempt
def api_rc5(request):
    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    payload = json.loads(request.body.decode('utf-8'))
    text = payload.get('text', '')
    mode = payload.get('mode', 'encrypt')
    password = payload.get('password', '') or payload.get('key', '')

    if not password:
        return JsonResponse({'error': 'Password required'}, status=400)

    key = derive_key_from_password(password)

    cipher = RC5(key=key)

    try:
        if mode == "encrypt":
            data = text.encode('utf-8')
            data = pkcs7_pad(data, 16)
            enc_blocks = []
            prev = None
            iv = generate_iv_via_lcg(16)
            iv_encrypted = cipher.encrypt_block(iv)
            prev = iv_encrypted
            for i in range(0, len(data), 16):
                block = data[i:i+16]
                xored = bytes(a ^ b for a,b in zip(block, prev))
                ct = cipher.encrypt_block(xored)
                enc_blocks.append(ct)
                prev = ct
            ciphertext = iv_encrypted + b''.join(enc_blocks)
            return JsonResponse({
                'mode': 'encrypt',
                'key_hex': key.hex(),
                'iv_hex': iv.hex(),
                'encrypted_hex': ciphertext.hex(),
                'md5_of_cipher': custom_md5(ciphertext)
            })
        else:
            hex_text = text.strip()
            try:
                data = bytes.fromhex(hex_text)
            except Exception:
                return JsonResponse({'error': 'Expected hex input for decryption'}, status=400)
            if len(data) < 16 or (len(data) % 16) != 0:
                return JsonResponse({'error': 'Invalid ciphertext length'}, status=400)
            cipher_text_blocks = [data[i:i+16] for i in range(0, len(data), 16)]
            first_block = cipher_text_blocks[0]
            iv = cipher.decrypt_block(first_block)
            prev = first_block
            plain_blocks = []
            for ct in cipher_text_blocks[1:]:
                intermediate = cipher.decrypt_block(ct)
                pt_block = bytes(a ^ b for a,b in zip(intermediate, prev))
                plain_blocks.append(pt_block)
                prev = ct
            plaintext_padded = b''.join(plain_blocks)
            try:
                plaintext = pkcs7_unpad(plaintext_padded).decode('utf-8', errors='replace')
            except Exception as e:
                plaintext = plaintext_padded.decode('utf-8', errors='replace')
            return JsonResponse({
                'mode': 'decrypt',
                'key_hex': key.hex(),
                'iv_hex': iv.hex(),
                'decrypted_text': plaintext
            })
    except Exception as e:
        return JsonResponse({'error': f'Помилка: {str(e)}'}, status=500)


@csrf_exempt
def api_rc5_file(request):
    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    file = request.FILES.get('file', None)
    mode = request.POST.get('mode', 'encrypt')
    password = request.POST.get('password') or request.POST.get('key')
    if not file or not password:
        return JsonResponse({'error': 'file and password required'}, status=400)

    key = derive_key_from_password(password)
    cipher = RC5(key=key)

    out_dir = os.path.join(settings.MEDIA_ROOT, 'rc5_out')
    os.makedirs(out_dir, exist_ok=True)

    base_name = os.path.splitext(file.name)[0]
    original_ext = os.path.splitext(file.name)[1]
    uid = uuid.uuid4().hex[:8]

    if mode == 'encrypt':
        out_name = f"{base_name}_rc5_enc_{uid}.bin"
        out_path = os.path.join(out_dir, out_name)

        data = file.read()

        ext_bytes = original_ext.encode('utf-8')
        ext_len = len(ext_bytes)
        if ext_len > 255:
            ext_len = 255
            ext_bytes = ext_bytes[:255]

        data_with_ext = bytes([ext_len]) + ext_bytes + data
        data_padded = pkcs7_pad(data_with_ext, 16)

        iv = generate_iv_via_lcg(16)
        iv_encrypted = cipher.encrypt_block(iv)

        prev = iv_encrypted
        with open(out_path, 'wb') as fout:
            fout.write(iv_encrypted)
            for i in range(0, len(data_padded), 16):
                block = data_padded[i:i + 16]
                xored = bytes(a ^ b for a, b in zip(block, prev))
                ct = cipher.encrypt_block(xored)
                fout.write(ct)
                prev = ct

        download_url = f"/rc5/download/{out_name}"
        return JsonResponse({
            'ok': True,
            'output_name': out_name,
            'download_url': download_url,
            'key_hex': key.hex(),
            'original_extension': original_ext
        })

    else:
        temp_dir = os.path.join(settings.MEDIA_ROOT, 'rc5_temp')
        os.makedirs(temp_dir, exist_ok=True)
        temp_in = os.path.join(temp_dir, f"in_{uuid.uuid4().hex[:8]}_{file.name}")
        with open(temp_in, 'wb') as f:
            for chunk in file.chunks():
                f.write(chunk)

        with open(temp_in, 'rb') as f:
            content = f.read()

        if len(content) < 16 or (len(content) % 16) != 0:
            return JsonResponse({'error': 'Invalid encrypted file'}, status=400)

        first_block = content[0:16]
        iv = cipher.decrypt_block(first_block)
        prev = first_block
        plain_blocks = []

        for i in range(16, len(content), 16):
            ct = content[i:i + 16]
            intermediate = cipher.decrypt_block(ct)
            pt_block = bytes(a ^ b for a, b in zip(intermediate, prev))
            plain_blocks.append(pt_block)
            prev = ct

        plaintext_padded = b''.join(plain_blocks)
        try:
            plaintext = pkcs7_unpad(plaintext_padded)
        except Exception as e:
            return JsonResponse({'error': 'Invalid padding or wrong password'}, status=400)

        ext_len = plaintext[0]
        ext_bytes = plaintext[1:1 + ext_len]
        original_extension = ext_bytes.decode('utf-8', errors='ignore')
        actual_data = plaintext[1 + ext_len:]

        out_name = f"{base_name}_rc5_dec_{uid}{original_extension}"
        out_path = os.path.join(out_dir, out_name)

        with open(out_path, 'wb') as fout:
            fout.write(actual_data)

        download_url = f"/rc5/download/{out_name}"
        return JsonResponse({
            'ok': True,
            'output_name': out_name,
            'download_url': download_url,
            'key_hex': key.hex(),
            'restored_extension': original_extension
        })

def download_rc5_file(request, filename):
    out_dir = os.path.join(settings.MEDIA_ROOT, 'rc5_out')
    path = os.path.join(out_dir, os.path.basename(filename))
    if not os.path.exists(path):
        return JsonResponse({'error': 'File not found'}, status=404)
    return FileResponse(open(path, 'rb'), as_attachment=True, filename=os.path.basename(path))
