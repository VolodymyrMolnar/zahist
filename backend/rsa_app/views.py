from django.shortcuts import render

from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
from django.conf import settings
import os
import zipfile
import io
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend



def generate_rsa_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()

    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem_private, pem_public



def rsa_page(request):
    return render(request, 'rsa_app/rsa.html')


@csrf_exempt
def api_generate_keys(request):
    if request.method != "GET":
        return JsonResponse({'error': 'GET only'}, status=405)

    priv, pub = generate_rsa_keys()

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as zip_file:
        zip_file.writestr('private.pem', priv)
        zip_file.writestr('public.pem', pub)

    buffer.seek(0)
    response = HttpResponse(buffer, content_type='application/zip')
    response['Content-Disposition'] = 'attachment; filename="rsa_keys.zip"'
    return response


@csrf_exempt
def api_encrypt_file(request):
    print(f"DEBUG: Encrypt called with method: {request.method}")
    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    file_obj = request.FILES.get('file')
    pub_key_obj = request.FILES.get('public_key')

    if not file_obj or not pub_key_obj:
        return JsonResponse({'error': 'Потрібен файл та публічний ключ'}, status=400)

    try:
        public_key = serialization.load_pem_public_key(
            pub_key_obj.read(),
            backend=default_backend()
        )

        session_key = os.urandom(32)
        iv = os.urandom(16)

        cipher_aes = Cipher(algorithms.AES(session_key), modes.CFB(iv), backend=default_backend())
        encryptor = cipher_aes.encryptor()
        file_data = file_obj.read()
        encrypted_data = encryptor.update(file_data) + encryptor.finalize()

        encrypted_session_key = public_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )


        key_len = len(encrypted_session_key)
        final_blob = (
                key_len.to_bytes(4, 'big') +
                encrypted_session_key +
                iv +
                encrypted_data
        )

        out_filename = file_obj.name + ".enc"
        response = HttpResponse(final_blob, content_type='application/octet-stream')
        response['Content-Disposition'] = f'attachment; filename="{out_filename}"'
        return response

    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@csrf_exempt
def api_decrypt_file(request):
    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    file_obj = request.FILES.get('file')
    priv_key_obj = request.FILES.get('private_key')

    if not file_obj or not priv_key_obj:
        return JsonResponse({'error': 'Потрібен зашифрований файл та приватний ключ'}, status=400)

    try:
        private_key = serialization.load_pem_private_key(
            priv_key_obj.read(),
            password=None,
            backend=default_backend()
        )

        raw_data = file_obj.read()

        key_len = int.from_bytes(raw_data[:4], 'big')

        encrypted_session_key = raw_data[4: 4 + key_len]
        iv = raw_data[4 + key_len: 4 + key_len + 16]
        encrypted_content = raw_data[4 + key_len + 16:]

        session_key = private_key.decrypt(
            encrypted_session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        cipher_aes = Cipher(algorithms.AES(session_key), modes.CFB(iv), backend=default_backend())
        decryptor = cipher_aes.decryptor()
        decrypted_data = decryptor.update(encrypted_content) + decryptor.finalize()

        orig_name = file_obj.name.replace(".enc", "")
        if orig_name == file_obj.name:
            orig_name = "decrypted_" + orig_name

        response = HttpResponse(decrypted_data, content_type='application/octet-stream')
        response['Content-Disposition'] = f'attachment; filename="{orig_name}"'
        return response

    except Exception as e:
        return JsonResponse({'error': f"Помилка дешифрування: {str(e)}"}, status=500)