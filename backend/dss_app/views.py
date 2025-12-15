from django.shortcuts import render
from django.http import JsonResponse, HttpResponse
from django.views.decorators.csrf import csrf_exempt
import io
import zipfile
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend



def generate_dsa_keys():
    private_key = dsa.generate_private_key(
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



def dss_page(request):
    return render(request, 'dss_app/dss.html')


@csrf_exempt
def api_generate_keys(request):
    if request.method != "GET":
        return JsonResponse({'error': 'GET only'}, status=405)

    try:
        priv, pub = generate_dsa_keys()

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, 'w') as zip_file:
            zip_file.writestr('dsa_private.pem', priv)
            zip_file.writestr('dsa_public.pem', pub)

        buffer.seek(0)
        response = HttpResponse(buffer, content_type='application/zip')
        response['Content-Disposition'] = 'attachment; filename="dsa_keys.zip"'
        return response
    except Exception as e:
        return JsonResponse({'error': str(e)}, status=500)


@csrf_exempt
def api_sign_data(request):

    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    try:
        priv_key_file = request.FILES.get('private_key')
        if not priv_key_file:
            return JsonResponse({'error': 'Необхідний приватний ключ'}, status=400)

        private_key = serialization.load_pem_private_key(
            priv_key_file.read(),
            password=None,
            backend=default_backend()
        )

        file_to_sign = request.FILES.get('file')
        text_to_sign = request.POST.get('text')

        data = b""
        filename = "signature.sig"

        if file_to_sign:
            data = file_to_sign.read()
            filename = file_to_sign.name + ".sig"
        elif text_to_sign:
            data = text_to_sign.encode('utf-8')
            filename = "message.txt.sig"
        else:
            return JsonResponse({'error': 'Немає даних для підпису (файл або текст)'}, status=400)

        signature = private_key.sign(
            data,
            hashes.SHA256()
        )

        signature_hex = signature.hex()

        if request.POST.get('download') == 'true':
            response = HttpResponse(signature_hex, content_type='text/plain')
            response['Content-Disposition'] = f'attachment; filename="{filename}"'
            return response

        return JsonResponse({
            'signature_hex': signature_hex,
            'status': 'success'
        })

    except Exception as e:
        return JsonResponse({'error': f"Помилка підписання: {str(e)}"}, status=500)


@csrf_exempt
def api_verify_data(request):

    if request.method != "POST":
        return JsonResponse({'error': 'POST only'}, status=405)

    try:
        pub_key_file = request.FILES.get('public_key')
        if not pub_key_file:
            return JsonResponse({'error': 'Необхідний публічний ключ'}, status=400)

        public_key = serialization.load_pem_public_key(
            pub_key_file.read(),
            backend=default_backend()
        )

        original_file = request.FILES.get('file')
        text_data = request.POST.get('text')

        data = b""
        if original_file:
            data = original_file.read()
        elif text_data:
            data = text_data.encode('utf-8')
        else:
            return JsonResponse({'error': 'Немає оригінальних даних для перевірки'}, status=400)

        sig_file = request.FILES.get('signature_file')
        sig_text = request.POST.get('signature_hex')

        signature_bytes = b""

        if sig_file:
            hex_content = sig_file.read().decode('utf-8').strip()
            try:
                signature_bytes = bytes.fromhex(hex_content)
            except ValueError:
                return JsonResponse({'valid': False, 'message': 'Файл підпису містить некоректний HEX'}, status=200)
        elif sig_text:
            try:
                signature_bytes = bytes.fromhex(sig_text.strip())
            except ValueError:
                return JsonResponse({'valid': False, 'message': 'Некоректний HEX рядка підпису'}, status=200)
        else:
            return JsonResponse({'error': 'Немає підпису для перевірки'}, status=400)

        try:
            public_key.verify(
                signature_bytes,
                data,
                hashes.SHA256()
            )
            return JsonResponse({'valid': True, 'message': 'Підпис ВІРНИЙ. Цілісність підтверджено.'})
        except Exception:
            return JsonResponse({'valid': False, 'message': 'Підпис НЕВІРНИЙ! Дані змінено або ключ не підходить.'})

    except Exception as e:
        return JsonResponse({'error': f"Помилка перевірки: {str(e)}"}, status=500)