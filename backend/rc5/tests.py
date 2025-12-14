from django.test import TestCase
from .views import RC5, pkcs7_pad, pkcs7_unpad, derive_key_from_password
import struct


class RC5LogicTests(TestCase):

    def setUp(self):
        self.key = b"secret_key_12345"  # 16 байт
        self.cipher = RC5(w=64, r=20, key=self.key)

    def test_pkcs7_padding(self):
        block_size = 8
        data = b"12345"  # 5 байт
        padded = pkcs7_pad(data, block_size)

        expected = b"12345\x03\x03\x03"
        self.assertEqual(padded, expected)
        self.assertEqual(len(padded) % block_size, 0)

    def test_pkcs7_padding_full_block(self):
        # Якщо блок повний, має додатись цілий блок паддінгу.
        block_size = 4
        data = b"1234"
        padded = pkcs7_pad(data, block_size)
        expected = b"1234\x04\x04\x04\x04"
        self.assertEqual(padded, expected)

    def test_pkcs7_unpadding_error(self):
        # Перевірка помилки при неправильному паддінгу.
        bad_data = b"12345\x02\x03"
        with self.assertRaises(ValueError):
            pkcs7_unpad(bad_data)

    def test_encrypt_decrypt_block(self):
        # Перевірка симетричності шифрування одного блоку (64+64 біт = 16 байт).
        plaintext = b"A" * 16  # 16 байт
        encrypted = self.cipher.encrypt_block(plaintext)

        self.assertNotEqual(plaintext, encrypted, "Шифротекст не повинен збігатися з відкритим текстом")

        decrypted = self.cipher.decrypt_block(encrypted)
        self.assertEqual(plaintext, decrypted, "Дешифрований текст має збігатися з оригіналом")

    def test_rotations(self):
        # Перевірка бітових зсувів (внутрішня логіка RC5).
        val = 1
        rot = 1
        res = self.cipher._rotl(val, rot)
        self.assertEqual(res, 2)

    def test_derive_key(self):
        #Перевірка генерації ключа з пароля (MD5).
        password = "my_password"
        key = derive_key_from_password(password)
        self.assertEqual(len(key), 16)


from django.test import RequestFactory
from django.core.files.uploadedfile import SimpleUploadedFile
from .views import api_rc5, api_rc5_file
import json


class RC5ViewTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def test_api_rc5_text_encrypt_decrypt(self):
        # Тест API шифрування та дешифрування тексту.
        password = "secret_pass_key"
        text = "Hello RC5"

        payload_enc = {'text': text, 'mode': 'encrypt', 'password': password}
        req_enc = self.factory.post(
            '/rc5/api',
            data=json.dumps(payload_enc),
            content_type='application/json'
        )
        resp_enc = api_rc5(req_enc)
        self.assertEqual(resp_enc.status_code, 200)
        data_enc = json.loads(resp_enc.content)
        encrypted_hex = data_enc['encrypted_hex']

        payload_dec = {'text': encrypted_hex, 'mode': 'decrypt', 'password': password}
        req_dec = self.factory.post(
            '/rc5/api',
            data=json.dumps(payload_dec),
            content_type='application/json'
        )
        resp_dec = api_rc5(req_dec)
        self.assertEqual(resp_dec.status_code, 200)
        data_dec = json.loads(resp_dec.content)

        self.assertEqual(data_dec['decrypted_text'], text)

    def test_api_rc5_file_flow(self):
        #Тест API для файлів (шифрування).
        file_content = b"Secret file data"
        test_file = SimpleUploadedFile("secret.txt", file_content)

        data = {'mode': 'encrypt', 'password': 'pass', 'file': test_file}
        request = self.factory.post('/rc5/api/file', data)

        response = api_rc5_file(request)
        self.assertEqual(response.status_code, 200)
        content = json.loads(response.content)
        self.assertTrue(content['ok'])
        self.assertIn('download_url', content)