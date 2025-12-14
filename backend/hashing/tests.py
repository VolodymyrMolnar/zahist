from django.test import TestCase
from .views import custom_md5

class MD5LogicTests(TestCase):

    def test_rfc1321_test_vectors(self):
        # Перевірка на стандартних тестових векторах RFC 1321.
        test_cases = [
            (b"", "D41D8CD98F00B204E9800998ECF8427E"),
            (b"a", "0CC175B9C0F1B6A831C399E269772661"),
            (b"abc", "900150983CD24FB0D6963F7D28E17F72"),
            (b"message digest", "F96B697D7CB7938D525A2F31AAF161D0"),
            (b"abcdefghijklmnopqrstuvwxyz", "C3FCD3D76192E4007DFB496CCA67E13B"),
            (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
             "D174AB98D277D9F5A5611C2C9F419D9F"),
        ]

        for input_bytes, expected_hex in test_cases:
            with self.subTest(input=input_bytes):
                result = custom_md5(input_bytes)
                self.assertEqual(result, expected_hex)

    def test_long_string(self):
        # Тест на довшому рядку (перевірка обробки декількох блоків).
        text = b"1234567890" * 8
        expected = "57EDF4A22BE3C955AC49DA2E2107B67A"
        self.assertEqual(custom_md5(text), expected)


from django.test import RequestFactory
from django.core.files.uploadedfile import SimpleUploadedFile
from .views import api_md5_text, api_md5_file
import json


class MD5ViewTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def test_api_md5_text(self):
        # Тест API для хешування тексту.
        payload = {'text': 'Hello World'}
        request = self.factory.post(
            '/hashing/api/text',
            data=json.dumps(payload),
            content_type='application/json'
        )
        response = api_md5_text(request)
        self.assertEqual(response.status_code, 200)
        content = json.loads(response.content)
        self.assertTrue(len(content['md5']) == 32)

    def test_api_md5_file(self):
        # Тест API для хешування файлу.
        file_content = b"File content for testing"
        test_file = SimpleUploadedFile("test.txt", file_content, content_type="text/plain")

        request = self.factory.post('/hashing/api/file', {'file': test_file})

        response = api_md5_file(request)
        self.assertEqual(response.status_code, 200)
        content = json.loads(response.content)
        self.assertEqual(content['filename'], 'test.txt')