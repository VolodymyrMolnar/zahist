from django.test import TestCase
from .views import lcg_sequence, gcd_euclid, cesaro_pi_estimate, find_period
import math


class GeneratorLogicTests(TestCase):

    def test_lcg_sequence_basic(self):
        # Перевірка простої послідовності з малими числами.
        m, a, c, x0, n = 10, 1, 1, 0, 5
        result = lcg_sequence(m, a, c, x0, n)
        self.assertEqual(result, [0, 1, 2, 3, 4])

    def test_gcd_euclid(self):
        # Перевірка алгоритму Евкліда.
        self.assertEqual(gcd_euclid(12, 8), 4)
        self.assertEqual(gcd_euclid(17, 13), 1)
        self.assertEqual(gcd_euclid(54, 24), 6)
        self.assertEqual(gcd_euclid(100, 0), 100)

    def test_cesaro_pi_estimate(self):
        # Перевірка логіки оцінки числа Пі.

        seq = [2, 3, 5, 7]
        pairs, coprime, pi_est = cesaro_pi_estimate(seq)

        self.assertEqual(pairs, 2)
        self.assertEqual(coprime, 2)
        self.assertAlmostEqual(pi_est, math.sqrt(6.0), places=4)

    def test_find_period(self):
        # Перевірка знаходження періоду.
        m, a, c, x0 = 5, 1, 1, 0
        result = find_period(m, a, c, x0, max_checks=100)

        self.assertEqual(result['period'], 5)
        self.assertEqual(result['value'], 0)


from django.test import RequestFactory
from .views import api_generate
import json


class GeneratorViewTests(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    def test_api_generate_view(self):
        # Тестуємо HTTP-запит до генератора.
        payload = {'n': 50, 'm': 1000, 'a': 10, 'c': 5, 'x0': 1}

        request = self.factory.post(
            '/generator/api/generate',
            data=json.dumps(payload),
            content_type='application/json'
        )

        response = api_generate(request)

        self.assertEqual(response.status_code, 200)

        content = json.loads(response.content)
        self.assertEqual(content['n_generated'], 50)
        self.assertIn('cesaro', content)


