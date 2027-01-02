import unittest

from risk_scoring import evaluate_transaction


class TestFraudDetection(unittest.TestCase):

    def check(self, expected, amount, **kwargs):
        decision, score = evaluate_transaction(amount, **kwargs)
        self.assertEqual(decision, expected)
        self.assertTrue(0 <= score <= 100, f"score out of range: {score}")
        return score

    def test_tc01_normal_transaction(self):
        self.check("approved", 50)

    def test_tc02_extremely_large_amount(self):
        self.check("flagged", 1_000_000)

    def test_tc03_many_transactions_in_short_period(self):
        self.check("flagged", 50, recent_count=20)

    def test_tc04_repeated_failed_logins(self):
        self.check("flagged", 50, failed_logins=10)

    def test_tc05_locked_account(self):
        self.check("blocked", 50, account_status="locked")

    def test_tc06_closed_account(self):
        self.check("blocked", 50, account_status="closed")

    def test_tc07_invalid_amounts(self):
        for amount in (0, -10, "100", None, True, float("nan"), float("inf")):
            with self.subTest(amount=amount):
                with self.assertRaises(ValueError):
                    evaluate_transaction(amount)

    def test_tc08_large_amount_scores_higher(self):
        normal = self.check("approved", 50)
        large = self.check("flagged", 1_000_000)
        self.assertGreater(large, normal)


if __name__ == "__main__":
    unittest.main()
