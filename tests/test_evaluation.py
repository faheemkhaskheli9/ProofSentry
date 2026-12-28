"""Floors that keep a rule change from quietly making results worse. They are not accuracy targets."""
import unittest

from evaluation.run import metrics, score


class EvaluationFloors(unittest.TestCase):
    def test_no_genuine_example_is_rated_high(self):
        hits, total = metrics(score())["benign rated high"]
        self.assertGreater(total, 0)
        self.assertEqual(hits, 0)

    def test_flagged_harmful_examples_do_not_drop(self):
        for split, floor in (("dev", 23), ("holdout", 29)):
            with self.subTest(split=split):
                hits, _ = metrics(r for r in score() if r.split == split)["harmful flagged (high or elevated)"]
                self.assertGreaterEqual(hits, floor)


if __name__ == "__main__":
    unittest.main()
