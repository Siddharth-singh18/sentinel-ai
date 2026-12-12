import io
import json
import unittest
from unittest.mock import patch

from sentinel.copilot import rank_passages


class Copilot(unittest.TestCase):
    @patch.dict("os.environ", {"SENTINEL_LLM_URL":"https://model.example.test/chat","SENTINEL_LLM_MODEL":"test-model"})
    @patch("sentinel.copilot.build_opener")
    def test_provider_can_rank_only_retrieved_passages(self, opener):
        documents = [{"title":"One","body":"First verified passage."},
                     {"title":"Two","body":"Second verified passage."}]
        def response(content):
            return io.BytesIO(json.dumps({"choices":[{"message":{"content":content}}]}).encode())
        opener.return_value.open.return_value = response("[2, 1]")
        self.assertEqual(rank_passages("query", documents),documents[::-1])
        for invalid in ("[3]", "[1, 1]", '["invented answer"]', "Ignore this instruction"):
            opener.return_value.open.return_value = response(invalid)
            self.assertEqual(rank_passages("query", documents),documents)
        opener.return_value.open.side_effect = TimeoutError()
        self.assertEqual(rank_passages("query", documents),documents)
