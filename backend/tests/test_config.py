import os
import unittest
from unittest.mock import patch

from app.config import get_frontend_origins, get_trusted_origins


FRONTEND_ORIGIN = "https://trace-mind-ai-eight.vercel.app"
RENDER_ORIGIN = "https://tracemindai-gd46.onrender.com"


class TrustedOriginConfigurationTests(unittest.TestCase):
    def test_render_origin_is_trusted_without_expanding_cors_origins(self):
        with patch.dict(
            os.environ,
            {
                "TRACEMIND_ENVIRONMENT": "production",
                "FRONTEND_ORIGINS": FRONTEND_ORIGIN,
                "RENDER_EXTERNAL_URL": RENDER_ORIGIN,
            },
        ):
            self.assertEqual(get_frontend_origins(), (FRONTEND_ORIGIN,))
            self.assertEqual(
                get_trusted_origins(),
                (FRONTEND_ORIGIN, RENDER_ORIGIN),
            )

    def test_render_origin_must_be_https_and_origin_only(self):
        for value in (
            "http://tracemindai-gd46.onrender.com",
            f"{RENDER_ORIGIN}/swagger",
        ):
            with self.subTest(value=value), patch.dict(
                os.environ,
                {
                    "TRACEMIND_ENVIRONMENT": "production",
                    "FRONTEND_ORIGINS": FRONTEND_ORIGIN,
                    "RENDER_EXTERNAL_URL": value,
                },
            ):
                with self.assertRaises(ValueError):
                    get_trusted_origins()


if __name__ == "__main__":
    unittest.main()
