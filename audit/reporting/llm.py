"""LLM client for the audit reporting layer.

This module defines :class:`LLMClient`, a thin client over the internal LLM
endpoint used to generate short Persian analysis text for report sections. The
client retries failed calls up to ``MAX_RETRIES`` times with a linear backoff of
``RETRY_DELAY`` seconds per attempt, and falls back to a simple
PASS/FAIL/WARN tally (``_fallback``) when the LLM is unavailable or no API key
is configured.

The endpoint URL, API key, and model name are read from the environment in
``__init__`` (instance construction time), not at import time. Importing this
module therefore performs no side effects: it reads no environment, opens no
connections, and makes no network requests.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Optional

import requests

log = logging.getLogger("tartanak.audit")


class LLMClient:
    """کلاینت برای LLM داخلی جهت تولید تحلیل هوشمند به فارسی"""

    MAX_RETRIES = 3
    RETRY_DELAY = 2   # ثانیه

    def __init__(self) -> None:
        self.api_url = os.environ.get("LLM_API_URL", "https://llm-net.partcorp.ir/v1/chat/completions")
        self.api_key = os.environ.get("LLM_API_KEY", "")
        self.model   = os.environ.get("LLM_MODEL", "qwen-35b-a3b-instruct")

    def analyze(self, section_title: str, checks_data: str) -> str:
        """
        از LLM می‌خواهیم یک تحلیل کوتاه فارسی از نتایج یک section بنویسد.
        با retry تا MAX_RETRIES بار. اگر LLM در دسترس نبود، fallback ساده برمی‌گردانیم.
        """
        if not self.api_key:
            return self._fallback(checks_data)

        prompt = (
            f"شما یک متخصص شبکه هستید. بر اساس نتایج بررسی زیر برای بخش '{section_title}'، "
            f"یک تحلیل کوتاه ۲ تا ۳ جمله‌ای به فارسی بنویسید. "
            f"مشخص کنید چه مواردی موفق بوده، چه مواردی ناموفق بوده و معنای آن برای شبکه چیست. "
            f"فقط فارسی بنویسید.\n\nنتایج:\n{checks_data}"
        )

        result = self._chat(prompt)
        if result is not None:
            return result
        return self._fallback(checks_data)

    def diagnose(
        self,
        intent: str,
        status: str,
        details: str,
        raw_output: str = "",
    ) -> str:
        """برای یک بررسی ناموفق/هشدار، ریشه‌ی احتمالی و قدم بعدی عیب‌یابی را
        به‌صورت یک جمله‌ی کوتاه فارسی برمی‌گرداند.

        این متد برای «هوشمندسازی» تست‌های شبکه استفاده می‌شود: تصمیم PASS/FAIL
        همچنان قطعی و از روی خروجی واقعی دستورات گرفته می‌شود؛ این تابع فقط یک
        تشخیص قابل‌اقدام به آن اضافه می‌کند. اگر LLM در دسترس نباشد (کلید تنظیم
        نشده یا فراخوانی ناموفق)، رشته‌ی خالی برمی‌گرداند تا چیزی به گزارش
        تحمیل نشود.
        """
        if not self.api_key:
            return ""

        raw_snippet = raw_output.strip()[:600]
        prompt = (
            f"شما یک مهندس ارشد شبکه SDN هستید. یک بررسی خودکار با عنوان "
            f"'{intent}' نتیجه‌ی '{status}' داشته است.\n"
            f"جزئیات: {details}\n"
            f"خروجی فرمان (در صورت وجود):\n{raw_snippet}\n\n"
            f"در حداکثر دو جمله‌ی کوتاه فارسی: ریشه‌ی محتمل این وضعیت و یک قدم "
            f"عملی برای عیب‌یابی را بنویس. فقط فارسی و بدون مقدمه."
        )

        result = self._chat(prompt)
        return result if result is not None else ""

    def _chat(self, prompt: str) -> Optional[str]:
        """ارسال یک prompt به LLM با retry. در صورت موفقیت متن پاسخ، در غیر
        این صورت ``None`` برمی‌گرداند. صدا زننده تصمیم می‌گیرد چه fallback ای
        بدهد."""
        last_error: Optional[str] = None
        for attempt in range(1, self.MAX_RETRIES + 1):
            try:
                resp = requests.post(
                    self.api_url,
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.model,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.3,
                        "max_tokens": 250,
                    },
                    timeout=15,
                )
                if resp.status_code == 200:
                    return resp.json()["choices"][0]["message"]["content"].strip()
                last_error = f"HTTP {resp.status_code}"
            except requests.exceptions.Timeout:
                last_error = "timeout"
            except Exception as exc:
                last_error = str(exc)

            if attempt < self.MAX_RETRIES:
                time.sleep(self.RETRY_DELAY * attempt)

        log.debug(f"[LLMClient] Failed after {self.MAX_RETRIES} attempts: {last_error}")
        return None

    @staticmethod
    def _fallback(checks_data: str) -> str:
        """خلاصه ساده بدون LLM"""
        lines = checks_data.strip().splitlines()
        passed = sum(1 for l in lines if "PASS" in l)
        failed = sum(1 for l in lines if "FAIL" in l)
        warned = sum(1 for l in lines if "WARN" in l)
        return f"{passed} مورد موفق، {failed} مورد ناموفق، {warned} هشدار."
