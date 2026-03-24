import os
import time
import requests


class UrlscanClient:
    """urlscan.io API 클라이언트"""

    SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
    RESULT_URL = "https://urlscan.io/api/v1/result/{uuid}/"

    def scan_and_get_result(self, url: str) -> dict:
        """URL을 스캔하고 결과를 반환"""
        api_key = os.environ.get("URLSCAN_API_KEY")
        if not api_key:
            raise ValueError("URLSCAN_API_KEY 환경변수가 설정되지 않았습니다.")

        headers = {"API-Key": api_key, "Content-Type": "application/json"}

        # 1. 스캔 제출
        resp = requests.post(
            self.SUBMIT_URL,
            headers=headers,
            json={"url": url, "visibility": "public"},
            timeout=15,
        )
        resp.raise_for_status()
        uuid = resp.json().get("uuid")
        if not uuid:
            raise ValueError("스캔 UUID를 받지 못했습니다.")

        # 2. 결과 대기 (최대 60초)
        result_url = self.RESULT_URL.format(uuid=uuid)
        for _ in range(12):
            time.sleep(5)
            try:
                r = requests.get(result_url, timeout=10)
                if r.status_code == 200:
                    return r.json()
            except Exception:
                continue

        raise TimeoutError(f"스캔 결과 대기 시간 초과 (UUID: {uuid})")
