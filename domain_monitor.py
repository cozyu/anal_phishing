import os
import requests
import whois
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed


class DomainMonitor:
    """WhoisXML API(도메인 검색) + 공개 WHOIS(상세 조회)"""

    REVERSE_WHOIS_URL = "https://reverse-whois.whoisxmlapi.com/api/v2"
    BALANCE_URL = "https://user.whoisxmlapi.com/service/account-balance"

    def get_quota(self) -> dict:
        """WhoisXML API 잔여 크레딧 조회"""
        api_key = os.environ.get("WHOISXML_API_KEY")
        if not api_key:
            return {"error": "WHOISXML_API_KEY 환경변수가 설정되지 않았습니다."}
        try:
            resp = requests.get(self.BALANCE_URL, params={"apiKey": api_key}, timeout=10)
            resp.raise_for_status()
            data = resp.json().get("data", [])
            relevant_ids = {14: "Domain Research Suite"}
            quotas = []
            for item in data:
                pid = item.get("product_id")
                if pid in relevant_ids:
                    quotas.append({
                        "name": relevant_ids[pid],
                        "credits": item.get("credits", 0),
                    })
            return {"quotas": quotas}
        except Exception as e:
            return {"error": f"쿼터 조회 실패: {str(e)}"}

    @staticmethod
    def _extract_keyword(raw: str) -> str:
        """입력에서 TLD를 제거하고 순수 키워드만 추출"""
        # fsd-i.com -> fsd-i, naver -> naver
        raw = raw.strip().lower()
        # 도메인 형태면 TLD 제거
        if "." in raw:
            raw = raw.split(".")[0]
        return raw

    def search(self, keyword: str) -> dict:
        api_key = os.environ.get("WHOISXML_API_KEY")
        if not api_key:
            return {"error": "WHOISXML_API_KEY 환경변수가 설정되지 않았습니다."}

        keyword_clean = self._extract_keyword(keyword)
        lookup_days = int(os.environ.get("DOMAIN_LOOKUP_DAYS", 14))
        since_date = (datetime.now() - timedelta(days=lookup_days)).strftime("%Y-%m-%d")

        try:
            # WhoisXML Reverse WHOIS로 도메인 목록만 가져옴 (1 크레딧)
            payload = {
                "apiKey": api_key,
                "searchType": "current",
                "mode": "purchase",
                "punycode": True,
                "basicSearchTerms": {
                    "include": [keyword_clean],
                },
                "sinceDate": since_date,
            }

            resp = requests.post(self.REVERSE_WHOIS_URL, json=payload, timeout=30)
            resp.raise_for_status()
            data = resp.json()

            all_domains = data.get("domainsList", [])

            # 도메인명에 키워드가 포함된 것만 필터링
            domains = [d for d in all_domains if keyword_clean in d.lower().split(".")[0]]

            # 입력이 완전한 도메인(예: fsd-i.com)인데 목록에 없으면 직접 WHOIS 조회
            if "." in keyword.strip() and keyword.strip().lower() not in [d.lower() for d in domains]:
                direct = self._get_whois_free(keyword.strip().lower())
                if direct.get("created", "-") != "-":
                    domains.insert(0, keyword.strip().lower())

            limit = int(os.environ.get("DOMAIN_DISPLAY_LIMIT", 20))

            # 공개 WHOIS로 상세 조회 (무료)
            fetch_count = min(len(domains), max(limit * 5, 100))
            domain_details = self._get_whois_batch(domains[:fetch_count])

            # 등록일이 조회 기간 내인 것만 필터링
            domain_details = [
                d for d in domain_details
                if d.get("created", "") >= since_date and d.get("created", "") != "-"
            ]

            # 등록일 기준 최신순 정렬
            domain_details.sort(key=lambda d: d.get("created", ""), reverse=True)
            domain_details = domain_details[:limit]

            return {
                "keyword": keyword_clean,
                "since_date": since_date,
                "total_count": len(domain_details),
                "domains": domain_details,
                "showing": len(domain_details),
            }

        except requests.exceptions.HTTPError as e:
            status = e.response.status_code if e.response else "unknown"
            try:
                body = e.response.json().get("messages", e.response.text)
            except Exception:
                body = str(e)
            return {"error": f"WhoisXML API 오류 (HTTP {status}): {body}"}
        except Exception as e:
            return {"error": f"도메인 조회 중 오류: {str(e)}"}

    def _get_whois_batch(self, domain_list: list) -> list:
        """공개 WHOIS 서버로 병렬 조회 (무료)"""
        results = {}
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {
                executor.submit(self._get_whois_free, d): d
                for d in domain_list
            }
            for future in as_completed(futures):
                domain = futures[future]
                results[domain] = future.result()

        return [results[d] for d in domain_list]

    def _get_whois_free(self, domain_name: str) -> dict:
        """공개 WHOIS 서버에서 도메인 정보 조회 (무료)"""
        empty = {
            "domain": domain_name,
            "registrar": "-",
            "created": "-",
            "expires": "-",
            "nameservers": [],
            "country": "-",
            "organization": "-",
        }
        try:
            w = whois.whois(domain_name)
            info = dict(w) if w else {}

            # 등록일 처리
            created = info.get("creation_date")
            if isinstance(created, list):
                created = created[0]
            created_str = created.strftime("%Y-%m-%d") if created else "-"

            # 만료일 처리
            expires = info.get("expiration_date")
            if isinstance(expires, list):
                expires = expires[0]
            expires_str = expires.strftime("%Y-%m-%d") if expires else "-"

            # 네임서버
            ns = info.get("name_servers") or []
            if isinstance(ns, str):
                ns = [ns]
            ns = [n.lower() for n in ns[:4]]

            return {
                "domain": domain_name,
                "registrar": info.get("registrar") or "-",
                "created": created_str,
                "expires": expires_str,
                "nameservers": ns,
                "country": info.get("country") or "-",
                "organization": info.get("org") or "-",
            }
        except Exception:
            return empty
