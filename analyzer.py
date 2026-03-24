import os
import json
from pathlib import Path
from urllib.parse import urlparse
import yaml
from google import genai

BASE_DIR = Path(__file__).parent


class PhishingAnalyzer:
    """urlscan.io 메타데이터 2개를 비교 분석하는 클래스"""

    def compare(self, data_a: dict, data_b: dict) -> dict:
        rule_based = self._rule_based_compare(data_a, data_b)
        ai_analysis = self._gemini_analyze(data_a, data_b, rule_based)
        return {
            "rule_based": rule_based,
            "ai_analysis": ai_analysis,
        }

    def _extract_meta(self, data: dict) -> dict:
        """urlscan 결과에서 주요 메타데이터 추출"""
        page = data.get("page", {})
        lists = data.get("lists", {})
        meta = data.get("meta", {})
        stats = data.get("stats", {})
        verdicts = data.get("verdicts", {})

        # 도메인/URL 정보
        url = page.get("url", "")
        parsed = urlparse(url) if url else None
        domain = page.get("domain", "")
        ip = page.get("ip", "")
        server = page.get("server", "")
        title = page.get("title", "")
        asn = page.get("asn", "")
        asnname = page.get("asnname", "")
        country = page.get("country", "")

        # 기술 스택 / 리소스
        technologies = [t.get("app", "") for t in (meta.get("processors", {}).get("wappa", {}).get("data", []))]
        certificates = lists.get("certificates", [])
        ips = lists.get("ips", [])
        domains = lists.get("domains", [])
        urls = lists.get("urls", [])
        hashes = lists.get("hashes", [])
        links = lists.get("linkDomains", [])
        servers = lists.get("servers", [])
        console_msgs = lists.get("consoleMessages", [])

        # 통계
        resource_stats = stats.get("resourceStats", [])
        protocol_stats = stats.get("protocolStats", [])

        return {
            "url": url,
            "domain": domain,
            "path": parsed.path if parsed else "",
            "ip": ip,
            "server": server,
            "title": title,
            "asn": asn,
            "asnname": asnname,
            "country": country,
            "technologies": technologies,
            "certificates": certificates,
            "ips": ips,
            "domains": domains,
            "urls": urls,
            "hashes": hashes,
            "link_domains": links,
            "servers": servers,
            "console_messages": console_msgs,
            "resource_stats": resource_stats,
            "protocol_stats": protocol_stats,
        }

    def _rule_based_compare(self, data_a: dict, data_b: dict) -> dict:
        """규칙 기반 유사점 비교"""
        meta_a = self._extract_meta(data_a)
        meta_b = self._extract_meta(data_b)

        results = {}

        # 1. 도메인/URL 패턴
        results["domain"] = {
            "a": meta_a["domain"],
            "b": meta_b["domain"],
            "same": meta_a["domain"] == meta_b["domain"],
        }
        results["url_path_similarity"] = {
            "a": meta_a["path"],
            "b": meta_b["path"],
            "same": meta_a["path"] == meta_b["path"],
        }

        # 2. 인프라 비교
        results["ip"] = {
            "a": meta_a["ip"],
            "b": meta_b["ip"],
            "same": meta_a["ip"] == meta_b["ip"],
        }
        results["asn"] = {
            "a": f"{meta_a['asn']} ({meta_a['asnname']})",
            "b": f"{meta_b['asn']} ({meta_b['asnname']})",
            "same": meta_a["asn"] == meta_b["asn"] and meta_a["asn"] != "",
        }
        results["server"] = {
            "a": meta_a["server"],
            "b": meta_b["server"],
            "same": meta_a["server"] == meta_b["server"] and meta_a["server"] != "",
        }
        results["country"] = {
            "a": meta_a["country"],
            "b": meta_b["country"],
            "same": meta_a["country"] == meta_b["country"],
        }

        # 3. 페이지 구조
        results["title"] = {
            "a": meta_a["title"],
            "b": meta_b["title"],
            "same": meta_a["title"] == meta_b["title"] and meta_a["title"] != "",
        }

        # 4. 공유 리소스
        shared_ips = set(meta_a["ips"]) & set(meta_b["ips"])
        results["shared_ips"] = {
            "values": list(shared_ips),
            "count": len(shared_ips),
        }

        shared_domains = set(meta_a["domains"]) & set(meta_b["domains"])
        results["shared_domains"] = {
            "values": list(shared_domains),
            "count": len(shared_domains),
        }

        shared_links = set(meta_a["link_domains"]) & set(meta_b["link_domains"])
        results["shared_link_domains"] = {
            "values": list(shared_links),
            "count": len(shared_links),
        }

        shared_hashes = set(meta_a["hashes"]) & set(meta_b["hashes"])
        results["shared_resource_hashes"] = {
            "values": list(shared_hashes),
            "count": len(shared_hashes),
        }

        # 5. 기술 스택
        tech_a = set(meta_a["technologies"])
        tech_b = set(meta_b["technologies"])
        shared_tech = tech_a & tech_b
        results["technologies"] = {
            "a": list(tech_a),
            "b": list(tech_b),
            "shared": list(shared_tech),
            "count_shared": len(shared_tech),
        }

        # 6. 인증서 비교
        certs_a = meta_a["certificates"]
        certs_b = meta_b["certificates"]

        cert_issuers_a = {c.get("issuer", "") for c in certs_a}
        cert_issuers_b = {c.get("issuer", "") for c in certs_b}
        shared_issuers = cert_issuers_a & cert_issuers_b

        cert_subjects_a = {c.get("subjectName", "") for c in certs_a}
        cert_subjects_b = {c.get("subjectName", "") for c in certs_b}
        shared_subjects = cert_subjects_a & cert_subjects_b

        # 무료 인증서 발급자 (Let's Encrypt 계열 등)
        free_issuers = {"R3", "R10", "R11", "R13", "E1", "E5", "E6", "E7",
                        "WE1", "WR3", "ZeroSSL", "Buypass"}

        def _cert_detail(cert):
            from datetime import datetime
            vf = cert.get("validFrom", 0)
            vt = cert.get("validTo", 0)
            valid_from = datetime.utcfromtimestamp(vf).strftime("%Y-%m-%d") if vf else "-"
            valid_to = datetime.utcfromtimestamp(vt).strftime("%Y-%m-%d") if vt else "-"
            validity_days = (vt - vf) // 86400 if vf and vt else 0
            issuer = cert.get("issuer", "-")
            return {
                "subject": cert.get("subjectName", "-"),
                "issuer": issuer,
                "valid_from": valid_from,
                "valid_to": valid_to,
                "validity_days": validity_days,
                "is_free": issuer in free_issuers,
            }

        details_a = [_cert_detail(c) for c in certs_a]
        details_b = [_cert_detail(c) for c in certs_b]

        # 유사도 판단 요소
        both_free = any(d["is_free"] for d in details_a) and any(d["is_free"] for d in details_b)
        validity_a = {d["validity_days"] for d in details_a if d["validity_days"] > 0}
        validity_b = {d["validity_days"] for d in details_b if d["validity_days"] > 0}
        same_validity = bool(validity_a & validity_b)

        results["certificates"] = {
            "shared_issuers": list(shared_issuers),
            "shared_subjects": list(shared_subjects),
            "a": details_a,
            "b": details_b,
            "both_use_free_cert": both_free,
            "same_validity_period": same_validity,
            "shared_validity_days": list(validity_a & validity_b),
        }

        # 7. 서버 소프트웨어
        shared_servers = set(meta_a["servers"]) & set(meta_b["servers"])
        results["shared_servers"] = {
            "values": list(shared_servers),
            "count": len(shared_servers),
        }

        # 유사도 점수 계산
        score = 0
        total = 0
        for key in ["domain", "ip", "asn", "server", "country", "title", "url_path_similarity"]:
            total += 1
            if results[key].get("same"):
                score += 1
        if shared_hashes:
            score += min(len(shared_hashes) / 5, 1)
            total += 1
        if shared_tech:
            score += min(len(shared_tech) / 3, 1)
            total += 1
        if shared_domains:
            score += min(len(shared_domains) / 3, 1)
            total += 1

        results["similarity_score"] = round((score / max(total, 1)) * 100, 1)

        return results

    def _load_prompt_config(self) -> dict:
        """prompt_config.yaml에서 프롬프트 설정 로드"""
        config_path = BASE_DIR / "prompt_config.yaml"
        with open(config_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)

    # 쿼터가 남아있을 가능성이 높은 순서대로 시도할 모델 목록
    FALLBACK_MODELS = [
        "gemini-3.0-flash",
        "gemini-2.5-flash",
        "gemini-3.1-flash-lite",
        "gemini-2.5-flash-lite",
    ]

    def _find_available_model(self, client) -> tuple[str | None, str | None]:
        """쿼터가 남아있는 모델을 탐색. (model_name, error_msg) 반환"""
        errors = []
        for model in self.FALLBACK_MODELS:
            try:
                response = client.models.generate_content(
                    model=model,
                    contents="ping",
                )
                # 응답이 오면 쿼터 사용 가능
                return model, None
            except Exception as e:
                err_str = str(e)
                if "429" in err_str or "RESOURCE_EXHAUSTED" in err_str:
                    errors.append(f"  - {model}: 쿼터 소진")
                    continue
                elif "404" in err_str or "NOT_FOUND" in err_str:
                    errors.append(f"  - {model}: 모델 없음")
                    continue
                else:
                    # 쿼터 외 오류는 모델 자체는 사용 가능할 수 있으므로 반환
                    return model, None

        error_detail = "\n".join(errors)
        return None, f"사용 가능한 Gemini 모델이 없습니다. 모든 모델의 쿼터가 소진되었습니다.\n\n{error_detail}\n\n잠시 후 다시 시도해주세요."

    def _gemini_analyze(self, data_a: dict, data_b: dict, rule_based: dict) -> str:
        """Gemini API를 이용한 심층 분석"""
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            return "GEMINI_API_KEY 환경변수가 설정되지 않았습니다. .env 파일에 키를 설정해주세요."

        client = genai.Client(api_key=api_key)

        # 쿼터가 남은 모델 탐색
        model_name, error_msg = self._find_available_model(client)
        if not model_name:
            return error_msg or "사용 가능한 모델이 없습니다."

        meta_a = self._extract_meta(data_a)
        meta_b = self._extract_meta(data_b)

        # 전송할 데이터 크기 제한 (토큰 절약)
        summary_a = self._summarize_for_ai(meta_a)
        summary_b = self._summarize_for_ai(meta_b)

        # 프롬프트 설정 파일 로드
        config = self._load_prompt_config()

        sections = "\n".join(
            f"{i+1}. **{s['title']}**: {s['description']}"
            for i, s in enumerate(config["analysis_sections"])
        )

        prompt = f"""{config['system_role']}

## 사이트 A 메타데이터
{json.dumps(summary_a, ensure_ascii=False, indent=2)}

## 사이트 B 메타데이터
{json.dumps(summary_b, ensure_ascii=False, indent=2)}

## 규칙 기반 비교 결과 (참고)
유사도 점수: {rule_based['similarity_score']}%
공유 IP: {rule_based['shared_ips']['count']}개
공유 도메인: {rule_based['shared_domains']['count']}개
공유 리소스 해시: {rule_based['shared_resource_hashes']['count']}개
공유 기술: {rule_based['technologies']['count_shared']}개

## 분석 요청
다음 관점에서 두 피싱 사이트의 유사점과 관계를 상세히 분석해주세요:

{sections}

{config['output_format']}"""

        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
            )
            return f"*[사용 모델: {model_name}]*\n\n{response.text}"
        except Exception as e:
            return f"Gemini API 호출 중 오류 ({model_name}): {str(e)}"

    def _summarize_for_ai(self, meta: dict) -> dict:
        """AI 전송용으로 데이터 요약 (토큰 절약)"""
        return {
            "url": meta["url"],
            "domain": meta["domain"],
            "path": meta["path"],
            "ip": meta["ip"],
            "server": meta["server"],
            "title": meta["title"],
            "asn": meta["asn"],
            "asnname": meta["asnname"],
            "country": meta["country"],
            "technologies": meta["technologies"][:20],
            "ips": meta["ips"][:10],
            "domains": meta["domains"][:20],
            "link_domains": meta["link_domains"][:20],
            "hashes": meta["hashes"][:10],
            "servers": meta["servers"][:10],
            "certificate_issuers": [c.get("issuer", "") for c in meta["certificates"][:5]],
            "certificate_subjects": [c.get("subjectName", "") for c in meta["certificates"][:5]],
        }
