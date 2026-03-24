import os
import json
from flask import Flask, request, render_template, jsonify
from dotenv import load_dotenv
from analyzer import PhishingAnalyzer
from domain_monitor import DomainMonitor
from urlscan_client import UrlscanClient
import history

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB

analyzer = PhishingAnalyzer()
domain_monitor = DomainMonitor()
urlscan_client = UrlscanClient()


@app.route("/")
def index():
    return render_template("compare.html")


@app.route("/domains")
def domains():
    return render_template("domains.html")


@app.route("/history")
def history_page():
    return render_template("history.html")


# ── 비교 분석 ──

@app.route("/api/analyze", methods=["POST"])
def analyze():
    file_a = request.files.get("file_a")
    file_b = request.files.get("file_b")

    if not file_a or not file_b:
        return jsonify({"error": "2개의 JSON 파일을 모두 업로드해주세요."}), 400

    try:
        data_a = json.load(file_a)
        data_b = json.load(file_b)
    except json.JSONDecodeError:
        return jsonify({"error": "유효한 JSON 파일이 아닙니다."}), 400

    try:
        result = analyzer.compare(data_a, data_b)

        # 결과 저장
        domain_a = result.get("rule_based", {}).get("domain", {}).get("a", "?")
        domain_b = result.get("rule_based", {}).get("domain", {}).get("b", "?")
        title = f"{domain_a} vs {domain_b}"
        record_id = history.save("compare", title, result)
        result["record_id"] = record_id

        return jsonify(result)
    except Exception as e:
        return jsonify({"error": f"분석 중 오류가 발생했습니다: {str(e)}"}), 500


@app.route("/api/analyze-url", methods=["POST"])
def analyze_url():
    data = request.get_json()
    url_a = (data or {}).get("url_a", "").strip()
    url_b = (data or {}).get("url_b", "").strip()

    if not url_a or not url_b:
        return jsonify({"error": "2개의 URL을 모두 입력해주세요."}), 400

    try:
        # 두 URL을 urlscan.io로 스캔
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as executor:
            future_a = executor.submit(urlscan_client.scan_and_get_result, url_a)
            future_b = executor.submit(urlscan_client.scan_and_get_result, url_b)
            data_a = future_a.result()
            data_b = future_b.result()

        result = analyzer.compare(data_a, data_b)

        # 결과 저장
        domain_a = result.get("rule_based", {}).get("domain", {}).get("a", "?")
        domain_b = result.get("rule_based", {}).get("domain", {}).get("b", "?")
        title = f"{domain_a} vs {domain_b}"
        record_id = history.save("compare", title, result)
        result["record_id"] = record_id

        return jsonify(result)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except TimeoutError as e:
        return jsonify({"error": str(e)}), 504
    except Exception as e:
        return jsonify({"error": f"분석 중 오류: {str(e)}"}), 500


# ── 도메인 모니터링 ──

@app.route("/api/domains", methods=["POST"])
def search_domains():
    data = request.get_json()
    keyword = (data or {}).get("keyword", "").strip()

    if not keyword:
        return jsonify({"error": "검색할 키워드를 입력해주세요."}), 400

    result = domain_monitor.search(keyword)
    if "error" in result:
        return jsonify(result), 400

    # 결과 저장
    title = f"'{keyword}' 도메인 조회 ({result.get('total_count', 0)}건)"
    record_id = history.save("domains", title, result)
    result["record_id"] = record_id

    return jsonify(result)


@app.route("/api/quota")
def get_quota():
    result = domain_monitor.get_quota()
    return jsonify(result)


# ── 이력 관리 ──

@app.route("/api/history/<category>")
def list_history(category):
    if category not in ("compare", "domains"):
        return jsonify({"error": "잘못된 카테고리"}), 400
    records = history.list_records(category)
    return jsonify({"records": records})


@app.route("/api/history/<category>/<record_id>")
def get_history(category, record_id):
    record = history.get_record(category, record_id)
    if not record:
        return jsonify({"error": "결과를 찾을 수 없습니다."}), 404
    return jsonify(record)


@app.route("/api/history/<category>/<record_id>", methods=["DELETE"])
def delete_history(category, record_id):
    if history.delete_record(category, record_id):
        return jsonify({"ok": True})
    return jsonify({"error": "결과를 찾을 수 없습니다."}), 404


if __name__ == "__main__":
    extra_files = [os.path.join(os.path.dirname(__file__), ".env")]
    app.run(debug=True, host="0.0.0.0", port=5000, extra_files=extra_files)
