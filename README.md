# PhishGuard - 피싱 사이트 분석 플랫폼

피싱 사이트 비교 분석 및 도메인 모니터링을 위한 웹 기반 플랫폼.

## 주요 기능

### 1. 피싱 사이트 비교 분석 (`/`)
- urlscan.io에서 다운로드한 2개의 피싱 사이트 메타데이터(JSON)를 업로드하여 유사점 비교 분석
- **파일 업로드 모드**: JSON 파일 직접 업로드 (드래그 앤 드롭 지원, 파일 확장자 제한 없음)
- **URL 입력 모드**: 2개의 URL을 입력하면 urlscan.io API로 스캔 후 자동 비교
- **규칙 기반 비교**: 도메인, IP, ASN, 서버, 국가, 페이지 제목, URL 경로, 공유 리소스 해시, 기술 스택, 인증서 등 자동 비교 + 유사도 점수 산출
- **Gemini AI 심층 분석**: 인프라 연관성, 피싱 킷 유사성, 공격자 프로파일링, 타겟 분석, 위험도 평가, 향후 탐지 전략
- AI 프롬프트는 `prompt_config.yaml`에서 별도 관리 (분석 항목 추가/수정 가능)

### 2. 도메인 등록 모니터링 (`/domains`)
- 키워드를 입력하면 최근 N일간 해당 키워드를 포함한 신규 등록 도메인 조회
- **WhoisXML API** (유료): 도메인 목록 검색용 (Reverse WHOIS, 1회 호출만 사용)
- **공개 WHOIS 서버** (무료, python-whois): 각 도메인 상세 정보 조회 (등록일, 만료일, 등록기관, 국가, 네임서버)
- 도메인명에 키워드가 포함된 결과만 필터링 (네임서버 등 무관한 결과 제외)
- 완전한 도메인(예: fsd-i.com) 입력 시 TLD 자동 제거 + Reverse WHOIS에 없으면 직접 WHOIS 조회로 폴백
- 등록일 기준 내림차순 정렬, 조회 기간 내 등록된 도메인만 표시
- WhoisXML API 잔여 쿼터 실시간 표시

### 3. 분석 이력 (`/history`)
- 비교 분석/도메인 모니터링 결과가 `history/` 디렉토리에 JSON으로 자동 저장
- API 재호출 없이 이전 결과 재확인 가능
- 이력 삭제 기능

## 기술 스택

- **Backend**: Python, Flask
- **Frontend**: Vanilla JS, CSS (다크 테마)
- **AI 분석**: Google Gemini API (모델 폴백: gemini-3.0-flash → gemini-2.5-flash → gemini-3.1-flash-lite → gemini-2.5-flash-lite)
- **도메인 검색**: WhoisXML API (Reverse WHOIS)
- **도메인 상세 조회**: python-whois (공개 WHOIS 서버, 무료)
- **URL 스캔**: urlscan.io API
- **가상환경**: Python venv (.venv)

## 프로젝트 구조

```
anal_phishing/
├── .env                    # 환경변수 (API 키, 설정값)
├── .gitignore
├── requirements.txt        # Python 의존성
├── web_app.py              # Flask 웹서버, 라우팅, API 엔드포인트
├── analyzer.py             # 피싱 사이트 비교 분석 엔진 + Gemini AI 호출
├── domain_monitor.py       # 도메인 등록 모니터링 (WhoisXML + python-whois)
├── urlscan_client.py       # urlscan.io API 클라이언트
├── history.py              # 분석 결과 저장/조회/삭제
├── prompt_config.yaml      # Gemini AI 프롬프트 설정 (분석 항목, 출력 형식)
├── static/
│   └── style.css           # 전체 스타일 (다크 테마)
├── templates/
│   ├── base.html           # 공통 레이아웃 + 네비게이션
│   ├── compare.html        # 비교 분석 페이지 (파일 업로드 / URL 입력)
│   ├── domains.html        # 도메인 모니터링 페이지
│   └── history.html        # 분석 이력 페이지
└── history/                # 분석 결과 저장 디렉토리 (자동 생성, gitignore)
```

## 환경변수 (.env)

| 변수명 | 설명 | 필수 |
|--------|------|------|
| `GEMINI_API_KEY` | Google Gemini API 키 | O |
| `WHOISXML_API_KEY` | WhoisXML API 키 | O |
| `URLSCAN_API_KEY` | urlscan.io API 키 (URL 비교 분석용) | O |
| `DOMAIN_DISPLAY_LIMIT` | 도메인 모니터링 표시 개수 (기본: 20) | X |
| `DOMAIN_LOOKUP_DAYS` | 도메인 조회 기간 일수 (기본: 60) | X |

## 설치 및 실행

```bash
# 가상환경 생성 및 활성화
python3 -m venv .venv
source .venv/bin/activate

# 의존성 설치
pip install -r requirements.txt

# .env 파일에 API 키 설정
# GEMINI_API_KEY, WHOISXML_API_KEY, URLSCAN_API_KEY

# 서버 실행
python web_app.py
# http://localhost:5000 접속
```

## API 엔드포인트

| Method | Path | 설명 |
|--------|------|------|
| POST | `/api/analyze` | 파일 업로드 기반 비교 분석 |
| POST | `/api/analyze-url` | URL 입력 기반 비교 분석 (urlscan.io 스캔) |
| POST | `/api/domains` | 도메인 키워드 검색 |
| GET | `/api/quota` | WhoisXML API 잔여 쿼터 조회 |
| GET | `/api/history/<category>` | 이력 목록 조회 (compare/domains) |
| GET | `/api/history/<category>/<id>` | 이력 상세 조회 |
| DELETE | `/api/history/<category>/<id>` | 이력 삭제 |

## 설계 결정 사항

- **Gemini API 쿼터 관리**: 무료 등급 쿼터가 제한적이므로 모델 폴백 방식 적용. ping 테스트는 쿼터를 소진하므로 사전 상태 확인 기능은 제거함.
- **WhoisXML API 쿼터 절약**: 도메인 목록 검색(Reverse WHOIS)에만 유료 API 사용, 개별 도메인 상세 조회는 python-whois(공개 WHOIS 서버, 무료)로 대체.
- **Reverse WHOIS 한계**: WHOIS 전체 필드에서 키워드를 검색하므로 도메인명 필터링을 별도 수행. 완전한 도메인 입력 시 직접 WHOIS 조회로 폴백.
- **서버 자동 재기동**: Flask debug 모드의 extra_files에 .env를 등록하여 환경변수 변경 시 자동 재기동.
- **IPv6 제외**: AI 분석에서 IPv6 관련 내용은 제외 (실제로 잘 사용하지 않는 체계).
- **AI 프롬프트 외부화**: `prompt_config.yaml`로 분리하여 코드 수정 없이 분석 항목 추가/변경 가능.

## 변경 이력

- 2026-03-24: 초기 프로젝트 생성 (비교 분석 기능)
- 2026-03-24: Gemini API 모델 폴백 구현
- 2026-03-24: AI 프롬프트 외부화 (prompt_config.yaml)
- 2026-03-24: 향후 탐지 전략 분석 항목 추가 (인증서 메타정보 기반 탐지 포함)
- 2026-03-24: 플랫폼 확장 (도메인 모니터링, 네비게이션 탭 구조)
- 2026-03-24: 분석 이력 저장/조회 기능
- 2026-03-24: WhoisXML API 쿼터 절약 (상세 조회를 python-whois로 대체)
- 2026-03-24: 도메인명 필터링, 등록일 기간 필터링 개선
- 2026-03-24: 드래그 앤 드롭 파일 업로드
- 2026-03-24: URL 입력 기반 비교 분석 (urlscan.io API 연동)
