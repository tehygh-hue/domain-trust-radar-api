# Domain & Email Trust Posture Audit API

**Track 3 — 해외 마이크로 B2B·개발자용 유료 API (API.market / RapidAPI / Zyla) 11호 실물.**

공식·무인증·무료 공개 소스 3종 — **Google Public DNS-over-HTTPS (`dns.google/resolve`)**, **RDAP (`rdap.org/domain/{domain}`)**, **crt.sh Certificate Transparency** — 을 이용해
**도메인 하나의 이메일 스푸핑 방어(SPF/DMARC/MX/BIMI), DNS 보안(CAA/DNSSEC), 등록 만료·잠금, TLS 인증서 자세**를 한 번에 감사·점수화하는 REST API / MCP 툴이다.

단순 DNS 레코드 덤프가 아니라 **① 결정적 `trust_risk_score`(0~100) + `risk_band`, ② 항목별 타이핑된 판정(`email_auth` / `dns_security` / `registration` / `tls_summary`),
③ `issues[]`(코드·심각도·감점·조치) + 우선순위 `remediation_steps[]`, ④ 20개 도메인 일괄 감사(`/v1/batch-audit`)의 CI/CD 게이트(`ci_should_fail`, `ci_exit_code`, `ci_reasons[]`),
⑤ RDAP·crt.sh 없이 DNS만으로 초고속 스푸핑 방어 점검(`/v1/email-auth-check`)** 을 보안팀·MSP·조달·AI 에이전트가 바로 분기할 수 있는 JSON으로 반환한다.

> Informational only — not a security guarantee, audit opinion or certification. Independent tool, not affiliated with Google, ICANN/rdap.org, crt.sh or any registry.

## 라이브 서비스 · 배포 상태 (2026-12-25)

| 항목 | 값 |
| --- | --- |
| Base URL | https://domain-trust-radar-api.onrender.com |
| 헬스 체크 | https://domain-trust-radar-api.onrender.com/health — HTTP 200 `{"status":"ok", ...}` (2026-12-25 실측) |
| 문서 / OpenAPI | https://domain-trust-radar-api.onrender.com/docs · https://domain-trust-radar-api.onrender.com/openapi.json (저장소 `docs/openapi.json`이 정본 · 2026-12-25 갱신, 다음 Render 배포 후 라이브 `/openapi.json`에 반영) |
| API.market | https://api.market/store/workflowrefugee/domain-trust-radar — **In Review** (2026-12-24 재제출 · 승인 전에는 404) |
| MCP 엔드포인트 | https://prod.api.market/api/mcp/workflowrefugee/domain-trust-radar (API.market 승인 후 활성) |
| 카탈로그(허브) | https://tehygh-hue.github.io/b2b-api-mcp-hub/#domain-trust-radar |

### 빠른 실행 (라이브)

```bash
curl -s "https://domain-trust-radar-api.onrender.com/v1/domain-audit?domain=github.com&as_of=2026-12-23"
```

위 Render URL로 직접 호출하면 인증 헤더 없이 동작한다(2026-12-25 실측). API.market 게이트웨이 경유 시에는 API.market 대시보드가 알려준 인증 헤더를 붙인다.

### 요금제 (API.market, 2026-12-24 기준)

| 플랜 | 가격 | 호출 한도 | 초과 처리 | 대상 |
| --- | --- | --- | --- | --- |
| **Free trial** | $0 | 100 calls / 7일 | HARD — 초과 호출 없음 | 평가용, 엔드포인트 5개 전부 |
| **Pro** | $19 / mo | 1,000 calls / mo | HARD | Weekly domain audits, CI jobs, bots |
| **Ultra** | $49 / mo | 5,000 calls / mo | HARD | Daily agent polling, MSP/multi-domain audits |

RapidAPI 리스팅 초안(`RAPIDAPI_LISTING.md`)의 사다리는 별도다: Free 20/mo · Pro $19/mo 1,000 · Ultra $49/mo 5,000 (아직 미제출).

## 엔드포인트

| Method | Path | operationId (MCP 툴명) | 설명 |
| --- | --- | --- | --- |
| GET | `/health` | `health_check` | 헬스 체크 |
| GET | `/`, `/openapi.json`, `/docs` | `service_index` / — | 서비스 인덱스(+스코어링 모델) / OpenAPI 3.1 스키마 / Swagger UI |
| GET | `/v1/domain-audit` | `domain_trust_audit` | 도메인 1개 전체 신뢰 감사 (DNS + RDAP + TLS) |
| GET | `/v1/batch-audit` | `domain_trust_batch_audit` | 도메인 최대 20개 일괄 감사 → 리스크순 정렬 + CI/CD 게이트 |
| GET | `/v1/email-auth-check` | `domain_email_auth_check` | SPF/DMARC/MX/BIMI 스푸핑 방어 전용 초고속 점검 (DNS만) |

모든 비즈니스 엔드포인트는 **GET + 쿼리 파라미터**(평문 JSON 응답). 모든 응답은 공통 봉투:
`api_version`, `service`, `endpoint`, `request_id`, `generated_at`, `query`, 결과, `evidence`, `disclaimer`.

### `GET /v1/domain-audit` 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `domain` (필수) | — | 감사할 공개 도메인 (`github.com`, `google.com`, `example.com`). 스킴·포트·경로 불가. IDN은 punycode로 변환 |
| `include_tls` | `true` | true면 crt.sh CT 로그 요약 포함. false면 DNS+RDAP만으로 빠르게 |
| `as_of` | 오늘(UTC) | 등록 만료·인증서 만료 D-day 계산 기준일 고정 (`YYYY-MM-DD`) |

응답 핵심 필드: `domain_exists`, `trust_risk_score`, `risk_band`, `score_breakdown`, `email_auth`, `dns_security`, `registration`, `tls_summary`, `issues[]`, `issue_counts`, `remediation_steps[]`, `evidence`.

### `GET /v1/batch-audit` 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `domains` (필수) | — | 쉼표/줄바꿈 구분 공개 도메인, 고유 최대 20개. 정확 중복은 제거 후 `summary.duplicates_removed`에 기록 |
| `include_tls` | `true` | 도메인별 crt.sh TLS 요약 포함 여부 |
| `fail_on_bands` | `critical,high` | 이 밴드에 하나라도 걸리면 게이트 실패. 빈 문자열이면 밴드 검사 비활성 |
| `fail_on_score` | `80` | 점수가 이 값 이상이면 게이트 실패 |
| `fail_on_unresolved` | `false` | true면 NXDOMAIN/감사 실패 도메인도 게이트 실패 |
| `fail_on_invalid` | `true` | true면 `domains`에 섞인 무효 입력(IP·내부 호스트 등)도 게이트 실패 |
| `as_of` | 오늘(UTC) | 기준일 |

- 응답: `ci_should_fail`(bool), `ci_exit_code`(0/1), `ci_reasons[]`, `ci_gate`(에코), `items[]`(점수 내림차순 요약),
  `invalid_domains[]`, `summary`(`unique_domains`, `audited`, `band_counts`, `max_score`, `mean_score`, `worst_domain`,
  `domains_needing_attention`, `clean_domains`, `duplicates_removed`, `invalid_count`).

### `GET /v1/email-auth-check` 파라미터

| 파라미터 | 기본 | 설명 |
| --- | --- | --- |
| `domain` (필수) | — | 점검할 공개 도메인 |

DNS-over-HTTPS 조회만 수행한다: apex `TXT`, `_dmarc.<domain>` TXT, `_bimi.<domain>` TXT(없으면 `default._bimi.<domain>`), apex `MX`.
응답: `email_spoofing_risk_score`(0~100), `email_spoofing_risk`(`low`/`moderate`/`elevated`/`high`), `email_auth_grade`(A~F),
`email_auth_status`, `email_auth`, `issues[]`, `remediation_steps[]`, `evidence`.

## `trust_risk_score` 산출 로직 (v1.0, 결정적·감사 가능)

```
trust_risk_score = min(100, email_auth + dns_security + registration + tls)   # 높을수록 위험
risk_band: critical 80–100 · high 60–79 · medium 40–59 · low 20–39 · minimal 0–19
```

| 컴포넌트 | 최대 | 세부 룰 |
| --- | --- | --- |
| `email_auth` | 45 | **SPF(0–20)**: 없음 20 · 다중 레코드 18 · `+all` 20 · `?all` 12 · `all` 없음 8 · `~all` 5 · `-all` 0 · DNS 조회 메커니즘 10개 초과 +4(상한 20)<br>**DMARC(0–20)**: 없음 20 · 무효/다중 14 · `p=none` 12 · `p=quarantine` 4 · `p=reject` 0 · `pct<100` +2<br>**MX(0–5)**: 없음 5 · 존재/Null MX(`0 .`) 0<br>**BIMI**: 정보성(0점) |
| `dns_security` | 20 | **CAA(0–8)**: 없음 8 · `issue` 태그 없음 4 · 있음 0<br>**DNSSEC(0–12)**: RDAP `secureDNS.delegationSigned=false` 12 · true 0 · RDAP 불가 시 0(격리) |
| `registration` | 20 | **만료(0–14)**: 만료 14 · ≤30일 13 · ≤60일 11 · ≤90일 8 · ≤180일 4 · ≤365일 1 · >365일 0<br>**이전 잠금(0–6)**: `transfer prohibited` 없음 6 · 있음 0<br>RDAP 404(미등록) 20 · pendingDelete/redemption 20(상한) |
| `tls` | 15 | crt.sh CT 로그의 **가장 최근 발급된 인증서**(max `not_before`) 기준: 만료 15 · ≤7일 12 · ≤14일 9 · ≤30일 5 · >30일 0 · CT 인증서 없음 8 · crt.sh 불가/스킵 0 |

- 점수를 구성하는 모든 입력은 업스트림 레코드와 기준일 `as_of`의 결정적 함수다.
- **소스별 격리**: DNS · RDAP · crt.sh 실패는 `evidence.lookup_errors`에 기록되고 해당 컴포넌트는 0점 처리된다. 감사 자체는 HTTP 200으로 계속된다.
- `include_tls=false`면 tls=0, `score_breakdown.max_applicable=85`.

### `issues[]` 코드(주요)

| 코드 | 심각도 | 카테고리 | 감점 |
| --- | --- | --- | --- |
| `SPF_MISSING` / `SPF_MULTIPLE_RECORDS` / `SPF_PERMISSIVE_ALL` / `SPF_NEUTRAL_ALL` / `SPF_SOFTFAIL_ALL` / `SPF_NO_ALL_MECHANISM` / `SPF_LOOKUP_LIMIT_EXCEEDED` | high / high / high / medium / low / medium / medium | email_auth | 20 / 18 / 20 / 12 / 5 / 8 / 4 |
| `DMARC_MISSING` / `DMARC_INVALID` / `DMARC_MULTIPLE_RECORDS` / `DMARC_POLICY_NONE` / `DMARC_POLICY_QUARANTINE` / `DMARC_PARTIAL_PCT` | high / medium / medium / medium / low / low | email_auth | 20 / 14 / 14 / 12 / 4 / 2 |
| `MX_MISSING` | low | email_auth | 5 |
| `CAA_MISSING` / `CAA_NO_ISSUE_TAG` | medium / low | dns_security | 8 / 4 |
| `DNSSEC_UNSIGNED` | medium | dns_security | 12 |
| `DOMAIN_NOT_FOUND` / `DOMAIN_NXDOMAIN` | high / high | registration / resolution | 20 / 0 |
| `REGISTRATION_EXPIRED` / `..._EXPIRING_CRITICAL` / `..._EXPIRING_SOON` / `..._EXPIRING_WATCH` / `..._EXPIRING_APPROACHING` | critical / critical / high / medium / low | registration | 14 / 13 / 11 / 8 / 4 |
| `REGISTRATION_PENDING_DELETE` / `TRANSFER_LOCK_MISSING` | critical / medium | registration | 20 / 6 |
| `TLS_EXPIRED` / `TLS_EXPIRING_CRITICAL` / `TLS_EXPIRING_SOON` / `TLS_EXPIRING_WATCH` / `TLS_NO_CERTIFICATES` | high / high / medium / low / medium | tls | 15 / 12 / 9 / 5 / 8 |
| `RDAP_UNAVAILABLE` / `TLS_UNAVAILABLE` | info | registration / tls | 0 (격리) |

## 입력 검증·SSRF 가드

- 공개 도메인 형식만 허용: 라벨 1~63자, 전체 ≤253자, TLD는 영문 2자 이상 또는 `xn--` punycode.
- **거부(HTTP 422)**: IPv4/IPv6 리터럴, 단일 라벨, `localhost`, `*.local` / `.internal` / `.localdomain` / `.home.arpa` / `.lan` / `.corp` / `.private` / `.arpa` / `.test` / `.invalid` / `.onion`,
  스킴(`http://`) · 포트(`:443`) · 경로(`/`) · userinfo(`@`) · 와일드카드(`*`) · 언더스코어(`_`). IDN은 punycode 변환 후 검증.
- API는 사용자가 준 URL을 가져오지 않는다. dns.google / rdap.org / crt.sh의 고정 호스트와 검증된 도메인만 조회한다.

## 로컬 실행

```bash
cd monetization_2500/rapidapi-11-domain-trust-radar
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q                 # mocked + live 스모크
python3 -m pytest -q -m 'not live'   # 오프라인 mocked만
uvicorn app.main:app --reload --port 8000
# http://127.0.0.1:8000/docs
curl -s "http://127.0.0.1:8000/v1/domain-audit?domain=github.com"
curl -s "http://127.0.0.1:8000/v1/batch-audit?domains=github.com,google.com,example.com"
curl -s "http://127.0.0.1:8000/v1/email-auth-check?domain=github.com"
python3 scripts/build_docs.py        # docs/openapi.json + docs/SAMPLE_OUTPUT.md 재생성
```

## 배포 (무료)

### Render

`render.yaml` 포함 (서비스명 `domain-trust-radar-api`, free 플랜, `healthCheckPath: /health`).
Render 대시보드에서 저장소를 연결하면 `uvicorn app.main:app --host 0.0.0.0 --port $PORT`로 뜬다.

### Docker

```bash
docker build -t domain-trust-radar-api .
docker run --rm -p 8000:8000 -e PORT=8000 domain-trust-radar-api
```

### 환경변수

| 변수 | 기본 | 설명 |
| --- | --- | --- |
| `RAPIDAPI_PROXY_SECRET` | 미설정 | 설정 시 비즈니스 엔드포인트에 `X-RapidAPI-Proxy-Secret` 헤더 일치 요구(401). 미설정이면 검사 비활성 |
| `CACHE_TTL_SECONDS` | `300` | DoH·RDAP 응답 인프로세스 캐시 TTL(초). 0이면 비활성 |
| `CRT_SH_TTL_SECONDS` | `900` | crt.sh 인증서 행 캐시 TTL(초) |
| `DOH_TIMEOUT_SECONDS` | `8` | dns.google 요청 타임아웃(초) |
| `RDAP_TIMEOUT_SECONDS` | `10` | rdap.org 요청 타임아웃(초) |
| `CRT_SH_TIMEOUT_SECONDS` | `15` | crt.sh 요청 타임아웃(초). 초과 시 `tls_summary.status: unavailable`로 격리 |

## 마켓플레이스 등록

- **API.market** (**In Review**, 2026-12-24 재제출): `API_MARKET_LISTING.md` 그대로 사용, `docs/openapi.json` 업로드 → operationId 5개가 MCP 툴로 노출.
- **RapidAPI**: `RAPIDAPI_LISTING.md` 사용, OpenAPI 가져오기.
- **플랜 (API.market)**: Free trial $0 · 50 calls / 7일 (HARD) · Pro $19 1,000/mo · Ultra $49 5,000/mo (권장 레이트리밋 Free 1 req/s, Pro/Ultra 5 req/s). RapidAPI 초안: Free 20/mo · Pro $19 1,000/mo · Ultra $49 5,000/mo.

## 소스·한계 (정직 고지)

- **Can**: 공개 도메인의 SPF/DMARC/MX/BIMI 판정, CAA, RDAP 기반 등록 만료·registrar·상태·DNSSEC delegation, crt.sh CT 로그 기반 최근 발급 인증서 만료·발급자 요약,
  0~100 리스크 점수와 밴드, 코드별 이슈·조치, 20개 도메인 일괄 랭킹과 CI 게이트.
- **Cannot**: DKIM 선택자 전체 탐색(DNS 조회만으로는 미포함), 실제 메일 발송 테스트, 실시간 블록리스트·평판, DNSSEC 체인 전체 검증(RDAP delegation 플래그만),
  crt.sh가 느리거나 502/404를 반환할 때의 TLS 요약(격리됨), RDAP가 없는 TLD의 등록 정보.
- crt.sh는 자주 느리거나 실패한다. `include_tls=false`로 빠르게 우회하거나 실패를 `tls_summary.status: unavailable`로 받아들이면 된다.
- DNS·RDAP·CT 데이터는 제3자 공개 데이터이고 캐시(TTL)된다. 중대한 판단 전 독립 검증하라.
- `as_of=YYYY-MM-DD`로 과거/미래 기준일 계산을 재현·투영할 수 있다.

## 구조

```
rapidapi-11-domain-trust-radar/
├── app/
│   ├── __init__.py        # API_NAME, __version__
│   ├── main.py            # FastAPI 앱, 5개 엔드포인트, 프록시 시크릿 검증, 봉투
│   ├── sources.py         # dns.google DoH / rdap.org / crt.sh 클라이언트, TTL 캐시, 재시도
│   └── audit.py           # 도메인 검증(SSRF), SPF/DMARC/MX/BIMI/CAA/DNSSEC/등록/TLS 평가, 점수, 배치 게이트
├── tests/
│   ├── test_api.py        # 오프라인 mocked 135 + live 8 (135+8=143)
│   └── fixtures/          # 실제 라이브 응답 캡처 (dns_/rdap_/crt_ × github|google|example)
├── scripts/build_docs.py  # docs/openapi.json + docs/SAMPLE_OUTPUT.md 생성
├── docs/
│   ├── openapi.json       # 정적 OpenAPI 3.1 (operationId = MCP 툴명)
│   └── SAMPLE_OUTPUT.md   # 실제 라이브 응답 캡처
├── API_MARKET_LISTING.md
├── RAPIDAPI_LISTING.md
├── render.yaml            # domain-trust-radar-api
├── Dockerfile
├── requirements.txt / requirements-dev.txt / pytest.ini
└── README.md
```
