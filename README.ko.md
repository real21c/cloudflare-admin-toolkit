# cloudflare-admin-toolkit

[English](README.md) | **한국어**

![License: MIT + Commons Clause](https://img.shields.io/badge/License-MIT%20%2B%20Commons%20Clause-green.svg)
![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-blue)

**Cloudflare 도메인이 많을 때, 한 화면에서 여러 도메인을 한꺼번에 관리하는 도구입니다.**

- 대시보드 메뉴를 도메인마다 하나씩 들어가지 않아도 됩니다
- 내 Cloudflare 계정의 Workers(무료 요금제)에 직접 올려서 씁니다
- 별도 서버도, 외부 의존성도 없습니다
- 화면은 한국어입니다
- 개발자: **Dongmin Kim** ([@real21c](https://github.com/real21c))
- 개인 프로젝트로 개발해 2026-09-25 부터 공개하고 있습니다
- 라이선스: MIT + Commons Clause (무료 사용 · 판매 금지)

**[데모 사이트 →](https://cf-admin-demo.now100k.com)** — 로그인 없이 바로 볼 수 있습니다.
전부 가상 데이터라 마음껏 눌러 봐도 되고, 30분마다 초기화됩니다.

![DNS · SSL/TLS — 그룹 단위 프록시/SSL 일괄 전환, 캐시 규칙 · Tiered Cache](docs/domains.png)

![Security — Scan check 규칙을 모든 도메인에 한 번에 적용 · 업데이트](docs/security.png)

![IP Rules — 수천 개 IP Access Rules 조회 · 분류 · 일괄 관리](docs/ip-rules.png)

![Custom Hostnames — 도메인을 서버 버튼 하나로 유료 플랜 존에 연결](docs/hostnames.png)

![Bulk Redirects — 리다이렉트 목록을 도착 주소별 트리로 보고 추가 · 복사 · 수정 · 삭제](docs/redirects.png)

![Challenge check — 주소 목록으로 Managed Challenge 규칙 하나를 관리](docs/challenge.png)

---

## 왜 만들었나

도메인이 수십 ~ 수백 개가 되면, 서버를 옮기거나 장애가 났을 때 일이 커집니다.
도메인마다 대시보드에 들어가 프록시 · SSL · 캐시 설정을 하나씩 바꿔야 하기 때문입니다.

이 도구로는 그 일을 이렇게 합니다.
- **그룹 단위로 한 번에**
- 바뀌는 내용을 **미리 보고**
- 누가 무엇을 바꿨는지 **기록을 남기며**

## 기능

| 메뉴 | 하는 일 |
|---|---|
| **DNS · SSL/TLS** | 그룹 단위 프록시 / SSL 일괄 전환 · 캐시 규칙 · Tiered Cache |
| **Security › IP Rules** | 수천 개 IP Access Rules 조회 · 분류 · 삭제 |
| **Security › Scan check · Crawler check** | WAF 규칙을 모든 도메인에 한 번에 |
| **Security › Challenge check** | Managed Challenge 규칙 하나를 주소 목록으로 관리 |
| **Custom Hostnames** | 도메인을 서버별로 유료 플랜 존(Cloudflare for SaaS)에 연결 |
| **Bulk Redirects** | 리다이렉트 목록을 도착 주소별 트리로 — 추가 · 복사 · 수정 · 삭제 |
| **R2 Clean up** | 휴지통 버킷으로 옮기는 `rclone move` 명령 만들기 |
| **변경 이력** | 누가 · 언제 · 무엇을, 최근 1,000건 |
| **설정** | 기본값을 화면에서 변경 (관리자만) |
| **도움말** | 새 Cloudflare 계정에 설치하는 방법 (단계별) |

### DNS · SSL/TLS
- 대상 서버 IP 를 가리키는 A/AAAA 레코드를 그룹 단위로 일괄 전환
- 대표 버튼 두 개: **Proxied + Flexible** · **DNS only + Full**
- 미리보기 → 적용 → 필요하면 되돌리기
- 정적파일 캐시 규칙 · Tiered Cache · Smart Tiered Cache 일괄 켜기/끄기
- 도메인 그룹 관리

### Security › IP Rules
- 계정 IP Access Rules 조회 · 검색 · 삭제 · Action 변경을 한꺼번에
- 위험 / 애매 / 안전으로 분류 (분류 규칙은 편집 가능)
- 자산존 Allow 예외 Rule 을 짝으로 함께 관리 (선택)
- **위험차단** — 위험 IP 에 남은 자산존 Allow Rule 만 삭제 (계정 Rule 은 유지)

### Security › Scan check · Crawler check
- WAF 사용자 정의 규칙 두 개를 모든 도메인에 한 번에 적용 · 업데이트 · 제거
- **Scan check** — 스캐너가 노리는 경로(`.env` · `.git` …)를 엣지에서 막음
- **Crawler check** — 정해 둔 User-Agent 를 엣지에서 막음
- 맨 위에서 조건식을 고침 (관리자만)
- 도메인마다 적용됨 / 업데이트 필요 / 없음을 보여 줌
- 그 도메인의 다른 규칙은 순서까지 그대로 둠

### Security › Challenge check
- 대상 존 하나의 WAF 사용자 정의 규칙(동작 Managed Challenge)을 주소 목록으로 고침
- 한 줄에 하나씩 적음
  - `example.com` — 사이트 전체
  - `example.com/admin` — 그 경로로 시작하는 곳
  - `/wp-login.php` — 모든 사이트의 그 경로
- 적용 전에 바뀌는 줄을 보여 줌
- 그 존의 다른 규칙은 그대로 둠

### Custom Hostnames
- 도메인을 유료 플랜 존(SaaS 존)을 거쳐 웹서버로 가게 바꿈 — Free 존만 쓸 때보다 빠름
- 도메인 체크 → **서버 버튼** → 확인
- 화면을 열어 둔 동안 자동 진행
  - Custom Hostname 등록
  - 인증 TXT 추가
  - Active 되면 레코드를 CNAME 으로 전환
  - TXT 삭제
- 서버는 설정에서 — 추가 · 삭제 · 기본 서버 하나(= SaaS 존의 Fallback origin) · 막기
- 서버 변경 · 원래 레코드로 되돌리기도 같은 방식
- 빈 도메인(레코드 없음)은 `@` · `www` 를 CNAME 으로 새로 만듦
- 자주 보는 도메인은 목록 맨 위에 고정
- 선택 기능 — 쓰지 않으면 비워 둠

### Bulk Redirects
- 계정의 리다이렉트 목록을 **도착 주소별 트리**로 보여 줌
- 도착 묶음에서 출발 도메인만 적어 추가
- **복사**
  - 줄 복사 — 같은 설정으로 출발만 새로
  - 묶음 복사 — 출발 여러 개를 한 줄에 하나씩 한꺼번에
- 줄을 눌러 그 자리에서 수정 · 삭제
- 방식: `경로 그대로` · `한 페이지로` · `직접 설정`
- 출발 도메인마다 점검해서 칩 표시
  - `프록시 꺼짐` · `레코드 없음` · `Cloudflare 에 없음` · `네임서버 대기`
- 추가할 때 같이 하는 일
  - Cloudflare 에 없는 도메인은 존으로 추가 (네임서버 2개 안내)
  - 레코드가 없으면 `A 192.0.2.1` (proxied) 추가

### R2 Clean up
- `rclone move` 명령 만들기
  - 폴더 하나
  - 여러 폴더 한 번에 (`--include`)
  - 하나씩 차례로 (`for`, cmd)
- 버킷 · 폴더 · 휴지통 · 옵션을 맨 위 표에서 한 번 정하고 필요한 줄만 복사
- R2 를 직접 건드리지 않아 토큰 권한 추가가 없음

### 변경 이력
- 누가 · 언제 · 무엇을 바꿨는지 — 최근 1,000건
- 도메인 · IP Rule · OTP · 설정 모두 기록
- 프록시 · SSL 은 되돌리기 가능
- 이 도구를 거친 변경만 기록
- 대시보드에서 직접 바꾼 건 새로고침 때 상태 값에만 반영

### 설정
- 대상 IP · 기본 그룹 · 캐시 시간 · 자산존 · Challenge check 대상 존 · 호출 상한 · OTP 앱 이름
- Custom Hostnames — SaaS 존 · CNAME 대상 · 서버 목록 · 맨 위 고정 도메인
- 관리자만 바꿀 수 있음
- 제목 옆 칩(예: v1.6.0)이 도구 버전

### 화면
- **도메인 검색**
  - 검색창에 입력하면 이름에 포함된 도메인만 보임
  - 검색 결과가 곧 체크(작업 대상) — 검색 → 바로 적용
  - 변경 이력에도 검색창(도메인 · 내용 · 사람)과 종류 필터가 따로 있음
- **개별 전환**
  - 프록시 구름(☁) · SSL 뱃지 · 캐시규칙 · Tiered · Smart 를 도메인 하나씩 바꿈
  - 데스크톱은 값 칸 클릭, 모바일은 도메인을 펼쳐서 나오는 버튼
  - 확인 창을 거치고, 일괄 작업처럼 이력에 남음
- **모바일 지원**
  - 드로어 메뉴(☰), 도메인당 2줄 목록
  - 데스크톱에서는 왼쪽 아래 토글로 메뉴를 아이콘 레일로 접음
- **메뉴**
  - Cloudflare 대시보드처럼 섹션(관리 · 기록 · 시스템)으로 묶음
  - Security 는 2단 메뉴 (IP Rules · Scan check · Crawler check · Challenge check)
  - 화면마다 제목 아래에, 같은 설정이 Cloudflare 대시보드의 어디에 있는지 보여 줌
- **테마**
  - 시스템 / 라이트 / 다크
  - 왼쪽 아래 토글로 전환, 브라우저별로 기억

### 안전장치
- 대상 IP 가 아닌 레코드(메일 · 다른 서버 등)는 `보호`
  - 화면에서 골라도 **서버가 막습니다**
- 적용 직전에 Cloudflare 에서 현재 상태를 **다시 읽고** 판단합니다
  - 대시보드에서 누가 바꿨어도 안전합니다
- **도메인 5개씩** 잘게 나눠 부릅니다
  - Cloudflare API 한도: 사용자당 5분 1,200회
  - Workers 무료 요금제: 요청당 외부 호출 50회

### 로그인
- 비밀번호 + **사람별 OTP** (구글 OTP 등 RFC 6238 앱 아무거나)
- 처음 등록한 사람이 관리자
  - 다른 사람 추가 · 사용중지 · 삭제
  - 사용중지하면 그 사람 창도 즉시 끊김
- **복구 코드**
  - OTP 를 등록할 때 일회용 코드 10개를 한 번 보여 줌
  - 휴대폰을 못 쓸 때 로그인의 OTP 칸에 대신 넣음 (각각 한 번씩)
  - 저장소에는 해시만 남음
  - 2단계 인증 화면에서 남은 개수 확인 · 재발급
- 세션 12시간
- 무차별 대입 방어
  - **IP 당 10분에 10번** 틀리면 잠시 막힘
  - 한 번 쓴 OTP 코드는 **다음 코드로 바뀔 때까지 재사용 불가**
  - 관리자 확인 코드(추가 · 휴대폰 변경 · 전체 해제)는 **10분에 5번** 틀리면 잠김

## 빠른 시작 — 명령 하나로 설치

**준비물**: Cloudflare 계정(무료 요금제 가능), [Node.js](https://nodejs.org) 18 이상

### 1. API 토큰 만들기

Cloudflare 대시보드 → 오른쪽 위 프로필 → **My Profile → API Tokens → Create Token → Custom token**

**도메인 토큰 → `CF_API_TOKEN`**
- `Zone · Zone · Read`
- `Zone · DNS · Edit`
- `Zone · Zone Settings · Edit`
- `Zone · Cache Rules · Edit`
- `Zone · Zone WAF · Edit` (Security)
- Zone Resources: `Include · All zones from an account`

**Bulk Redirects (선택 — 도메인 토큰에 추가)**
- `Account · Account Filter Lists · Edit`
- `Account · Account Rulesets · Read` (규칙 연결 표시)
- 출발 도메인을 새로 추가하려면 `Zone · Zone · Read` 대신 `Zone · Zone · Edit`
- Account Resources: `Include · (그 계정)`

**Custom Hostnames (선택 — 도메인 토큰에 추가)**
- `Zone · SSL and Certificates · Edit`
- SaaS 존에서 Cloudflare for SaaS 를 켜 둬야 함 (SSL/TLS › Custom Hostnames)

**IP Rules 토큰 → `CF_IP_TOKEN` (선택)**
- `Account · Account Firewall Access Rules · Edit`
- `Zone · Firewall Services · Edit`
- `Zone · Zone · Read`

알아 둘 것
- Client IP Filtering 은 비워 두세요 (Workers 는 나가는 IP 가 바뀝니다)
- 토큰 값은 만들 때 한 번만 보이니 바로 복사해 두세요
- `CF_IP_TOKEN` 을 따로 만들지 않고 도메인 토큰에 IP Rules 권한을 추가해도 됩니다

### 2. 받아서 설정 파일 만들기

```bash
git clone https://github.com/real21c/cloudflare-admin-toolkit.git
cd cloudflare-admin-toolkit
node setup.mjs --init
```

생긴 `setup.env` 의 빈 칸을 채웁니다. 필수는 네 개입니다.

| 이름 | 값 |
|---|---|
| `WORKER_NAME` | Worker 이름 (영문 소문자 · 숫자 · -). 주소는 `<이름>.<서브도메인>.workers.dev` |
| `CF_API_TOKEN` | 1단계에서 만든 도메인 토큰 |
| `PASSWORD_PREFIX` | 로그인 비밀번호 앞부분 (아래 참고) |
| `SERVER_IP` | 일괄 변경할 대상 서버 IP |

- wrangler 에 Cloudflare 계정이 여러 개 연결돼 있으면 `ACCOUNT_ID` 도 적습니다
- 나머지 칸은 비워 두면 기본값을 씁니다

### 3. 설치

```bash
node setup.mjs --dry-run     # 먼저 확인만 — 값 · 토큰 · 로그인 · 빌드 검사 (아무것도 만들지 않음)
node setup.mjs               # 설치
```

스크립트가 하는 일
1. wrangler 로그인 (브라우저)
2. D1 데이터베이스 만들기 — Worker 와 같은 이름. 이미 있으면 그대로 사용, 테이블은 도구가 처음 쓸 때 만듦
3. 배포 — 시크릿 함께, `SESSION_SECRET` 은 자동 생성
4. 주소와 첫 로그인 방법 안내

알아 둘 것
- 설치용 `wrangler.setup.jsonc` 를 따로 만들고, 기존 `wrangler.jsonc` 는 건드리지 않습니다
- 올린 토큰 · 비밀번호는 `setup.env` 에서 자동으로 지웁니다 (`setup.env` 는 git 에 올라가지 않습니다)
- 계정에 이미 같은 이름의 Worker 가 있으면 덮어쓰지 않고 멈춥니다
- 손으로 하나씩 설치하는 방법과 모든 변수 · 시크릿 설명은 화면의 **도움말** 메뉴(`public/help.html`)에 있습니다

### 4. 첫 로그인 · OTP 등록 (꼭)

- 비밀번호 = `PASSWORD_PREFIX` + `!` + 오늘 날짜 두 자리 (한국 시간)
  - 예) 접두어 `abc`, 5일이면 `abc!05`
- 로그인하자마자 위쪽 **2단계 인증**에서 OTP 를 등록하세요
  - 구글 OTP 등 RFC 6238 앱이면 됩니다
  - 등록 전에는 비밀번호만 알면 누구나 들어올 수 있습니다
  - 날짜 부분은 추측할 수 있으니 접두어는 길게 정하세요

## 업데이트 · 삭제

> **v1.3.0 부터 저장소가 KV → D1 으로 바뀌었습니다.**
> v1.1.0(KV)으로 설치한 Worker 를 그대로 업데이트하면 기존 데이터(OTP · 변경 이력 · 그룹 · 설정)가 따라오지 않습니다.
> 2단계 인증도 꺼집니다.
> 예전 설치는 v1.1.0 을 그대로 쓰거나, 새 `WORKER_NAME` 으로 새로 설치하세요.

```bash
git pull
node setup.mjs               # 같은 setup.env 로 다시 실행하면 업데이트 (비워 둔 시크릿은 그대로 유지)
```

- 수동으로 설치했다면 `git pull` + `npx wrangler deploy` 로 업데이트합니다
- 판올림 내용은 [Releases](https://github.com/real21c/cloudflare-admin-toolkit/releases) 페이지에 있습니다
- 지금 돌고 있는 버전은 설정 화면 제목 옆 칩으로 확인합니다
- 설정 값을 바꿀 때도 `setup.env` 를 고치고 다시 실행하면 됩니다
- 대상 IP 같은 값은 화면의 **설정** 메뉴에서도 바꿀 수 있습니다

삭제하려면:

```bash
npx wrangler delete --config wrangler.setup.jsonc
npx wrangler d1 delete <WORKER_NAME> --config wrangler.setup.jsonc   # D1 이름 = WORKER_NAME
```

- 수동으로 설치했다면(`setup.mjs` 를 안 썼다면) 같은 명령을 `--config wrangler.setup.jsonc` 없이 실행합니다
- 또는 대시보드에서 Worker 와 D1 데이터베이스를 삭제해도 됩니다
- 삭제 후에는 이 도구용 API 토큰도 대시보드 **My Profile → API Tokens** 에서 삭제(Revoke)하는 것을 권장합니다

## 복구

**비밀번호(접두어)를 잊었을 때** — 시크릿을 다시 넣고 새 값으로 로그인합니다.

```bash
npx wrangler secret put PASSWORD_PREFIX --config wrangler.setup.jsonc   # 수동 설치면 --config … 는 뺍니다
```

**관리자 휴대폰을 잃어버렸을 때**
- 먼저 OTP 등록 때 받은 **복구 코드**로 로그인하세요
- 복구 코드도 없다면 OTP 목록을 지웁니다 — 비밀번호만으로 로그인하는 상태로 돌아갑니다
- 로그인 후 바로 2단계 인증을 다시 등록하세요

```bash
npx wrangler d1 execute DB --remote --command "DELETE FROM app_data WHERE key = 'otp:devices'" --config wrangler.setup.jsonc
```

## 비용과 한도

모두 무료 요금제 안에서 동작합니다.

| 항목 | 무료 한도 | 이 도구 |
|---|---|---|
| Workers 요청 | 하루 10만 | 화면 이동 · API 호출마다 1건 |
| D1 쓰기 | 하루 10만 행 | 변경 · 이력 · 상태 캐시 저장 (수백 개 일괄 변경을 하루 여러 번 해도 수천 행) |
| Cloudflare API | 사용자당 5분 1,200회 (요금 없음) | 상태 조회 1회 ≈ 도메인 수 × 2. IP Rules 화면은 5분 900회 아래로 스스로 늦춤 |

## 알아 둘 점

- 화면은 한국어, 시간 표시는 한국 시간(KST) 기준입니다
- 관리 대상 도메인에 Worker **route 를 걸지 마세요**
  - 그 도메인을 DNS only 로 바꾸는 순간 도구도 끊깁니다
  - `workers.dev` 주소나 Custom Domain 을 쓰세요 (Worker → **Settings → Domains & Routes → Add → Custom domain**)
  - 같은 계정의 도메인이면 DNS 와 인증서가 자동으로 만들어집니다
- **IP Rules** 의 메모 칸
  - 메모가 `추가시간 | URL | User-Agent` 형식이면 칸을 나눠 보여 주고, 아니면 메모 전체를 한 칸에 보여 줍니다
  - 자산존 짝 기능은 `IP_PAIR_ZONE_NAME` 을 정했을 때만 동작합니다 (메모에 `404 guard` 가 들어간 Allow Rule 만 짝으로 봄)
- **기본 분류 규칙은 ASP/IIS 서버 기준**입니다
  - 예: PHP 확장자 요청을 `위험`으로 분류
  - 다른 서버라면 IP Rules 의 `⚙ 규칙` 에서 맞게 고치세요
- 캐시 규칙은 설명 `static-assets (cloudflare-admin-toolkit)` 으로 자기 규칙을 찾습니다
  - 다른 이름으로 이미 규칙을 걸어 둔 도메인이 있으면 `setup.env` 의 `CACHE_RULE_NAME` 에 그 이름을 적으세요
  - 규칙을 건 뒤에 이름을 바꾸면 예전 규칙을 못 찾습니다
- **Security** 는 도메인마다 WAF 사용자 정의 규칙을 최대 두 개(Scan check · Crawler check) 씁니다
  - 무료 요금제는 도메인당 5개까지
  - 프록시(주황 구름)를 거치는 요청에만 적용됩니다
- `DNS only` 로 바꾸면 그 레코드는 캐시 · WAF · Workers route 가 모두 빠지고 원서버 IP 가 드러납니다
- `Flexible` 은 원서버가 HTTPS 로 리다이렉트하면 무한 리다이렉트가 납니다
- 캐시규칙 · Tiered · Smart 칸의 `···` 는 "아직 못 읽음"입니다
  - 상단 **설정 다시 읽기**를 눌러 보세요
  - 그대로면 토큰에 `Zone Settings` / `Cache Rules` 권한이 있는지 확인하세요
- 작업 중 Cloudflare API 한도에 걸리면 도구가 멈추고 알려 줍니다 — 잠시 뒤 이어서 하면 됩니다

## 로컬 실행 (선택)

Workers 가 안 될 때를 대비해 PC 에서 같은 화면을 띄울 수 있습니다.
`127.0.0.1` 에서만 열리고 로그인은 없습니다.

```bash
cp config.example.json config.json   # token 등을 채운다
node server.mjs                       # → http://127.0.0.1:8790
```

로컬 데이터는 `data/` 에 따로 저장되어 Workers 쪽과 공유되지 않습니다.

## 구조

```
setup.mjs            설치 · 업데이트 스크립트
server.mjs           로컬 서버 (Node 내장 모듈만)
wrangler.jsonc       직접 배포할 때 쓰는 설정 템플릿
src/worker.js        Workers 진입점 — 로그인 · 세션 · OTP · 정적 파일
src/api.js           API (로컬 · Workers 공용)
src/core.js          Cloudflare API 호출 · 범위 계산 · 캐시 규칙
src/ip-api.js        IP Rules API
src/hostnames-api.js Custom Hostnames API
src/redirects-api.js Bulk Redirects API
src/challenge-api.js Challenge check API
src/settings.js      설정 항목 · 값 검사
src/store-d1.js      D1 저장소 (app_data · zone_state · change_log)
src/otp.js           사람별 OTP · 복구 코드
public/              화면 (index · security · challenge · ip · hostnames · redirects · r2 · settings · help)
```

의존성은 없습니다 (QR 코드 생성기 `src/vendor/qrcode.mjs` 는 MIT 라이선스로 포함).

## 문의 · 기여

버그나 제안은 [Issues](https://github.com/real21c/cloudflare-admin-toolkit/issues) 에 남겨 주세요.
기타 문의는 real21c@gmail.com 으로 보내 주세요.

## 라이선스

MIT + Commons Clause — [LICENSE](LICENSE)

- 개인 · 회사 업무에 무료로 쓰고 고치고 나눌 수 있음
- 이 도구를 팔거나, 이 도구가 핵심인 서비스를 파는 것은 금지
- 저작권 표시는 그대로 둠
