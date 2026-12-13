# JAA 사용자 가이드

[설치](#1-설치) · [실행](#2-실행) · [보고서](#3-보고서) · [Excel 검토](#10-excel-검토-순서와-사용성) · [API 테스트](#4-api-테스트) · [오류 해결](#5-오류-해결) · [설정과 규칙](#7-설정-및-규칙) · [지원 한계](#8-지원-한계)

분석 범위는 `manifest.json`의 상태와 단계별 커버리지에서 확인합니다. 범위를 확정하기 어려운 경로는 `U`, `PARTIAL`과 소스 위치 및 사유로 표시됩니다.

## 1. 설치

받은 단일 JAR는 Java 8 이상에서 실행합니다. JavaParser Core 3.27.1을 포함합니다. 소스를 빌드하는 개발 환경에는 JDK 21 이상을 사용합니다. 분석 대상 프로젝트의 Java 구문 버전과 JAA 실행 JVM 버전은 별개입니다.

### Java 문법 호환 분석

Java 21 비-preview 구문을 내장 파서로 읽고 원본 위치를 내부 AST에 연결합니다. 사용자는 파서 다운로드·설치·classpath 지정·소스 변환을 하지 않습니다. `JAVA_PARSE`는 구문 오류/파싱 실패, `JAVA_AST_UNSUPPORTED`는 내부 모델 미지원 구문을 뜻합니다. 파싱 성공은 전체 의미 분석 성공이 아닙니다. 선언과 값이 확인되는 패턴·가드·제네릭 호출을 해석하며 외부 상속이나 확인할 수 없는 효과는 진단에 남깁니다. 지역 `List<E>`/`ArrayList`와 `Map<String,E>`/`HashMap`의 제한된 생성·상수 슬롯 읽기/쓰기 및 반환 별칭은 지원하며 동적 키/미확인 변경은 미해결로 남깁니다.

### 오프라인 환경 이전 및 복구

검증된 실행 JAR를 별도로 제공받아 복사하면 대상 환경에서 Maven/Gradle 다운로드가 필요하지 않습니다. 실행 전에 `java -version`으로 Java 런타임을 확인하고, 동봉 SHA-256과 파일을 대조합니다. 필요하면 사용하는 환경의 SHA-256 도구로 검증합니다. 분석 환경에 네트워크 연결이나 실제 서버 인증정보를 추가할 필요가 없습니다.

설정 이전은 사용자가 작성한 `jaa.yml`과 명시 전역/추가 설정 파일을 별도로 백업한 후 이루어집니다. 비밀정보를 포함하지 않아야 합니다. 기존 결과 보존을 위해 재실행은 새 출력 경로에서 수행하며, 실패 디렉터리에 자동 덮어쓰지 않습니다. 백업한 설정도 새 환경에서 `--dry-run`으로 읽기 범위와 진단을 확인하세요. 설정 파일에 비밀 값이 없음을 확인하고, 내부 보고서의 접근 권한을 제한합니다.

## 2. 실행

### 옵션

짧은 별칭과 긴 이름은 혼용할 수 있습니다. 옵션과 값은 공백으로 분리하고 각 옵션은 한 번씩 사용하세요. `-`로 시작하는 실제 파일명은 `./-이름`과 같이 경로를 명시합니다. 단일 JAR 실행 예제는 [빠른 시작](../README.md#빠른-시작)에 있습니다.

| 옵션 | 사용법 |
|---|---|
| `-s` / `--source` | 분석 루트 디렉터리 (필수) |
| `-o` / `--output` | 분석 루트 외부의 새 폴더 또는 빈 폴더 |
| `-b` / `--base-url` | 사용자 정보·쿼리·fragment를 포함하지 않는 http/https 기준 주소 |
| `-n` / `--dry-run` | 파일 목록만 확인, 결과 생성 없음 |
| `-f` / `--format` | `xlsx,json,postman,openapi,html` 중 쉼표 구분 선택 |
| `-r` / `--report` | `api,db,flow,security,privacy,diagnostics,all` 중 선택. JSON `detailRecords`와 HTML 상세·탐색에 적용. `privacy`는 API·흐름·보안 상세를 포함. 진단은 항상 제공하며 전체 JSON `records`, Excel API 목록 및 요청 파일은 유지 |
| `--global-config` / `-c`, `--config` | 명시적 전역 YAML / 추가 YAML 경로 |
| `-e` / `--encoding` | 분석 입력 문자셋. UTF-8(기본), MS949, EUC-KR, AUTO |
| `--console-encoding` | 분석·독립 명령의 콘솔 문자셋. AUTO(기본), UTF-8, MS949, EUC-KR |
| `-p` / `--profile` | 기본 미설정. 영문·숫자·점·밑줄·하이픈 1~80자(예 -p test_2). CLI 값은 하이픈으로 시작할 수 없음. 이름만 기록하며 실제 활성 설정은 운영 환경에서 대조 |
| `--fail-on` | 확인된 활성 결함의 위험도 기준. 부분 분석 시 종료 코드 3이 우선 |
| `-h`, `--help` / `-v`, `--version` | 도움말 / 버전 |
| `--verify-report <결과 폴더>` | 기존 보고서 파일 해시 대조 (독립 명령) |
| `--list-reports` / `--list-rules` | 현재 출력 및 규칙 범위 |
| `--init-config -o <YAML>` | 새 설정 템플릿 생성, 덮어쓰기 금지 |

미지원 옵션은 입력 오류로 처리합니다. 콘솔은 JVM의 표준 출력 및 오류 문자셋을 따르며 한글 표현이 불가능하면 UTF-8로 보존합니다. 콘솔과 저장 결과의 문자셋은 독립적입니다. 예: `java -jar jaa.jar --console-encoding UTF-8 -h`. 파일 리다이렉션/파이프의 수신 측은 같은 문자셋으로 읽어야 합니다. 빌드 하네스에도 `java src/test/harness/ProjectBuild.java --console-encoding MS949`처럼 명시할 수 있습니다. 사용자 코드페이지 변경이나 JVM 옵션을 요구하지 않습니다.

Windows의 Java 실행기가 현재 ANSI 코드 페이지로 표현할 수 없는 문자를 명령행 경로에서 잃을 수 있습니다. 이 경우 PowerShell에서 `Set-Location -LiteralPath`로 분석 폴더에 들어간 뒤, JAR 경로는 실행기가 표현할 수 있는 이름을 쓰고 `-s .`으로 분석합니다. 출력 경로를 생략하면 분석 폴더의 상위에 있는 `jaa-report` 아래에 결과를 생성합니다. `--console-encoding`은 콘솔 출력에만 적용됩니다.

 입력 기본 UTF-8이며 설정으로 문자셋을 지정할 수 있습니다. `AUTO`는 BOM/유효 UTF-8을 우선하고 EUC-KR/MS949의 무손실 해석 후보를 비교합니다. 충돌·손상은 실패로 기록하며 실제 인코딩을 보증하지 않습니다. YAML 설정과 로컬 명세는 UTF-8을 사용하며, 일부 디렉터리(`.git`, `build`, `target`, `src/test` 등)와 심볼릭 링크 및 Windows 정션은 기본 제외합니다. 파일 10 MiB, 탐색 깊이 128, Java AST 누적 입력 64 MiB 등의 현재 제한이 있습니다. 대상 파일 변경이나 코드 실행은 하지 않습니다. 읽기 직전과 파일 채널 생성 직후 일반 파일·상위 링크·경로 동일성을 검사합니다. 출력 폴더를 생성하기 전에 실제 경로가 분석 루트와 겹치는지도 검사합니다. 악의적인 동시 파일 교체의 모든 경쟁 조건을 방어하는 OS 격리 기능은 아닙니다.

### 진행률 표시

실행은 파일 탐색, XML 선언 수집, Java 구문·API 분석, Swagger 명세 대조, SQL·DDL 분석, 설정·프로젝트 분석, 산출물 게시의 일곱 단계입니다. 미리보기는 탐색 한 단계입니다. 각 단계가 시작될 때 현재 단계와 경과 시간을 출력합니다. 오래 걸리는 단계에서는 같은 완료율로 상태를 주기적으로 갱신합니다. Java 파일 수가 확인되면 처리 건수와 파싱 성공·실패·제한 수를 함께 표시합니다.

`analysis.includeTests: true`를 설정하면 `src/test` 아래 소스와 리소스도 분석합니다. JSON과 manifest의 `analysisCoverage.sourceSets`에서 `MAIN`·`TEST`별 API, 요청 상태, 선언, 본문 근거 및 보안 이슈 집계를 확인할 수 있습니다. 전체 집계는 선택한 두 범위의 합계를 유지합니다. Excel에는 필요한 경우 비고에 테스트 소스를 표시하고 HTML에는 테스트 소스 표시가 붙으며 Postman에서는 테스트 요청을 별도 폴더에 둡니다. 동일한 Method와 경로를 OpenAPI에서 공유하면 업무 소스가 표준 경로에 표시되고 테스트 선언은 `x-jaa-omitted`에서 확인할 수 있습니다.

게시가 끝나면 콘솔에 100%가 표시됩니다. 분석 범위의 완료 여부와 산출물별 상태는 종료 코드와 manifest에서 확인하세요. Java 스레드 인터럽트는 탐색, 분석 및 게시 경계에서 확인합니다. 읽는 도중 파일 식별자, 크기 또는 수정 시간이 바뀌면 해당 파일을 진단으로 기록합니다.

## 3. 보고서

먼저 `manifest.json`의 `analyzerVersion`, `schemaVersion`과 `ruleCatalogVersion`을 확인합니다. `analysisStatus`는 게시 전 분석 상태이고 `status`는 전체 게시 상태입니다. `PARTIAL`이면 진단과 산출물별 상태를 확인하세요. 일부 산출물 작성 실패 시 성공한 파일과 manifest를 게시하고 3을 반환합니다. `outputs`의 `FAILED`에는 해시 대신 실패 원인을 기록하며 그 파일이 실제로 존재하면 무결성 오류입니다. manifest를 작성하지 못하거나 성공한 산출물이 없으면 4로 종료합니다. 정상적인 대상 설정의 목록/null이나 일부 미지원 파일은 해당 범위의 부분 분석 진단으로 처리합니다. 분석기 내부 오류는 안전한 오류 코드와 종료코드 4로 표시하며 완료 manifest를 위조하지 않습니다. 기존 결과는 보존합니다.

| 선택 | 파일과 용도 |
|---|---|
| 공통 | `manifest.json`은 결과 목록과 해시, `diagnostics.json`은 진단 위치·원인·조치, `analysis.log`는 분석 요약과 출력 실패 수를 기록합니다. |
| `xlsx` | `01-API-Analysis.xlsx` 한 파일, `API 통합 분석` 한 시트, 18개 고정 열. 실제 API당 한 행. |
| `json` | `analysis-result.json`에 구조화된 전체 분석 값, 기존 안정 ID와 표시 ID 대응 및 관계를 제공합니다. |
| `html` | `index.html`을 브라우저에서 열어 오프라인으로 조회합니다. |
| `openapi` | `openapi.json`에 확인된 소스 기반 명세 후보를 제공합니다. |
| `postman` | `postman_collection.json`과 `postman_environment.json`은 테스트 요청과 환경입니다. 미생성 사유는 `postman-unresolved.json`에 기록됩니다. |
| 합성 요청 파일 | 지원 본문이 있으면 `API-…-request.json`, `API-…-request.form` 또는 `API-…-part-*.txt`를 제공합니다. 생성된 명령과 같은 폴더에 두세요. |

- **API 분석:** API ID, API 한글명, HTTP Method, API URI, 요청 데이터, 응답 데이터, 개인신용정보 포함 여부, 개인신용정보 항목명, DB 테이블명, DB 컬럼명, 인증방식, API 권한, API 호출 예시 (cURL), 소스 위치, API 설명, 비고1, 비고2, 비고3. 실제 요청·응답 키와 테이블별 실제 컬럼명을 열거합니다.
- **분석 근거:** 비API 및 명세 전용 항목, 보안 진단, 호출 흐름과 내부 안정 ID는 JSON 및 선택 HTML에서 확인합니다. Excel에는 추가 시트·파일을 만들지 않습니다.
- **오프라인 HTML** | `index.html`을 브라우저에서 엽니다. 목록은 모듈 경로와 API 이름을 표시합니다. 이름을 확인할 수 없는 API는 Method와 경로로 찾을 수 있습니다. 소스 API 수와 필터로 보이는 전체 결과 행 수가 각각 표시됩니다. 목록 하나를 선택하면 주요 점검 결과가 먼저 열리고 **전체 분석 근거**에서 원본 분석 값과 안정 ID를 확인할 수 있습니다. 검색에는 접힌 근거도 포함됩니다.
- **Y/N/U:** Y는 정확한 필드명·호환 타입·업무 문맥 또는 명시 분류/설명에 따른 규칙 판정입니다. N은 해당 보호정보의 실제 부재 또는 충분히 분석한 비해당 범위를 확인한 경우에만 사용합니다. Excel의 개인신용정보 N은 요청·응답 전체에 해당 정보가 없다는 근거가 있을 때만 표시합니다. 미해석·미확정은 U(Excel: 판단 불가)이며 확인된 양성 항목은 Y로 보존합니다. 실제 법적 분류, 런타임 보호 여부, 인증·인가 안전성은 보장하지 않습니다.
- **판단 단위:** HTTP Method + API 경로의 각 요청·응답 선언을 독립 분류합니다. URL 문자열 전체나 API 업무명만으로 보호정보를 확정하지 않습니다. Path/Query/Header/Cookie 및 DTO의 실제 바인딩·직렬화 이름, 선언 타입, 명시 설명, 클래스 문맥, 사용자 사전을 조합합니다. `CRDT_SCR`, `LOAN_AMT`, `ACCT_BAL`, `CUST_TEL_NO` 같은 내장 축약 규칙은 호환 타입과 개인 업무 문맥이 필요합니다. 이름이 모호하거나 법인 문맥이면 U를 유지합니다. 명세만 있는 행은 실제 구현 미확인입니다. JSON의 분류 근거에서 필드명·규칙 ID·소스 위치를 확인하세요. 실제 DB 값이나 네트워크 요청은 수집하지 않습니다.

- **연결 근거** | 타입, 선택된 선언, 원본 위치 및 호출 조건으로 관계를 표시합니다. 상속·오버로드·제네릭 및 가변 인자는 변환 가능성이 확인되는 범위에서 해석합니다. 실행 순서, Bean 선택, 실제 외부 송신은 해당 범위의 진단을 확인하세요.
- **Spring 구현 후보** | 인터페이스의 구현 후보에 소스의 `@Primary`, `@Qualifier`, 프로필과 조건 선언을 표시합니다. 직접 참조한 필드와 단일 생성자의 첫 문장에서 매개변수를 `final` 필드에 직접 대입하는 패턴에서 주입 한정자를 대조합니다. 등록·활성화와 실제 Bean 선택은 운영 설정에서 확인하세요.
- **MyBatis 데이터소스** | XML 설정의 매퍼 `resource`가 같은 모듈의 `src/main/resources` 아래 매퍼를 정확히 가리키면 `sqlShapes[].dataSources`에 환경별 ID와 근거가 기록됩니다. 선언상 기본 환경은 `configuredDefault`로 표시합니다. 동일한 테이블명도 환경별로 다른 테이블 ID를 사용합니다. 동적 설정과 실제 연결 정보는 진단에서 확인하세요.
- **요청량 제한** | `RATE_LIMIT`은 지원되는 Resilience4j 선언을 관찰 근거로 기록합니다. 운영 프로필, 프록시, Gateway와 업무별 제한 정책에서 실제 적용 범위와 초과 응답을 확인하세요.

### JSON 구조와 호환성

연동 도구는 `schemaVersion`을 먼저 확인하고 지원하는 값에 맞춰 읽습니다. 보고서의 실제 스키마 값은 manifest와 JSON에서 확인하며 `analyzerVersion`은 JAA 제품 버전입니다. 출력의 언어 또는 행 순서가 바뀌어도 관계를 연결할 때는 원본 ID를 사용하세요.

| 키 | 형식과 용도 |
|---|---|
| `records` | 레코드 배열. `fields`는 기존 분석 표시 키의 문자열 값(18열과 동일한 스키마가 아님), `items`는 키별 문자열 배열, `facts`는 선언·흐름·SQL·호출·정책 근거의 구조화된 묶음. API의 `mappingConditions`와 로컬 명세의 `specSecurity`도 `facts`에서 확인 |
| `records[].apiOverview` | 실제 API의 표시 ID와 18열 업무 값. Excel의 생략 표시에서 가리키는 필드의 전체 안전한 문자열을 제공 |
| `records[].facts.apiBoundary` | 소스의 요청·응답 형태, 인증 방식·권한, 명세 일치 판정 및 호출 생성 보류 여부. OpenAPI의 `x-jaa-api-boundary`에도 같은 근거를 제공 |
| `detailRecords` | 상세 레코드 배열. `id`, `entryId`, `sheet`, `kind`, `cells`, `source`로 상세 행과 통합 값의 출처를 연결 |
| `symbols`, `javaBodyCoverage` | 선언 심볼 배열과 `symbolId`로 연결되는 본문별 판정 배열 |
| `relations`, `reverseImpact` | 관계 배열과 영향을 받는 진입점의 역조회 배열 |
| `analysisCoverage` | 단계별 판정과 관측 건수를 담은 객체. 분모를 확정할 수 없는 경우 `stages[].expected`는 `null` |
| `requestCounts`, `records[].requestStatus` | 요청 샘플의 상태별 건수와 각 API 또는 명세 전용 레코드의 상태 |
| `ruleCatalog`, `ruleCatalogDetails`, `diagnosticsFile` | 기본 설정에서도 규칙 목록과 규칙별 근거 유형·위험도·개선 안내를 확인. 진단 파일 참조를 따라 분석 제한과 사용자 조치를 확인 |

동일 스키마를 읽는 도구는 필요한 키와 형식을 확인하고 추가 키를 허용하는 방식으로 연동할 수 있습니다. `displayFields`와 `displayCells`는 선택 표시 데이터입니다. 안전하게 해석할 수 없는 값은 해당 근거와 신뢰도 및 진단을 함께 확인하세요.

### 보고서 무결성 검증

보고서 폴더를 전달·백업한 뒤 또는 파일 편집 여부를 확인하려면 다음 독립 명령을 실행합니다. 분석 원본 프로젝트나 인터넷, 별도 도구가 필요하지 않습니다.

```powershell
java -jar java-application-analyzer-0.1.0.jar --verify-report "C:\review\jaa-result"
```

| 종료 코드 | 의미 및 조치 |
|---:|---|
| 0 | manifest의 성공 파일 SHA-256 일치 및 실패 항목의 부재 확인. 부분 게시나 분석 합격과는 별개 |
| 3 | 파일 누락·변경 또는 읽기 실패. 원본 백업/새 분석 결과 확인 |
| 2 | 경로 또는 manifest 형식 오류. 정상 생성된 결과 폴더 확인 |

Excel에서 검토 의견을 작성하고 저장한 파일도 원래 해시와 달라지는 것이 정상입니다. 원본과 검토용 복사본을 구분하여 보관하세요. manifest 자체를 신뢰할 수 있는지, 전자서명, 목록에 없는 추가 파일 일반 및 분석 정확성은 검증하지 않습니다. manifest는 10 MiB 이하의 지원 JSON 형식이며 경로 이탈·중복·링크는 거부합니다. 악의적 동시 파일 교체에 대한 OS 수준 격리는 제공하지 않습니다.

## 4. API 테스트

`--base-url` 미지정 시 `{{baseUrl}}` 주소 템플릿을 제공합니다. `postman_collection.json`에서 모듈·업무 폴더를 열고 Method와 경로로 요청을 찾습니다. 요청 설명에서 API ID와 모듈 근거를 확인할 수 있습니다. Collection과 `postman_environment.json`을 가져와 비어 있는 주소 및 인증 변수에 테스트 값을 직접 설정합니다. 실행 템플릿이 빠진 항목과 이유는 `postman-unresolved.json`에서 확인하세요.

설정 파일에서 정적으로 읽은 `server.port`와 `server.servlet.context-path`는 모듈·프로필·출처별 호출 주소 후보입니다. `--base-url`을 지정한 경우 해당 값을 사용하며 소스의 context path가 자동으로 덧붙지 않습니다. 실제 활성 프로필과 주소는 테스트 환경에서 확인하세요.

`requestCounts`의 `generated`는 합성 요청 생성, `partial`은 인증 같은 추가 정보가 필요하거나 일부 요청 정보만 구성된 경우, `unavailable`은 합성 요청을 구성할 근거가 부족한 경우입니다. 세 값의 합계는 소스 API 수입니다. `specOnly`는 소스가 대조되지 않은 명세 전용 건수입니다. `requestCount`는 구성된 Postman 템플릿 수이며 추가 정보가 필요한 템플릿도 포함합니다. 실제 파일의 게시 상태는 `outputs`에서 확인하세요.

소스의 접근 차단 또는 해석하지 못한 인증·권한 조건이 있으면 실행형 cURL과 Postman 요청 생성을 보류합니다. Excel과 JSON의 요청·응답 구조 및 OpenAPI의 선언 근거는 계속 확인할 수 있습니다. 같은 실행의 `postman-unresolved.json`에서 사유와 안정 API ID를 확인하세요.

여러 Spring 경로를 한 메서드에 선언하면 매핑별로 인자 바인딩을 확인합니다. 선택적 `@PathVariable`이 없는 경로에서는 참조형의 `null`, `Optional.empty()`, 기본형 `boolean`의 `false`를 구분합니다. Spring 기본 바인딩으로 값을 받을 수 없는 기본형 및 필수 변수 누락은 API를 유지하면서 실행 요청을 보류합니다. 변수가 들어가는 경로의 OpenAPI 경로 파라미터에는 `required: true`를 사용합니다.

OpenAPI는 확인된 위치와 타입에 `Min`·`Max`의 수치 범위, `Size`의 문자열 길이 또는 항목 개수, `Email` 형식을 투영합니다. 인식 가능한 요청·응답 선언과 명시 매체에서 확인된 필수 여부를 함께 확인하세요. 검증 그룹의 실제 실행과 사용자 검증기는 운영 환경에서 별도로 확인해야 합니다.

선언된 요청 기본값은 JSON의 구조화된 필드 근거와 OpenAPI `schema.default`에서 합성 테스트 값과 구분해 확인합니다. 타입 해석이 불가능하거나 민감한 기본값은 원문을 출력하지 않습니다.

Spring의 `Optional<T>` 바인딩은 내부 전송 타입과 필수 여부를 따로 표시합니다. 해석된 경로 템플릿의 변수는 OpenAPI에서 필수입니다. 소스와 로컬 명세의 제약을 모두 만족하는 합성값을 확인한 경우에만 사용하며, 미확정 인증 계약과 충돌하는 제약은 호출 준비 상태에서 확인할 수 있습니다.

GET 및 기타 지원 요청은 Excel의 API 호출 예시 (cURL)을 사용하되 테스트 서버, 인증, 업무 데이터 및 부작용을 먼저 검토합니다. POST 등 JSON 본문이 있는 Windows PowerShell 명령은 생성된 `API-…-request.json`이 있는 출력 디렉터리에서 실행합니다. 자동 실행 기능은 없습니다. GET도 데이터 변경이나 외부 송신이 발생할 수 있습니다.

명시적 단일 `application/x-www-form-urlencoded`는 단순 RequestParam 및 공개 setter가 있는 단순 ModelAttribute를 지원합니다. 반복 필드의 순서와 UTF-8 인코딩을 보존하며 Windows 명령은 생성된 `API-…-request.form`을 참조합니다. 명시적 단일 `multipart/form-data`는 단순 텍스트와 MultipartFile 바인딩을 지원하며, 원본 파일 대신 제품이 생성한 `API-…-part-*.txt`만 사용합니다. Postman에서는 파일 위치를 직접 선택하세요. cURL은 생성 파일이 있는 출력 폴더에서 실행해야 합니다. 실제 파일 내용/크기 제약과 업무 데이터는 테스트 담당자가 확인합니다. 복합 객체 Part, 이름 충돌, 미확인 인용 및 복합 미디어 조건은 실행 샘플을 차단합니다.

주소 또는 Header 환경 변수가 비어 있으면 `API 호출 예시 (cURL)` 셀에 `# 템플릿` 안내와 `# curl` / `# curl.exe` 명령을 제공합니다. 전체 줄이 주석이므로 그대로 붙여 넣어도 실행되지 않습니다. 필요한 `{{baseUrl}}` 및 `{{header_...}}` 값을 안전한 테스트 값으로 바꾸고 셸 인용을 확인한 뒤 주석을 해제해야 합니다. 인증정보를 소스나 보고서에 저장하지 마세요. Header 값의 따옴표·줄바꿈 등을 무조건 삽입하면 안 됩니다.

`consumes` / `produces`가 정확히 `application/json`인 단일 리터럴(또는 해당 한 값 배열)이고 분석된 구조가 존재할 때 OpenAPI 표준 `requestBody` 또는 `responses.default.content`의 후보를 생성합니다. 실제 HTTP 상태 코드나 인증 스킴을 임의 생성하지 않습니다. 명시적 단일 Form/Multipart의 지원 구조도 표준 `requestBody` 후보로 출력합니다. 다른 미디어·복수/동적 조건, 복수 `RequestBody` 선언은 샘플 불가로 표시합니다.

Spring의 `params` 조건은 실제 바인딩 위치에서 확인합니다. Form 또는 Multipart에서 충족한 조건은 필수 Query로 중복 표시하지 않습니다. 매핑이 입력 부재를 요구하면 선택적 인자라도 해당 타입과 기본값으로 바인딩할 수 있는지 확인하고, 변환이 불가능하거나 불명확하면 요청 생성을 보류합니다.

클래스와 메서드의 매핑 조건은 선언 위치와 함께 보존합니다. 같은 모듈의 동일 경로와 Method가 서로 다른 리터럴 쿼리 또는 헤더 동등 조건으로 구분되고 조건을 안전하게 구성할 수 있으면 별도 요청을 생성합니다. 비밀이 아닌 확정 헤더값은 요청에 표시하며, 사용자 입력이 필요한 헤더는 빈 변수로 제공합니다. 그 밖의 경로 충돌과 ANY·특정 Method 중첩은 자동 샘플을 차단합니다. OpenAPI에서 표현할 수 없는 조건이나 복수 오퍼레이션은 `x-jaa-*` 및 진단에서 확인하세요. 선언의 후행 슬래시는 유지합니다.

Spring의 매핑 파라미터 조건은 Query와 지원하는 Form·Multipart 텍스트 파라미터를 함께 확인합니다. 금지된 선택 본문 항목은 전송에서 생략하고, 필수 항목과 충돌하거나 값의 변환을 확인할 수 없으면 요청을 보류합니다. cURL이나 Postman이 자동으로 추가하는 헤더의 부재를 보장할 수 없는 경우도 보류 사유에 표시합니다. 로컬 명세의 숫자 제약이 지원 범위를 벗어나면 해당 요청만 보류하고 다른 API의 결과를 보존합니다.

`report.language: en`을 선택하면 Excel 시트와 헤더, HTML UI, 호출 준비 상태 및 지원 내장 가이드가 영어로 표시됩니다. JSON의 안정 키와 ID는 동일하며 `displayFields`, `displayCells`, `sheetDisplay`를 표시용으로 사용합니다. 소스에서 읽은 업무명과 주석, 동적 근거 및 일부 진단은 원문을 유지합니다. `report.language: ko`가 기본입니다. 다음 설정으로 영어 보고서를 생성할 수 있습니다.

```yaml
report:
  language: en
```

이 내용을 `english.yml`로 저장하고 `java -jar build/libs/java-application-analyzer-0.1.0.jar -s src/test/fixtures/sample-app -o demo-en -c english.yml`로 실행합니다. 기존 출력 폴더가 없어야 합니다.

## 5. 오류 해결

`JAA_INPUT` 다음의 원인 코드를 확인합니다. `SOURCE_MISSING`은 입력 경로의 존재 여부, `SOURCE_FILE`은 프로젝트 폴더 지정 여부, `SOURCE_LINK`는 상위 폴더까지의 링크 여부를 확인하세요. `ACCESS_DENIED`는 접근 권한을 점검합니다. `OUTPUT_OVERLAP`, `OUTPUT_TYPE`, `OUTPUT_NOT_EMPTY`에는 입력 트리 밖의 새 폴더를 지정하세요. `PROFILE`, `FORMAT`, `REPORT`는 `--help`에 표시된 값으로, `CONFIG`는 `--init-config`로 만든 새 파일과 대조하여 수정합니다.


| 종료 코드 | 의미 | 조치 |
|---:|---|---|
| 0 | 도움말, 진단 없는 미리보기 또는 설정된 분석 범위 처리 완료 | 결과 범위 확인 |
| 2 | 입력·옵션·출력 경로 오류 | 올바른 옵션, 새 경로, 접근 권한 확인 |
| 3 | 부분 분석 또는 일부 산출물 게시 실패 | 진단과 미해결 항목, manifest의 산출물별 상태 확인 |
| 5 | 완전 분석 범위의 명시 정책 실패 (단순 HostnameVerifier 확인 결함으로 실제 검증) | 정책 및 진단 확인 |
| 4 | 내부 오류 또는 치명적인 탐색·출력 오류 | 오류 코드와 실패 단계 확인, 필요한 권한·공간·JDK 점검 |
| 130 | 완료 표식 게시 전 Ctrl+C 또는 협력적 취소 | 실행이 끝난 뒤 새 경로에서 재시도 |

Windows에서는 Excel과 같은 일반 사용자 권한으로 JAA를 실행하세요. 관리자 콘솔에서 생성된 폴더의 소유자가 Administrators 그룹이면 일반 권한의 Excel에서 파일이 있어도 찾을 수 없다고 표시될 수 있습니다. 사용자와 폴더 소유자를 확인하고 일반 콘솔에서 새 출력 경로로 다시 실행하세요. 보고서 폴더를 전체 사용자에게 공유하지 마세요.

정상 취소는 이번 실행이 소유한 임시 파일을 정리합니다. `JAA_OUTPUT_CLEANUP`이 표시되면 출력 경로의 잔여물을 확인하고 새 경로에서 재실행하세요. 운영체제가 JVM 정리 시간을 주지 않는 강제 종료에서는 임시 파일이 남을 수 있습니다. 새 산출물은 파일시스템이 지원하는 소유자 전용 권한으로 생성하며, 지원 여부는 권한 진단으로 확인할 수 있습니다.

`JAA_FATAL`은 내부 오류가 발생한 단계와 함께 표시됩니다. 해당 실행에 완료 manifest가 없으면 그 결과를 사용하지 마세요. 오류를 전달할 때는 코드, 단계, 버전 및 민감정보를 제거한 재현 조건을 사용하세요.

`JAVA_PARSE`는 소스 구문 오류/파싱 제한, `SQL_XML_PARTIAL`은 안전 XML 제한/파싱 실패, `JAVA_FLOW_COVERAGE`, `JAVA_DECLARATION_COVERAGE`, `JAVA_INITIALIZER_COVERAGE`, `JAVA_UNIT_COVERAGE`는 파일·선언·본문의 미해결 범위, `INPUT_SEMANTICS_UNRESOLVED`는 의미 분석 근거가 없는 입력을 나타냅니다. `CONFIG_ENDPOINT_UNRESOLVED`는 대상 애플리케이션 설정에서 포트나 컨텍스트 경로를 확정할 수 없는 선언을 가리킵니다. 확인된 다른 선언은 계속 분석합니다.

## 6. 보호정보와 로컬 명세

DTO는 공개 필드, 지원되는 JavaBean 접근자, record 구성 요소 및 명시적인 Jackson 속성 선언을 요청·응답 방향별로 분석합니다. 내부 필드는 Java 선언과 Heap 분석에 유지합니다. 제한된 상속, 구체 제네릭, 선언 범위의 중첩 enum, 배열·컬렉션을 지원합니다. 접근자나 명시 가시성 선언이 없는 비공개 필드에는 기본 JSON 속성을 부여하지 않습니다. 사용자 정의 직렬화, 미확정 생성 코드, 이름 충돌 및 해석되지 않은 타입은 수동 검토가 필요합니다.

요청과 응답을 별도로 분석합니다. 선언 이름과 `@RequestParam` 등 실제 바인딩 이름, `@JsonProperty` 직렬화 이름·방향, 타입, `@Schema` 설명, Javadoc, 사용자 사전을 확인합니다. 예: `creditScore:int` → 개인신용정보 Y 및 개인정보 Y; `creditScoreEnabled:boolean` → 포함 확정 없음; 법인 계좌나 불명확한 `id` → U. 보호 처리 및 실제 값은 별개이며 수집하지 않습니다.

업무·데이터 명칭은 일치하는 명세와 소스의 단서를 비교합니다. 소스에서는 Swagger 문서 어노테이션과 고유하게 해석된 사용자 정의 명칭 어노테이션을 먼저 읽고, Javadoc이나 선언 바로 앞 주석을 확인합니다. 예를 들어 직접 선언한 `@interface BusinessName { String value(); }`의 `@BusinessName("계좌 조회")`를 사용할 수 있습니다. 명시 정보가 없으면 `dictionary`의 전체 키를 먼저 찾고 camelCase·snake_case 이름의 구성 요소도 비교합니다. 사전 기반 명칭은 추론임을 표시합니다. 명세와 소스가 다르면 `SPEC_DIFF`의 비교 근거를 확인하세요.

원본 전달, 평문, 복호화, 암호화와 인코딩 등을 경로별로 기록합니다. 지원되는 표준 `Cipher` 호출에서는 지역 객체와 별칭의 초기화 모드를 분기별로 추적합니다. 확인된 평문·복호화 결과가 보호정보 분류와 함께 응답·SQL 저장·HTTP 본문에 도달하면 해당 평문 판단에 `Y`를 표시합니다. 평문 경로의 부재가 입증된 경우에만 `N`을 표시하며, 원본 상태와 미해결 경로는 `U`로 표시할 수 있습니다. Base64 인코딩과 HTTPS 전송 선언은 데이터 자체 암호화의 근거로 사용하지 않습니다.

`openapi*.json/yml/yaml`, `swagger*.json/yml/yaml`, `api-docs*.json/yml/yaml`을 대상으로 로컬 명세를 읽습니다. 소스와 동일 모듈·Method·경로에서 이름·용도·타입·필수 선언을 비교합니다. 예제값은 복제하지 않으며 원격 또는 루트 밖 `$ref`는 접근하지 않습니다. 동일 문서 포인터, 탐색 허용 목록에 있는 JSON/YAML 파일의 단순 상대 경로와 JSON Pointer, 단순 객체와 배열을 제한 지원합니다. 순환 참조·URI 인코딩·미지원 문법은 진단으로 기록합니다. 로컬 PathItem 참조와 객체 allOf의 제한 필드 합성을 지원합니다. OpenAPI 3.1의 단순 스칼라 `const`와 타입이 확인된 스칼라 `allOf`는 소스 제약과 교집합에서 값을 선택합니다. 모순이나 미지원 제약(예 `multipleOf`)이 있으면 실행 요청을 생성하지 않습니다. oneOf/anyOf의 스칼라 열거형 대안에서 유효한 합성값을 선택할 수 있습니다. oneOf 값은 정확히 한 대안에 속해야 합니다. 복합 대안은 대안별 필드 후보와 공통 필수 여부를 보존합니다. 요청 참조나 제약이 미해결이면 실행 요청 생성을 중단하고, 응답에만 있는 미해결 참조는 응답 진단에 기록합니다. 스칼라 본문은 $ 경로로 표시합니다. 타입 충돌, 추가 제약, 가변 속성, 참조 형식 및 중복 경로는 미해결을 진단합니다. 비밀값 형태의 경로·필드명은 원문 대신 안전한 진단을 출력합니다. 명세 전용 API는 JSON에 별도 레코드로 기록하며 요청을 자동 생성하지 않습니다.

로컬 명세의 전역 인증 요구와 오퍼레이션 재정의는 소스의 필터·메서드 선언과 별도로 확인합니다. 복수 명세의 인증 근거가 다르면 출처별 선언을 보존하고 자동 실행 샘플을 차단합니다. HTTP Basic·Bearer와 지원 API Key 스킴의 선언은 OpenAPI에 반영합니다. Postman에서 지원하는 인증 헤더는 비어 있는 사용자 변수로 입력하며 복합 인증이나 확인되지 않은 입력 위치는 수동 검토 대상으로 표시합니다. 실제 필터 활성화나 인증 성공은 별도 확인이 필요합니다.

## 7. 설정 및 규칙

```bash
java -jar build/libs/java-application-analyzer-0.1.0.jar --init-config -o ./jaa.yml
```

생성된 설정을 분석 루트 `jaa.yml`에 두거나 `--config`로 지정합니다. 전역 `~/.jaa/config.yml` → 루트 → 명시 → CLI 순으로 적용합니다. 잠긴 보안 규칙은 하위 설정에서 비활성화·위험도 하향·예외 지정할 수 없습니다. 충돌 시 `JAA_POLICY_LOCK_CONFLICT`(종료 2)로 중단하므로 전역·루트·명시 설정의 충돌을 수정하세요. 예외의 `reference`, `registeredBy`, `approvedBy`는 선택 문자열입니다. 등록·승인자 원문은 보고서에 복제하지 않고 지정 여부만 기록하며, 실제 인증을 의미하지 않습니다. 참조·사유는 민감값 보호 처리를 거칩니다. 해당 값의 원문에 실제 비밀이나 개인정보를 넣지 마세요. 예외는 대상 조건 AND, 날짜 UTC 기준이며 만료 후 다시 활성 상태가 됩니다. 원본 이슈를 삭제하지 않습니다. 같은 이슈가 복수 API에 연결되면 프로젝트 고유 집계는 1건입니다. 하나라도 활성 범위가 있으면 프로젝트에서도 활성으로 계산합니다. 원본 위험도와 재정의한 유효 위험도를 구분하며 복수 예외 충돌 시 활성 상태를 유지합니다. manifest의 `policySummary`에서 적용·미매칭·만료 예외 ID를 확인할 수 있습니다. 미매칭은 부분 분석에서 근거가 없다는 의미입니다. 제한 YAML 문법입니다. `privacy.rules` 및 `privacy.transforms`는 선언형 정책만 지원하며 실행 모델은 지원하지 않습니다. 비밀값·실제 데이터·민감한 사유 원문을 설정에 넣지 마세요.

| 분석 설정 | 기본값 | 허용 범위 |
| --- | ---: | ---: |
| `analysis.maxFileBytes` | 10,485,760 | 1~10,485,760바이트 |
| `analysis.maxDepth` | 128 | 1~128 |
| `analysis.maxCallDepth` | 32 | 1~64 |
| `analysis.maxPathsPerEntry` | 1,000 | 1~1,000 |

manifest의 `effectiveSettings`에서 보호 처리된 적용값과 `DEFAULT`, `GLOBAL`, `ROOT`, `EXPLICIT`, `CLI` 출처를 확인합니다. 주소, 사용자 조건, 예외 사유 원문은 출력하지 않습니다. `--list-rules`로 규칙 ID를 확인하고 JSON의 `ruleCatalogDetails`에서 적용 기술, 근거 유형, 기본·유효 위험도, 예상 영향, 개선·대안·검증 방법을 확인하세요. 적용 가능한 규칙에 공식 기준과 버전을 제공합니다. [MITRE CWE](https://cwe.mitre.org/data/archive.html) · [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) · [SEI CERT Java](https://www.sei.cmu.edu/library/the-cert-oracle-secure-coding-standard-for-java/) · [KISA 소프트웨어 개발보안 가이드](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=5)

### 사용자 정의 보안 검토 규칙

`security.rules`는 대상 코드를 실행하지 않는 선언형 검토 정책입니다. 다음 설정은 외부 타입의 정확한 선언형 수신자에 대한 메서드 호출 후보를 검출합니다. 실사용 전 타입과 정책을 조직 기준에 맞게 바꾸세요.

```yaml
security:
  rules:
    - id: USER_REVIEW_SEND
      kind: method
      owner: example.gateway.Client
      method: send
      invocation: INSTANCE
      arity: 1
      severity: HIGH
      reason: '송신 경계 점검 대상'
      impact: '인가 및 데이터 최소화 점검 필요'
      fix: '승인된 어댑터 사용'
      alternative: '불필요한 호출 제거'
      example: '전용 어댑터 사용'
      check: '호출 선언과 접근 경계 확인'
```

| kind | 추가 필수 키 | 매칭 범위 |
|---|---|---|
| `method` | `owner`, `method`, `invocation`, `arity` | 정확한 수식 타입과 직접 호출, `STATIC` 또는 `INSTANCE`, 0~64개 인자 |
| `field` | `owner`, `field`, `type` | 정확한 선언 클래스·필드명·타입 |
| `config` | `key`, `value` | 지원 설정 파일의 지정 키와 문자열 값 비교 |

공통 필수 키는 `id`, `kind`, `severity` 및 여섯 안내문(`reason`, `impact`, `fix`, `alternative`, `example`, `check`)입니다. ID는 `USER_` 뒤 영문 대문자 시작, 이후 대문자·숫자·밑줄 0~55자입니다. 최대 256개 규칙과 각 안내문 200자 제한을 적용합니다. 중복 ID, 내장 정책 ID 충돌, 알 수 없는 키 및 스크립트는 거부합니다. `security.rules` 리스트는 하위 계층이 지정하면 교체되며, 조직 잠금 규칙의 삭제·재정의·위험도 하향·비활성화·예외 처리는 거부합니다. 규칙과 가이드에는 실제 비밀값을 넣지 마세요. 사용자 가이드는 작성 언어 그대로 유지됩니다.

```powershell
java -jar build/libs/java-application-analyzer-0.1.0.jar --list-rules -s "C:\projects\my-app"
```

`--list-rules` 단독은 내장 규칙, `-s`와 함께 사용하면 유효 사용자 규칙도 표시합니다(`-c`, `--global-config` 선택 가능). 사용자 규칙은 의심 후보로만 보고하며 실제 취약점 확인이나 일반 데이터 흐름 DSL을 제공하지 않습니다. 복합 수신자·상속 해석·동적 설정은 미확인입니다. 비활성 정책과 미검출은 안전 판정을 의미하지 않습니다.

### 선언 위치로 예외 범위 좁히기

```yaml
security:
  exceptions:
    - id: EX-HEALTH-DIGEST
      rule: WEAK_DIGEST
      method: GET
      path: /health
      file: src/main/java/sample/Service.java
      className: sample.Service
      methodSignature: 'work(String)'
      type: accepted-risk
      reason: 합성 예시 — 실제 업무 검토 사유로 변경
```

`className`은 패키지를 포함한 정확한 선언 이름, `methodSignature`는 클래스와 함께 지정하는 소스 선언 시그니처입니다. 매개변수 이름을 제외하고 타입을 적습니다(예: `work(int,String[])`; 가변 인자는 배열 표기, 제네릭 구분 쉼표 뒤 공백 없음). 소스의 타입 이름 표기를 사용하며 임의로 완전 수식 이름으로 치환하지 않습니다. 파일은 프로젝트 루트 상대 경로입니다. `apiId`, `findingId`, `sqlId`도 보고서의 정확한 ID로 지정할 수 있습니다. 모든 조건이 일치해야 하며 클래스/메서드는 호출자가 아니라 이슈 발생 선언 위치입니다. XML·설정 및 미확인 선언에는 알 수 없는 클래스/메서드 조건을 적용하지 않습니다. 같은 클래스 이름이 여러 모듈에 있으면 파일 조건으로 구분하세요. 동일 예외 대상의 복수 유효 정책은 충돌로 활성 상태를 유지합니다. JSON `facts.findings`에서 원본 위험도와 `sourceScope`, `facts.policyDecisions`에서 연결 범위별 유효 위험도·활성 여부·매칭 ID를 확인합니다.


### 기업별 보호정보 사전 및 함수 등록

`jaa.yml`에 다음과 같이 추가합니다. 실제 데이터나 비밀값을 입력하지 않습니다.

```yaml
schemaVersion: 1
privacy:
  rules:
    - id: CREDIT-CUSTOM
      field: risk_rank
      type: int
      context: Api
      kind: CREDIT
  transforms:
    - id: MASK-CUSTOM
      owner: external.Masker
      method: protect
      inputType: String
      returnType: String
      state: MASKED
```

- `rules`: 실제 바인딩/직렬화/선언 이름의 정규화된 정확한 비교 및 스칼라 타입 비교. `context`는 선택 클래스 문맥 토큰이다. `kind`는 `PI`, `CREDIT`, `SENSITIVE`, `UNIQUE`, `AUTH` 중 하나이다. 내장 분류를 하향하지 않고 `USER-POLICY-<id>` 근거를 추가한다.
- `transforms`: 완전한 클래스명, 메서드명, 단일 인자·반환 스칼라 타입, 호출 방식(`invocation: instance` 기본 또는 `static`)을 선언한다. `state`는 `ENCRYPTED`, `DECRYPTED`, `MASKED`, `HASHED`, `TOKENIZED`, `ENCODED` 중 하나이다. 등록만으로 실제 보호가 확인되는 것은 아니다. `UNKNOWN`과 기대 상태를 함께 기록한다. 해석 가능한 소스 구현을 우선한다.
- 상위 설정의 목록은 하위 설정에서 목록 단위로 교체한다. 중복 ID/시그니처, 알 수 없는 키, 정규식·실행 스크립트 및 지원하지 않는 타입은 `JAA_CONFIG_INVALID`로 거부한다.

```bash
java -jar build/libs/java-application-analyzer-0.1.0.jar -s ./my-app -c ./jaa.yml -o ./review-policy
```

등록 정책은 실제 함수 실행이나 보안 효과의 검증을 대신하지 않는다. 분류 Y도 법적 판정은 아니다.

## 8. 지원 한계

분석은 읽을 수 있는 소스와 정적 선언의 범위에서 수행됩니다. 운영 프로필, 외부 상속·구현, 런타임 Bean 선택, 동적 코드, 실제 접근 권한과 네트워크 송신은 별도 검토가 필요합니다. 소스가 부족하거나 해석 한도에 도달하면 진단의 파일·라인과 단계별 근거를 확인하세요. 보고서를 공유할 때는 소스에서 가져온 설명과 식별자를 포함한 공개 범위를 검토하세요.

현재 버전은 의존성 CVE 데이터베이스 조회·매칭 또는 실시간 취약점 갱신을 지원하지 않습니다. 내장 정적 규칙과 확인된 근거로 검토 후보를 제공합니다. 최신 CVE 및 실제 기준 준수 여부는 별도 검증해야 합니다.

## 9. 정적 SQL·설정 및 외부 연계

- MyBatis Mapper의 namespace/id, `include`, `resultMap`, 동적 태그와 명시적인 SQL 어노테이션을 읽습니다. JDBC는 Statement의 수신 타입이 확인되면 필드 대입, 지역 별칭, 반환값, 연쇄 호출에서 SQL 인자에 도달하는 흐름을 연결합니다. PreparedStatement의 값 바인딩과 SQL 문자열 조립을 구분합니다. JDBC·JPA의 선언을 DDL과 함께 사용해 확인된 컬럼과 테이블의 조회·쓰기·조건·조인 역할을 확인할 수 있습니다.
- 확인된 `JdbcTemplate` 인자와 `PreparedStatement`의 지원 위치 바인딩은 SQL의 원문 `?`와 순번을 기준으로 요청 원천에 연결합니다. `facts.sqlCalls`에서 준비·바인딩·실행 후보를 구분합니다. SQL 투영 일부가 미확정이어도 독립적으로 확인된 조건 컬럼과 바인딩은 보존합니다. DDL의 지원 `CREATE TABLE`, 인라인 주석 및 `COMMENT ON TABLE/COLUMN` 설명은 모듈·스키마·선언 근거를 함께 사용합니다.
- 요청 원천은 해석된 Java 인자와 명시적인 `@Param`을 거쳐 SQL 컬럼에 연결됩니다. `#{…}` 값 바인딩과 `${…}` 문자열 치환은 별도 목적지입니다. 동적 테이블, 모호한 별칭, 런타임 SQL과 연결되지 않은 Mapper는 근거와 함께 남습니다.
- 공식 MyBatis DTD 참조는 원문 라인을 보존하는 방식으로 처리합니다. 외부 DTD와 엔티티 요청은 차단됩니다. Spring 설정은 선언 위치에서 확인하며 중복 키와 프로필 합성이 불명확한 경우 진단합니다.
- Feign, RestTemplate, RestClient, WebClient와 Java HTTP 클라이언트의 지원 선언을 확인합니다. 확인된 HTTP Method와 주소 후보, 송수신 방향, 요청 원천 및 전송 구간을 기록합니다. RestTemplate 주소는 선언을 확인할 수 있는 문자열 필드 상수와 상수 연결도 해석합니다. 동명 지역 변수나 파라미터가 필드를 가리면 해당 지역 값의 근거를 사용합니다. 주소 후보에는 사용자 정보, 쿼리, 프래그먼트와 민감할 수 있는 경로를 표시하지 않습니다. HTTPS 선언과 실제 TLS 적용, 데이터 자체 암호화 상태는 각각 확인해야 합니다.

## 10. Excel 검토 순서와 사용성

첫 행에 18개 헤더, 다음 행부터 실제 API만 한 행씩 표시합니다. 필터로 개인신용정보 포함 여부와 URI를 찾고 요청·응답 키 및 DB 테이블·컬럼을 확인합니다. `path.id`, `body.items[].amount`처럼 실제 전송 경로를 사용합니다. `$`는 키 없는 본문입니다. `없음`, `해당 없음`, `판단 불가`는 각각 확인된 부재, 적용되지 않음, 미확정을 의미합니다. A~O는 공란 없이 표시하고 비고1~3(P~R)만 공란일 수 있습니다.

개인신용정보는 요청·응답에서 확인한 항목만 Y로 표시하고 항목명에는 해당 키만 표시합니다. DB에만 존재하는 개인신용정보는 포함되지 않습니다. 양쪽을 충분히 확인하여 해당 키가 없으면 N, 확정할 수 없으면 `판단 불가`입니다. N의 항목명은 `해당 없음`, 판단 불가의 항목명은 `판단 불가`입니다. Y와 일부 미확정이 공존하면 확인된 키는 유지합니다. 실제 운영 개인정보를 수집하지 않으며 법적 분류를 보증하지 않습니다.

Method 제한 없는 매핑은 `미지정 (ANY)`로 한 행만 표시합니다. 해석 불가능한 Method는 `판단 불가`입니다. 실제 다른 Method/경로/조건의 별도 API는 서로 다른 행일 수 있습니다. cURL 템플릿의 주석을 해제하기 전 테스트 환경, Method, 인증 및 부작용을 확인하세요.

헤더 및 API ID·한글명 열을 고정(C2)하고 모든 열에 필터를 제공합니다. 희미한 세로·가로 구분선과 세로 가운데 정렬을 적용합니다. API 한글명은 넉넉하게 표시하며 본문은 34pt 기준, 최대 48pt로 제한합니다. 열 너비는 데이터와 컬럼 성격에 맞게 제한합니다. cURL은 자동 줄바꿈으로 높이를 늘리지 않습니다. 긴 데이터는 셀 전체값을 수식 입력줄로 확인하거나 크기를 조정합니다. 물리 셀 한계 초과 시 생략 표시와 JSON의 표시 ID 참조를 확인합니다. 추가 행/시트/Excel 파일은 만들지 않습니다. 시트 최대 데이터 행 수를 초과하면 Excel 실패를 진단하고 JSON 전체를 보존합니다. 표시 ID는 실행 내 참조이며 장기 정책/비교에는 JSON의 안정 ID를 사용합니다. 소스 위치 및 API 설명은 업무 목적과 실제 처리 내용 확인용입니다. 비고1~3에는 해당 API의 주요 우려사항 또는 특이사항을 중요도 순서로 한 셀에 하나씩 표시합니다. 비고가 비어 있어도 안전함을 뜻하지 않습니다. 네 번째 이후의 이슈와 전체 근거는 기존 JSON/선택 HTML에서 확인합니다.

확정된 `null` 반환이나 본문 없는 `ResponseEntity`의 선언 필드는 스키마 후보로 보존하며 전송 필드에는 포함하지 않습니다. 미확정 경로와 요청의 보호정보는 별도로 판정합니다. HEAD의 cURL은 `--head`를 사용하며 요청 본문이 필요한 HEAD는 실행 예제 생성을 보류합니다.

Servlet, `ResponseEntity`, `@ResponseStatus`는 경로별 종료 상태에 따라 전송 가능한 본문을 표시합니다. HEAD와 1xx·204·205·304 응답에서는 선언된 반환 타입과 전송 본문을 구분합니다. Writer의 `flush()` 이후에는 추가 쓰기가 가능하지만 `close()` 이후의 쓰기는 전송 본문에 포함하지 않습니다. `resetBuffer()`는 상태 코드를 유지하며 `reset()`은 상태도 초기화합니다. 커밋 전 `resetBuffer()`, `reset()`, 오류 응답 또는 리다이렉트로 지워진 본문은 최종 전송 후보에서 제외합니다. 이미 커밋한 본문은 보존하고, 분기나 외부 호출로 최종 상태를 확정할 수 없으면 해당 근거에 판단 불가를 표시합니다. 필드명과 설명의 신용정보 의미가 충돌하는 경우에도 판단 불가와 분류 근거를 확인할 수 있습니다.

### API의 인증·인가 근거 확인

Excel의 `인증방식`은 Session, OAuth 2.0 (JWT), JWT, OIDC 로그인, HTTP Basic, API Key, mTLS, SSO, Custom 등 소스에서 확인되는 메커니즘을 표시합니다. `API 권한`은 ROLE/Authority/Scope, 인증 사용자, 전체 허용, 접근 차단 및 확인된 AND/OR 조건을 표시합니다. 단순 Authorization 헤더만으로 JWT/OAuth2를 확정하지 않으며 권한 선언이 없다는 이유로 전체 허용으로 판단하지 않습니다. 확인되지 않은 K/L은 각각 `판단 불가`입니다. 실제 운영 Bean 활성화와 접근 허용은 별개이며 JSON의 기존 내부 상태·상세 근거를 유지합니다. 로컬 명세와 구현 차이, 외부 IAM/Gateway/프로필 불명확성은 확인해야 합니다.

로컬 명세가 인증을 요구하고 대응 소스에서 공개 규칙이 확인되면 `API_AUTH_MISSING` 수동 검토 후보를 제공합니다. 공개 필터와 메서드의 권한 요구가 함께 확인된 경로는 `API_AUTHZ` 근거를 검토하세요. 의도된 공개 경로의 예외는 기존 `security.exceptions`에 근거와 범위를 기록할 수 있습니다.

| 소스 선언 | 보고서 해석 |
|---|---|
| `requestMatchers(HttpMethod.GET, "/api/public").permitAll()` | GET의 최초 인가 규칙 공개 후보. 다른 Method나 실제 접근 허용 확정이 아님 |
| `requestMatchers("/api/admin").hasRole("ADMIN")` | 역할 요구 후보 및 선언 위치 |
| `anyRequest().authenticated()` | 선행 규칙과 체인 경로에 따라 인증 요구 후보 |
| `csrf(c -> c.disable())` | 비활성 선언; 변경 Method에 의심 규칙 `API_CSRF_DISABLED` 연결 가능. 실제 CSRF 취약점 확정 아님 |
| `web.ignoring().requestMatchers("/ignored/**")` | 필터 제외 후보. 이후 인가 규칙 연결 보류 |
| `httpBasic`, `formLogin`, `x509`, `saml2Login`의 직접 기본 설정 | 적용 가능한 체인에서 HTTP Basic, Session, X.509 클라이언트 인증, SAML SSO 선언 확인 |
| `oauth2ResourceServer`의 JWT 또는 opaque token 직접 설정 | JWT와 opaque token을 별도 표시. 발급자·검증 서버 연결 및 운영 활성화는 별도 확인 |
| 직접 등록한 필터의 키 검증과 실패 종료 | 확인된 요청 헤더·Query 키를 함께 표시하고 호출 실행 보류. 키 원문은 보호 |
| `WebMvcConfigurer.addInterceptors` 또는 `FilterRegistrationBean`의 직접 등록 | 리터럴 포함·제외 경로를 연결. 확인된 키 검증은 인증 요구에 반영하고 동적 등록 또는 미해결 구현은 호출 실행을 보류 |
| Boot 기본 스캔 범위의 Servlet Filter 또는 스캔 대상 `@WebFilter` | 정적으로 연결된 적용 경로의 별도 인증 요구를 반영. 스캔 여부나 매핑을 확인할 수 없으면 적용 가능 범위를 검토 대상으로 표시 |
| OAuth 2.0 명세와 소스 Resource Server의 Scope | 방식과 공통 Scope를 대조하고 확인된 소스 조건과 명세 근거를 유지. 토큰 발급·검증 URL은 명세 근거에서 제외 |

지원 범위는 동일 발견 모듈·소스 세트의 직접 `@Bean SecurityFilterChain`, `HttpSecurity` 파라미터, 직접 람다 `authorizeHttpRequests`, 안전하게 해석되는 리터럴 경로(정확 일치/말단 `/**`), 명시 Method 및 정수 `@Order`입니다. 직접 체인형 표현식 또는 단순 독립 문장을 지원합니다. `hasRole`·`hasAuthority` 등은 안전한 식별자만 표시하고 비밀 형태 원문은 보호 처리합니다. 조건부 Bean, 순서 충돌, 동적 매처, 사용자 정의 매처, 가변 경로와 선행 정확 경로의 중첩, 해석하지 못한 DSL은 후속 규칙을 확정하지 않습니다. 구형 설정·커스텀 필터·OAuth 등은 직접 해석 가능한 명시 설정과 적용 범위만 근거로 사용합니다. 복합 체인·실제 매처 구현·서블릿 경로·Gateway·활성 프로필이 미해결이면 확정하지 않습니다. 명시적 메서드 권한 어노테이션과 체인 조건의 조합을 확인하고 AND/OR를 유지합니다. 실제 지원 세부 패턴은 해당 배포 JAR 시험 결과로 확인해야 합니다.

보안 설정 선언의 `ACCESS-...` ID는 JSON에 보존되며 `analysis-result.json`의 `SECURITY_CONFIG` 역방향 관계로 관련 API 후보를 확인할 수 있습니다. 실제 실행 권한, 객체 소유권, 세션·Cookie 인증 여부와 CSRF 적정성은 별도 검토해야 합니다. 규칙 비활성화는 의심 이슈만 제거하며 선언 근거는 유지합니다.

### 결함·의심·정책의 구분

명시적인 표준 `HostnameVerifier.verify`의 항상 참 반환과 표준 `X509TrustManager`의 빈 검증 메서드는 제한된 정적 결함 조건에 따라 확인 이슈로 기록합니다. 해당 구현의 실제 등록 여부와 운영 트래픽에서의 사용은 미확인입니다. 다른 위험 패턴은 의심 후보이며 미발견 규칙은 `NOT_ANALYZED`로 기록합니다. 지역 String 리터럴·괄호·문자열 연결·직선 대입으로 확정되는 TLS, digest, cipher, XML 접근 및 HTTP 주소의 알려진 값도 후보 검사에 사용합니다. 분기에서 변경된 값과 미확인 표현식은 추정하지 않으며 원문 값은 보안 이슈에 저장하지 않습니다. `--fail-on HIGH`는 활성 확인 결함의 위험도 기준 위반을 manifest의 `policyFailed`로 기록하지만, 부분 분석의 종료 코드 3이 우선합니다.

예외 적용과 위험도 설정은 원래 이슈를 제거하지 않습니다. Excel을 편집하면 원본 해시와 달라집니다. 분석 정책을 바꾸려면 YAML 설정을 수정합니다.

## 11. 모듈·DB 매핑·요청 제약 지원

| 분석 유형 | 현재 근거 및 제한 |
|---|---|
| Maven / Gradle | 실제 빌드 파일의 경로·명시 좌표·직접 선언 의존성. 부모 POM, BOM, 프로필, 변수, 실행 시 선택된 버전은 미확인. |
| JPA | 명시 `@Entity`/`@Table`/`@Column`, 필드 `@Id`, 기본 Repository 및 제한 단일 Entity JPQL/nativeQuery. 실제 ORM 생성 SQL은 미확인. |
| DDL | 지원 `CREATE TABLE`이 유일하게 연결되면 명시 컬럼과 정적 `SELECT *`를 보강. 지원 테이블·컬럼 주석과 출처도 확인 가능. 실제 DB·스키마·뷰 상태는 미확인. |
| 동적 SQL | `if/choose/where/set/trim`의 제한된 구조 후보 최대 32개. 조건의 실제 평가·분기 만족성은 미확인. 단순 `foreach`는 빈/한 개 이상 위치 인자 구조 후보, 실제 반복 바인딩은 미확인. |
| 제약 샘플 | 지원 `NotNull/NotBlank/NotEmpty/Size/Min/Max/DecimalMin/DecimalMax/Positive/Negative/Email/AssertTrue/AssertFalse`를 반영하는 스칼라 후보. 제한 ASCII 문자 클래스·길이 패턴은 최대 256자 합성값을 구성합니다. 원본 정규식을 실행하지 않으며 플래그·그룹·복합 패턴·충돌은 샘플 미생성. |
| 데이터 목적지 | 알려진 선언 타입과 직접 호출을 근거로 HTTP/파일/메시지/메일/캐시/DB 후보. 메서드 간 직접 인자 전달을 지원하나 실제 송신·실행·인가·검증 여부 미확인. |
| 추가 보안 후보 | 요청값이 URL·SQL·경로·명령 인자로 전달되는 흐름, 보호정보 응답, Entity 직접 바인딩. 객체 접근은 요청 식별자의 실제 원천이 호출 인자를 거쳐 SQL의 조회·수정·삭제 조건 바인딩에 도달할 때 후보로 기록합니다. 업무 적정성과 실제 인가 여부는 수동으로 확인합니다. |

`--list-rules`에서 내장 규칙과 설정된 사용자 규칙을 조회할 수 있습니다. 규칙별로 확인 결함, 의심 후보, 통제 관찰 및 미확정 상태를 구분합니다. 표준 API 탐지는 타입과 선언을 확인하며, 정규식·OGNL·대상 빌드 스크립트는 선언 분석에 한정합니다.

### SQL 방언별 시험 범위

공통 확인 구문은 `SELECT phone FROM customer WHERE id=?`입니다. 다음 결과는 합성 SQL의 정적 분석에서 확인한 범위입니다.

| 방언 | 지원 확인 | 부분 분석 | 미지원 또는 검증 범위 밖 |
|---|---|---|---|
| Oracle | 공통 조회·위치 바인딩 | `AND ROWNUM <= 1`의 의사 컬럼은 미확정으로 남기고 나머지 컬럼·바인딩은 보존 | 의사 컬럼의 실제 값과 평가 순서 |
| MSSQL | 공통 조회·위치 바인딩 | 별도 부분 처리 검증 없음 | `SELECT TOP 1` |
| MySQL | 공통 조회·위치 바인딩 | 별도 부분 처리 검증 없음 | `LIMIT 1` |
| PostgreSQL | 공통 조회·위치 바인딩 | 별도 부분 처리 검증 없음 | `::text` 형변환 |
| MariaDB | 공통 조회·위치 바인딩 | 별도 부분 처리 검증 없음 | `INSERT … RETURNING` |
| DB2 | 공통 조회·위치 바인딩 | 별도 부분 처리 검증 없음 | `FETCH FIRST 1 ROW ONLY` |

Oracle의 `ROWNUM`은 질의에서 선택되는 행의 순서를 나타내는 의사 컬럼입니다. 동명 식별자가 분석 범위의 명시 DDL에서 실제 사용자 컬럼으로 확인되면 그 선언을 연결합니다. [Oracle SQL Language Reference](https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ROWNUM-Pseudocolumn.html)

### HTML 응답과 파일 점검

| 규칙 | 탐지 조건 | 검토할 사항 |
|---|---|---|
| `XSS_HTML_RETURN` | 단일 `produces="text/html"` 및 응답 본문 선언에서 해석된 요청 문자열 원천이 원본 상태로 반환됨 | 실제 응답 매체, 출력 문맥별 인코딩 및 안전한 템플릿 사용 |
| `PRIVACY_FILE` | 보호정보로 분류된 원본 또는 인코딩된 스칼라가 `Files.write`의 바이트 내용, `Files.writeString`의 문자열 내용으로 전달됨 | 실제 저장 내용·접근 권한·보존 정책·보호 조치 |
| `PATH_INPUT` | 지원 파일 API의 경로 타입과 인자 위치가 일치함 (`Files.copy/move`의 두 경로 포함) | 허용 루트·정규화·링크·경로 검증 |

JSON 응답, MVC 뷰 이름, 복수 매체 조건, 변환 미해결 반환은 HTML 규칙에서 확정하지 않습니다. 위 세 규칙은 의심 후보이며 미탐지가 안전을 뜻하지 않습니다. `--list-rules`로 규칙 ID를 확인하고 JSON 보안 진단에서 근거와 개선안을 확인합니다. HTML 매핑의 Accept 조건을 자동 구성하지 못하므로 호출 샘플은 보류합니다. `Files.writeString`은 대상 소스 선언 분석이며 JAA 자체가 해당 Java 11 API를 실행하지 않습니다.

### 중첩 요청 DTO와 DB 컬럼 연결

예를 들어 요청 JSON의 `contact.phone_no`가 Java의 `contact.phone` 필드에 대응하고 `getPhone()`이 해당 필드를 직접 반환한다면, 다음 소스 관계를 구분해 기록합니다.

```java
// 요청 DTO의 직렬화 이름과 Java 필드 이름은 서로 다를 수 있다.
class Contact {
    @JsonProperty("phone_no")
    public String phone;
    public String getPhone() { return phone; }
}
```

| 위치 | 분석 근거 예시 |
|---|---|
| 요청 데이터 | `body.contact.phone_no` — 전화번호 분류 후보 |
| 직접 사용 | `body.getContact().getPhone()` 또는 공개 필드 직접 참조 |
| Mapper | `@Param("data")`의 Java 속성 `data.contact.phone` |
| SQL | `#{data.contact.phone}` → `MEMBER.PHONE` 등록 후보 |
| 보호 상태 | 요청 원천 ORIGINAL, 실제 DB 저장 및 보호 여부 U |

SQL 바인딩에서는 JSON 별칭이 아니라 실제 Java 속성 이름을 사용합니다. 단순 DTO, 유일한 직접 선언, 명시 @Param, 일치하는 SQL 플레이스홀더에서만 연결하며 복합 상속·직렬화 재정의·컬렉션 인덱스·동적 OGNL은 미해결입니다. getter가 고정값이나 다른 필드를 반환하거나 별칭이 충돌하면 해당 원천을 연결하지 않습니다.

지역에서 직접 생성한 단순 스칼라 필드 클래스는 직접 생성자 대입, 공개 필드, 단순 setter/getter, 같은 분기의 별칭과 직접 반환/Mapper 후보를 추적합니다. 단일 직접 setter는 필드 선언과 가려진 파라미터를 구별하며 괄호 별칭 및 반복 내 필드 변경을 추적합니다. 직접 생성자와 지역 식별자의 괄호식에서 var 추론형 별칭도 지원합니다. 표준 배열 및 명시 요소 타입의 List/Set/Collection/Iterable은 향상된 for에서 요소 원천을 [] 경로로 표현합니다. raw·wildcard·동명 사용자 컬렉션과 일반 객체 그래프는 미해결입니다. 지역 배열은 최대 256개 슬롯, 직접 초기화 또는 단일 고정 길이, 확정 정수 인덱스 읽기 및 직접 지역 배열 변수의 제한 슬롯 대입을 제한 지원합니다. 객체 참조 공유, 슬롯 교체, null 및 별칭 갱신을 추적하며 동적 인덱스·미확인 외부 호출·복합 부작용은 진단 또는 보수적 무효화로 처리합니다. 예를 들어 `LocalBean x = new LocalBean(phoneNo); LocalBean alias = x; alias.setPhone("fixed");`에서 기존 `phoneNo` 원천은 이후 getter에 연결하지 않습니다. 별칭이 지워지거나 미확인 경로로 탈출하면 원천을 보수적으로 무효화합니다. 공개 필드 또는 직접 공개 getter, 단순 JsonProperty/JsonIgnore 조건으로 해석된 실제 반환 필드 및 `ResponseEntity` 객체 본문도 원천 후보에 연결합니다. 상속·복합 생성자·컬렉션·외부 매핑 및 런타임 직렬화는 미확인입니다.

생성자의 정적 후보는 공통 선언 선택기로 확인합니다. 동일 인자 수의 후보는 적용 가능한 호출 변환과 접근 조건으로 유일한 대상을 확인할 수 있을 때 연결합니다. 인자 평가 결과는 순서대로 생성자에 전달합니다. 선언 가림·가변 인자·메서드 참조 등에서 선택이나 효과가 불명확하면 부분 분석으로 표시합니다.

가변 객체가 미확인 호출 또는 생성자에 전달되면 관련 상위·하위 객체의 후속 원천 추적을 중단하고 분석 진단에 이유를 남깁니다. 이미 불변 스칼라 지역 변수에 복사한 값은 유지합니다. 전체 DTO의 실제 직렬화·전송 여부는 보장하지 않습니다.

### 메시지 및 캐시 점검

| 목적지 | 현재 분석 범위 | 보고서 기록 |
|---|---|---|
| KafkaTemplate | `send` (2~5인자), `sendDefault` (1~4인자)의 알려진 스칼라 인자 위치 | 본문·토픽·키 후보를 구분 |
| JmsTemplate | `convertAndSend` (1~2인자)의 마지막 스칼라 인자 | 본문 후보 |
| RabbitTemplate | `convertAndSend` (1~3인자)의 마지막 스칼라 인자 | 본문 후보 |
| Spring Cache | `put`, `putIfAbsent`, `get`, `evict`의 제한 인자 위치 | 저장 값·키 후보 구분 |
| Redis ValueOperations | `set`, `setIfAbsent`, `getAndSet`, `get`의 제한 인자 위치 | 저장 값·키 후보 구분 |

JSON의 로그·파일·캐시·메시지 근거에서 실제 요청 원천, 보호 처리, 목적지의 선언 타입·메서드, 인자 위치와 소스 근거를 확인합니다. 같은 값이 키와 본문으로 모두 전달되면 두 역할을 별개로 기록합니다. `PRIVACY_MESSAGE`와 `PRIVACY_CACHE`는 분류된 보호정보의 원본·인코딩·복호화 상태가 각각 지원 본문·저장 값 인자에 연결될 때 **의심 후보**로 기록합니다. 키·토픽·조회 인자에는 이 두 규칙을 적용하지 않으므로, 해당 위치의 노출 위험은 별도로 검토해야 합니다.

실제 브로커 연결, 구독자, 캐시 저장, TTL, 직렬화, 암호화 효과는 확인하지 않습니다. 복합 객체·지원되지 않는 오버로드·등록 정책뿐인 보호 효과는 추론하지 않습니다. 본문 후보는 인자 위치 기반의 제한적 정적 분석이며 컴파일러의 완전한 심볼 해석을 의미하지 않습니다. 규칙을 비활성화해도 데이터 전달 근거는 남습니다.


## 12. 역방향 영향도 및 기본 테스트 계획

- JSON의 컨텍스트에는 진입점에서 연결된 소스 파일, 메서드, SQL, SQL 범위별 테이블, 보안 이슈의 관계와 근거 ID를 기록합니다. `analysis-result.json`의 `relations` 및 `reverseImpact`에서 같은 대상과 관련 API ID/진입점 ID를 역조회할 수 있습니다. 데이터소스가 확인되지 않은 동명 테이블은 SQL 범위별로 구분합니다. 정적 후보 관계이므로 실제 변경 영향이나 런타임 도달을 보장하지 않습니다.
- JSON의 테스트 계획은 기본 정상 요청(또는 미해결), 필수값 누락, 지원 스칼라 타입 오류 및 제약 경계값 검토 후보를 제공합니다. 예상 상태 코드나 업무 결과를 확정하지 않고 사용자 검증이 필요한 계획으로 표시합니다. 자동 호출하지 않습니다.
- 단순 enum의 선언 이름, 단일 단계의 스칼라/enum 배열·List Query, 제한된 배열 길이 제약을 지원합니다. 복합 enum 직렬화, 고유 원소가 필요한 Set, 중복 바인딩 및 충돌 경로는 미해결로 남깁니다. Cookie 값은 생성하지 않고 Postman 및 cURL에서 테스트 환경 변수를 직접 설정합니다.
- 속성이 없는 단일 단계 고정 합성 매핑과 직접 상위 타입의 무인자 메서드 매핑만 제한 지원합니다. 파라미터 상속·복수 후보·속성 재정의는 미해결입니다. `@ResponseStatus`, 정적 `ResponseEntity` 반환 및 `ResponseStatusException`의 코드 후보는 실제 응답과 구분하며 오류 메시지 원문을 출력하지 않습니다. `@ExceptionHandler`는 적용 범위를 확정하지 않고 별도 진입점으로 기록합니다.


## 지원되는 흐름의 근거 확인

- **호출과 객체** | 선언이 해결된 상속·오버로드·제네릭·가변 인자·생성자를 지원 범위에서 추적합니다. 요청 DTO, 지역 객체, 배열 및 지원 컬렉션의 별칭은 같은 객체 슬롯을 가리킵니다. 확인된 필드 변경과 정상·예외 종료의 효과는 경로별로 확인할 수 있습니다.
- **제어 흐름** | 조건·반복·`switch`와 `yield`, 확인 가능한 자원 종료와 예외 경로가 보고서의 조건에 반영됩니다. 지원하는 타입·레코드 패턴은 일치한 경로에서 변수의 원천과 스코프를 추적합니다. 예외나 `finally`로 대체되는 반환은 종료 근거를 확인한 범위에서 응답 후보에서 제외합니다.
- **단계별 분석 범위** | `analysisCoverage.stages`에서 단계별 대상 수(`expected`), 관찰 수(`observed`), 미해결 수(`unresolved`)와 사유(`reason`)를 확인하세요. `expected`가 `null`이면 전체 대상을 확정할 근거가 부족합니다. `NOT_PROVEN`은 관찰한 근거로 완료를 확정하기 어려운 상태입니다. `PARTIAL`은 미해결 대상이나 분석 제한이 있는 상태입니다. `FLOW`에서 실행에 진입하기 전에 한도에 걸린 대상은 관찰 수에서 제외하고 제한 사유를 보존합니다.
- **보호정보와 보안 규칙** | `facts.ruleEvaluations`의 범위와 `expectedSites`, 평가 건수 및 진단을 함께 보세요. `NOT_DETECTED`는 평가된 범위의 미검출이고, `NOT_APPLICABLE`은 독립적으로 해당 대상이 없음을 확인한 상태입니다. `INCOMPLETE` 또는 `expectedSites: null`은 분모나 평가가 미확정인 경우입니다.
- **출력 근거** | Excel의 짧은 API ID와 JSON의 안정 ID는 대응표로 연결됩니다. 규칙·흐름 ID는 JSON에 유지합니다. 선언, 호출 지점 또는 실행 종료가 부족한 항목은 진단과 함께 확인하세요. JSON을 읽는 도구는 스키마 버전과 안정 ID를 사용하세요.

[README와 아키텍처](../README.md#아키텍처)
