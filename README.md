# Java Application Analyzer (JAA)

JAA는 Java 소스에서 API 목록, 호출 관계, SQL 접근, 데이터 흐름과 보안 점검 근거를 추출하는 오프라인 정적 분석 도구입니다. 프로젝트 루트 하나를 지정하면 개발·보안·QA 팀이 같은 짧은 보고서 API ID와 소스 위치를 기준으로 결과를 검토할 수 있습니다.

## 주요 기능

- **API 조사와 테스트 준비** | Spring MVC 경로, 매핑 조건, 요청·응답 DTO와 검증 제약을 수집하고 로컬 OpenAPI·Swagger의 구조와 인증 선언을 대조합니다. 테스트에 쓸 합성 요청, cURL, Postman Collection과 환경 파일을 생성합니다.
- **영향 범위 파악** | 선언과 호출 후보를 연결하고 MyBatis·JDBC·JPA의 지원 패턴에서 SQL과 테이블·컬럼 접근을 추적합니다. 테이블이나 이슈에서 관련 API를 역으로 찾을 수 있습니다.
- **데이터 보호와 보안 검토** | 요청 필드가 응답, 로그, DB, 파일, 메시지, 캐시 및 외부 HTTP 호출에 전달되는 경로를 추적합니다. 암호화·마스킹·인코딩 근거와 보안 이슈의 사유·조치 방법을 함께 제공합니다.
- **공통 근거와 다양한 출력** | API 목록 Excel, JSON, OpenAPI, Postman과 선택 HTML에서 공통 분석 사실을 사용합니다. 분석 대상은 읽기 전용으로 다루며 분석은 오프라인으로 수행합니다.

## 아키텍처

```mermaid
flowchart LR
    input["Java·SQL·설정·로컬 명세"] --> index["탐색과 선언 색인"]
    index --> semantics["공통 분석 엔진<br/>타입·호출·경로·객체 상태"]
    semantics --> analysis["API·DB·데이터 보호·보안 분석"]
    analysis --> evidence["분석 사실과 범위 대조"]
    evidence --> outputs["Excel·JSON·HTML<br/>OpenAPI·Postman"]
    classDef source fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e
    classDef engine fill:#dcfce7,stroke:#15803d,color:#14532d
    classDef result fill:#f3e8ff,stroke:#7e22ce,color:#581c87
    class input,index source
    class semantics,analysis engine
    class evidence,outputs result
```

공통 엔진은 선언과 타입을 한 번 색인하고 호출과 제어 흐름에서 재사용합니다. 지원 범위의 값과 원천을 객체 슬롯에 연결하므로 같은 객체를 가리키는 여러 변수에서 변경 효과를 추적할 수 있습니다. 업무 분석기는 이 사실에 프레임워크 바인딩과 보안 정책을 적용합니다.

## 빠른 시작

다운로드한 `java-application-analyzer-0.1.0.jar`가 있는 폴더에서 실행하세요. **Java 8 이상**이 필요합니다. `-s`에 분석할 프로젝트 루트를, `-o`에 새 결과 폴더를 지정합니다.

```powershell
java -jar .\java-application-analyzer-0.1.0.jar -s "C:\work\customer-service" -o .\jaa-result
```

```bash
java -jar ./java-application-analyzer-0.1.0.jar -s "/srv/src/customer-service" -o ./jaa-result
```

`jaa-result`에서 API 목록 Excel, JSON, OpenAPI와 Postman 합성 요청을 확인합니다. `manifest.json`에 분석 범위와 결과 파일 목록이 기록됩니다. `-o`를 생략하면 입력 프로젝트의 상위 폴더 아래 `jaa-report/<프로젝트>/<실행 ID>/`에 결과가 생성됩니다. HTML도 쓰려면 `-f xlsx,json,html,openapi,postman`을 추가하세요.

`-r api,db`처럼 상세 범위를 선택하면 JSON의 `detailRecords`와 HTML 상세에 적용됩니다. 분석 진단, JSON `records`의 전체 근거와 Excel의 전체 API 목록은 유지됩니다. `-p qa_1`은 프로필 이름만 기록합니다. 기본은 미설정이며 영문·숫자·점·밑줄·하이픈 1–80자를 사용합니다. CLI 값은 하이픈으로 시작할 수 없습니다.

콘솔은 분석 단계, 완료 수량, 진행률과 경과 시간을 표시합니다. 결과 게시가 완료되면 100%가 표시됩니다. 분석 범위의 완료 여부는 종료 코드와 `manifest.json`의 `analysisStatus`에서 확인하세요.

### 개발자용 소스 빌드와 합성 예제

```text
java src/test/harness/ProjectBuild.java
java -jar build/libs/java-application-analyzer-0.1.0.jar -s src/test/fixtures/sample-app -n
java -jar build/libs/java-application-analyzer-0.1.0.jar -s src/test/fixtures/sample-app -o demo-report -b http://localhost:8080
java -jar build/libs/java-application-analyzer-0.1.0.jar --verify-report demo-report
```

프로젝트 루트에서 **JDK 21 이상**으로 빌드합니다. 예제 보고서에서 `/customers/{customerId}/credit`과 `/customers/page` 두 API의 입력과 분석 근거를 확인할 수 있습니다. 인증 조건이 미확정이므로 실행 요청을 보류하고 종료 코드 `3`으로 보고서를 저장합니다. 마지막 명령으로 저장된 결과의 해시를 대조할 수 있습니다.

## 결과 활용

통합 Excel에는 다음 순서의 18개 열만 제공됩니다.

| 업무 영역 | 컬럼 |
|---|---|
| API 식별 | API ID, API 한글명, HTTP Method, API URI |
| 입출력 | 요청 데이터, 응답 데이터 |
| 개인신용정보 | 개인신용정보 포함 여부, 개인신용정보 항목명 |
| DB | DB 테이블명, DB 컬럼명 |
| 접근 통제 | 인증방식, API 권한 |
| 활용 | API 호출 예시 (cURL), 소스 위치, API 설명 |
| 주요 사항 | 비고1, 비고2, 비고3 |


| 파일 | 확인할 내용 |
|---|---|
| `manifest.json`, `diagnostics.json` | 분석·게시 상태, 요청 샘플 집계, 미해결 범위와 파일별 진단 |
| `01-API-Analysis.xlsx` | API당 정확히 한 행, 18개 컬럼: 실제 요청·응답 키, 개인신용정보 판정·항목, DB 테이블·컬럼, 인증방식·API 권한, cURL, 소스 위치, API 설명, 비고1~3 |
| `analysis-result.json` | 구조화된 전체 사실, 안정 ID 및 표시 ID 대응, 장문 원문 |
| `openapi.json`, `postman_collection.json`, `postman_environment.json` | 선언된 검증 제약의 스키마 후보와 모듈·업무별 합성 요청 |
| `postman-unresolved.json` | 입력 또는 인증·권한 조건 때문에 합성 요청을 보류한 API와 사유 |
| `index.html` | `-f html`로 생성하는 오프라인 목록. 검색·필터·정렬 후 점검 결과와 전체 근거 확인 |

Excel은 한 파일, 한 시트입니다. API 11개이면 데이터 행도 11개입니다. 개인신용정보는 API 요청·응답에 한정하여 Y/N/판단 불가로 표시합니다. DB에만 존재하는 신용정보는 API 포함으로 판단하지 않습니다. 표시용 `API-001`은 실행 내 참조 번호이며 장기 비교·정책에는 JSON의 안정 ID를 사용합니다. 인증방식과 API 권한은 소스에서 확인되는 적용 근거를 표시하며 실제 운영 인증·인가를 보증하지 않습니다. 주요 보안 우려와 특이사항은 비고1~3에 간략히 표시합니다. 비고만 공란 가능하며 필수 셀은 없음·해당 없음·판단 불가 등으로 구분합니다. 긴 내용은 셀 원문 또는 JSON으로 확인합니다. 기존 상세 분석 정보는 JSON 및 선택 HTML에 유지합니다.

## 지원 범위와 해석

JAA 실행 JVM과 분석할 소스의 문법 버전은 별개입니다. Java 8·11·17·21의 비미리보기 구문을 읽습니다. Spring MVC·Boot의 지원 매핑, Jackson·Validation의 정적 선언, Maven·Gradle 모듈, MyBatis Mapper, JDBC·JPA 및 명시적 HTTP 연계의 지원 패턴을 분석합니다.

운영 프로필·동적 Bean 선택·리플렉션·외부 서비스 내부·실제 직렬화 및 송신은 소스만으로 확인하기 어렵습니다. 미확정 관계, 미지원 구문과 분석 한도는 진단에서 확인하세요. Excel의 `Y`는 확인된 개인신용정보 항목이 있음을, `N`은 충분히 분석한 요청·응답에서 해당 항목이 없음을, `판단 불가`는 미확정을 뜻합니다. 내부 JSON의 U 등 상태는 별도로 유지합니다. `PARTIAL`은 분석 범위나 결과 게시에 추가 확인이 필요한 상태입니다.

보안 검사는 내장 정적 규칙을 사용하며, 의존성 CVE 데이터베이스 조회·매칭과 실시간 취약점 갱신은 별도 도구가 필요합니다.

전체 CLI 옵션, YAML 기본값, 보안 정책, 내보내기와 오류 해결은 [사용자 가이드](doc/user-guide.md)를 참고하세요. 라이선스와 내장 구성 요소의 고지는 [LICENSE](LICENSE)와 [NOTICE](NOTICE)에 있습니다.
