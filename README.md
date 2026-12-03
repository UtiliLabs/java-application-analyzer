# Java Application Analyzer (JAA)

JAA는 Java 소스에서 API 목록, 호출 관계, SQL 접근, 데이터 흐름과 보안 점검 근거를 추출하는 오프라인 정적 분석 도구입니다. 프로젝트 루트 하나를 지정하면 개발·보안·QA 팀이 같은 API ID와 소스 위치를 기준으로 결과를 검토할 수 있습니다.

## 주요 기능

- **API 조사와 테스트 준비** | Spring MVC 경로, 매핑 조건, 요청·응답 DTO와 검증 제약을 수집하고 로컬 OpenAPI·Swagger의 구조와 인증 선언을 대조합니다. 테스트에 쓸 합성 요청, cURL, Postman Collection과 환경 파일을 생성합니다.
- **영향 범위 파악** | 선언과 호출 후보를 연결하고 MyBatis·JDBC·JPA의 지원 패턴에서 SQL과 테이블·컬럼 접근을 추적합니다. 테이블이나 이슈에서 관련 API를 역으로 찾을 수 있습니다.
- **데이터 보호와 보안 검토** | 요청 필드가 응답, 로그, DB, 파일, 메시지, 캐시 및 외부 HTTP 호출에 전달되는 경로를 추적합니다. 암호화·마스킹·인코딩 근거와 보안 이슈의 사유·조치 방법을 함께 제공합니다.
- **공통 근거와 다양한 출력** | Excel 통합·상세 보고서, JSON, OpenAPI, Postman과 선택 HTML에서 공통 분석 사실을 사용합니다. 분석 대상은 읽기 전용으로 다루며 분석은 오프라인으로 수행합니다.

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

`jaa-result`에서 Excel 통합·상세 보고서, JSON, OpenAPI와 Postman 합성 요청을 확인합니다. `manifest.json`에 분석 범위와 결과 파일 목록이 기록됩니다. `-o`를 생략하면 입력 프로젝트의 상위 폴더 아래 `jaa-report/<프로젝트>/<실행 ID>/`에 결과가 생성됩니다. HTML도 쓰려면 `-f xlsx,json,html,openapi,postman`을 추가하세요.

콘솔은 분석 단계, 완료 수량, 진행률과 경과 시간을 표시합니다. 결과 게시가 완료되면 100%가 표시됩니다. 분석 범위의 완료 여부는 종료 코드와 `manifest.json`의 `analysisStatus`에서 확인하세요.

### 개발자용 소스 빌드와 합성 예제

```text
java src/test/harness/ProjectBuild.java
java -jar build/libs/java-application-analyzer-0.1.0.jar -s src/test/fixtures/sample-app -n
java -jar build/libs/java-application-analyzer-0.1.0.jar -s src/test/fixtures/sample-app -o demo-report -b http://localhost:8080
java -jar build/libs/java-application-analyzer-0.1.0.jar --verify-report demo-report
```

프로젝트 루트에서 **JDK 21 이상**으로 빌드합니다. 예제는 `/customers/1/credit`과 `/customers/page?pageSize=1`의 호출 샘플을 생성합니다. 보고서는 저장되며 일부 분석 범위가 미확정이므로 종료 코드는 `3`입니다. 마지막 명령으로 저장된 결과의 해시를 대조할 수 있습니다.

## 결과 활용

| 파일 | 확인할 내용 |
|---|---|
| `manifest.json`, `diagnostics.json` | 분석·게시 상태, 요청 샘플 집계, 미해결 범위와 파일별 진단 |
| `01-API-Analysis.xlsx` | Method·경로·업무·위험도 중심 목록. 행과 열의 `+`를 눌러 장문 근거 확인 |
| `02-Analysis-Details.xlsx` | API, DB·SQL, 데이터·호출 흐름, 보안 및 분석 진단의 상세 근거 |
| `analysis-result.json` | 후속 자동화에 활용할 구조화된 결과와 안정 ID |
| `openapi.json`, `postman_collection.json`, `postman_environment.json` | 선언된 검증 제약의 스키마 후보와 모듈·업무별 합성 요청 |
| `index.html` | `-f html`로 생성하는 오프라인 목록. 검색·필터·정렬 후 점검 결과와 전체 근거 확인 |

## 지원 범위와 해석

JAA 실행 JVM과 분석할 소스의 문법 버전은 별개입니다. Java 8·11·17·21의 비미리보기 구문을 읽습니다. Spring MVC·Boot의 지원 매핑, Jackson·Validation의 정적 선언, Maven·Gradle 모듈, MyBatis Mapper, JDBC·JPA 및 명시적 HTTP 연계의 지원 패턴을 분석합니다.

운영 프로필·동적 Bean 선택·리플렉션·외부 서비스 내부·실제 직렬화 및 송신은 소스만으로 확인하기 어렵습니다. 미확정 관계, 미지원 구문과 분석 한도는 진단에서 확인하세요. `Y`는 근거가 있는 후보, `N`은 충분히 분석한 범위에서의 미검출, `U`는 미확정입니다. `PARTIAL`은 분석 범위나 결과 게시에 추가 확인이 필요한 상태입니다.

전체 CLI 옵션, YAML 기본값, 보안 정책, 내보내기와 오류 해결은 [사용자 가이드](doc/user-guide.md)를 참고하세요. 라이선스와 내장 구성 요소의 고지는 [LICENSE](LICENSE)와 [NOTICE](NOTICE)에 있습니다.
