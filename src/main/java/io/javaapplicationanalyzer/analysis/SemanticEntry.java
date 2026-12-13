package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.*;
import io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.request.*;
import java.util.*;

/** Mutable analysis facts owned by one analysis execution. No report row, cell or renderer is retained. */
final class SemanticEntry {
    enum Kind {
        API, ENTRY, UNLINKED, SPEC_ONLY, PROJECT, DIAGNOSTIC, OTHER;
        static Kind fromLabel(String label){
            for(Kind kind:values())if(kind.name().equals(label))return kind;
            return OTHER;
        }
    }
    enum Domain {
        API("API 상세"), SQL("DB·SQL"), FLOW("데이터·호출 흐름"), SECURITY("보안 진단"), DIAGNOSTIC("분석 진단"), OTHER("");
        final String legacyLabel;
        Domain(String label){legacyLabel=label;}
        static Domain fromLabel(String label){for(Domain d:values())if(d.legacyLabel.equals(label))return d;return OTHER;}
    }
    enum Property { ACCESS_CHAIN_PARTIAL, ACCESS_DETAIL, ACCESS_EXTERNAL_DTD, ACCESS_EXTERNAL_SCHEMA, ACCESS_EXTERNAL_STYLESHEET, ALTERNATIVES, ANY, API_ID, AUTHN, AUTHZ, CALL_BODY, CALL_HEADERS, CALL_PATH, CALL_READY, CALL_URL, CATEGORY, CHECKS, CLASS_REASON, CONFIDENCE, CONTEXT, COVERAGE, CURL, DATA_FLOW, DB_CLEAR, DB_MAPPING, DB_READ, DB_TABLES, DB_USED, DB_WRITE, DIAGNOSTICS, ENTRY_ID, ENTRY_SOURCE, EVIDENCE, EXTERNAL, EXT_CLEAR, EXT_IN, EXT_OUT, EXT_PRIV, EXT_USED, FINDING_COUNT, FINDING_YNU, FIXES, IMPACTS, ISSUES, LOG_PRIV, MANUAL_YN, MAX_SEVERITY, METHOD, MODULE, NAME_KO, OTHER_SINKS, OWNER, PART, PATH, POLICY, POLICY_FOR_COLLECTED_RECORDS_ONLY, POSTMAN_ID, PRIORITY, PURPOSE, REASONS, REQ_, REQ_AUTH, REQ_BODY, REQ_CREDIT, REQ_PARAMS, REQ_PI, REQ_SENSITIVE, REQ_UNIQUE, RESPONSE, RESPONSE_SAMPLE, RES_, RES_AUTH, RES_BODY, RES_CLEAR, RES_CREDIT, RES_PI, RES_SENSITIVE, RES_UNIQUE, REVIEW_NOTE, REVIEW_STATUS, ROW_TYPE, RULE_RESULTS, RULE_SCOPE_DENOMINATORS_NOT_PROVEN, SAFE_EXAMPLES, SEVERITY_COUNTS, SPEC_DIFF, SQL, STANDARDS, STATUS_ERRORS, SUSPECT_COUNT, SUSPECT_YNU, TEST_CASES, TRANSFORMS, TRANSPORT, VALIDATION, VERSION }
    // Ordered atomic contributions are authoritative. Joining into a legacy cell happens at projection.
    private final Map<Property,List<String>> properties=new LinkedHashMap<>();
    // Compatibility-only extension keys and order, never produced by core analyzers.
    private final Map<String,List<String>> extensions=new LinkedHashMap<>();
    private final List<String> legacyOrder=new ArrayList<>();
    /** 파일 경로와 사용자용 위치 문구를 분리한다. 처음 확인한 근거로 모듈을 귀속한다. */
    final Set<String> evidenceFiles=new LinkedHashSet<>();
    void evidence(String file,String display){
        if(!file.isEmpty())evidenceFiles.add(file);
        add(Property.EVIDENCE,display);
    }
    private final String legacyDomainLabel;
    /** 결과 표시 문구와 별도로 정적 근거의 신뢰 상태를 보존한다. */
    Confidence confidence;
    void confidence(Confidence value){confidence(value,"");}
    void confidence(Confidence value,String detail){
        confidence=Objects.requireNonNull(value);
        put(Property.CONFIDENCE,value.name()+(detail.isEmpty()?"":" — "+detail));
    }
        final List<FieldFact> fieldFacts=new ArrayList<>();
        final Domain domain;
        final Kind kind;
        final String id;
        final FindingFact finding;
        final Set<String> mapperCandidates=new TreeSet<>();
        /** 이름이 같은 Mapper라도 실제 선언 모듈의 SQL만 연결한다. */
        final Map<String,Set<String>> mapperScopes=new TreeMap<>();
        String sourceModule="";
        SourceFile.Scope sourceScope=SourceFile.Scope.MAIN;
        final Set<String> methodCandidates=new TreeSet<>(), issueIds=new HashSet<>();
        final Map<String,MethodReference> reachableMethods=new TreeMap<>();
        String entryMethodId="";
        final Map<String,SemanticEntry> issueRecords=new LinkedHashMap<>();
        /** 실제 SQL 연결 후보를 원본 SQL ID 기준으로 보존한다. */
        final Map<String,SemanticEntry> relatedSql=new LinkedHashMap<>();
        /** 실제 정적 보안 설정 후보와 소스 근거. 런타임 적용을 뜻하지 않는다. */
        final Map<String,String> relatedAccess=new LinkedHashMap<>();
        /** 정적으로 선택한 인가 선언. 실제 적용 여부는 AUTHN/AUTHZ에서 별도로 판단한다. */
        ApiBoundary apiBoundary;
        final Map<String,String> methodPermissions=new LinkedHashMap<>();
        String accessDeclaration="",accessDeclarationEvidence="";
        FindingScope accessDeclarationScope=FindingScope.UNKNOWN;
        String methodAccessEvidence="";
        SpecSecurity specSecurity;
        final List<SpecOperationFact> specDeclarations=new ArrayList<>();
        final List<RouteCondition> routeConditions=new ArrayList<>();
        RequestCredentials credentials=new RequestCredentials();
        boolean protectedPayload;
        boolean unresolvedSpecInput;
        Map<String,SpecAnalyzer.InputContract> specInputs=Collections.emptyMap();
        /** 명시 @Param과 실제 요청 원천의 정적 호출 관계. SQL 구문 연결은 SQL 분석기가 담당한다. */
        final List<MapperInput> mapperInputs=new ArrayList<>();
        final Map<String,MapperCallAssessment> mapperCallSites=new LinkedHashMap<>();
        boolean mapperTraceIncomplete,originFlowIncomplete,originPathsIncomplete;
        SqlRuleCoverage.Target mapperInputTarget;
        boolean mapperTextComplete,mapperSubstitutionPresent,mapperSubstitutionUnsupported,sqlDeclarationComplete;
        final Map<String,ObjectAccessRuleCoverage.Target> objectAccessTargets=new LinkedHashMap<>();
        final List<JdbcArgumentFact> jdbcArguments=new ArrayList<>();
        final Set<String> reachedSql=new LinkedHashSet<>(), reachedContracts=new LinkedHashSet<>();
        final Map<String,SqlCallFact> sqlCalls=new LinkedHashMap<>();
        final Set<Tree> reachedEffects=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        final Map<Object,String> requestFields=new IdentityHashMap<>();
        boolean sqlCallSite;
        void observeSql(SqlCallFact fact){
            sqlCalls.putIfAbsent(fact.id,fact);
            if(fact.phase==SqlCallFact.Phase.CONSUME)reachedSql.add(fact.sqlId);
        }
        /** SQL 구문에서 확인한 컬럼·바인딩·역할의 구조화된 근거. */
        final List<SqlBinding> sqlBindings=new ArrayList<>();
        final List<SqlFact> sqlFacts=new ArrayList<>();
        /** 분석 한도 등의 형식화된 진단. 표시 문구와 독립적으로 유지한다. */
        final List<io.javaapplicationanalyzer.model.Diagnostic> analysisDiagnostics=new ArrayList<>();
        final List<FlowFact> flowFacts=new ArrayList<>();
        int javaFlowFactCount;

    /** Java 단계에서 흐름 사실을 등록하고 후속 SQL 매핑보다 앞선 출력 순서를 확보한다. */
    void recordJavaFlow(FlowFact fact){
        if(javaFlowFactCount==0&&!properties.containsKey(Property.DATA_FLOW)){
            properties.put(Property.DATA_FLOW,new ArrayList<>());
            legacyOrder.add(Property.DATA_FLOW.name());
        }
        flowFacts.add(fact);
        javaFlowFactCount++;
    }
        /** 실제 선언 호출과 아직 선택되지 않은 구현 후보는 별도 관계로 유지한다. */
        final List<DispatchFact> dispatchFacts=new ArrayList<>();
        final List<io.javaapplicationanalyzer.model.CallFact> callFacts=new ArrayList<>();
        final String issueRule,issueLocation;
        final boolean confirmedIssue;
        String sqlMethodKey="", sqlLinkName="", entryMethodKey="";
        /** SQL 선언 범위: 문자열 치환 흐름의 정책 매칭에도 원본 선언을 사용한다. */
        FindingScope sqlDeclaration=FindingScope.UNKNOWN;
        String activeFindingSeverity="";
        List<SecurityRules.PolicyDecision> policyDecisions=Collections.emptyList();
        List<RuleEvaluationFact> ruleEvaluations=Collections.emptyList();
        final Map<String,RuleObservationFact> ruleObservations=new LinkedHashMap<>();
        final Map<String,RuleSiteFact> ruleSites=new LinkedHashMap<>();
        final List<Map<String,Object>> specParameters=new ArrayList<>();
        /** 명시적인 소스 상태 코드 후보만 저장하며 실제 HTTP 응답으로 확정하지 않는다. */
        final Set<Integer> sourceStatuses=new TreeSet<>();
        boolean specBody;
        boolean jsonConsumes, jsonProduces;
        /** 명시 단일 HTML 매체 조건. 실제 응답 변환기는 확인하지 않는다. */
        boolean htmlProduces;
        ResponseRuleCoverage.Media responseMedia=ResponseRuleCoverage.Media.UNKNOWN;
        final ResponseDataAssessment responseData;
        /** 명시 매체 조건 및 생성 가능한 합성 요청 본문을 보존한다. */
        String consumesMedia="";
        RequestPayload requestPayload;
        io.javaapplicationanalyzer.request.SyntheticRequest syntheticRequest;
        String bodyRequired="U";
        Object requestStructure,responseStructure;

    SemanticEntry(String id,String kind,String domainLabel){this(id,kind,domainLabel,null);}
    SemanticEntry(String id,String kind,String domainLabel,FindingFact finding){
        this.id=id;
        this.kind=Kind.fromLabel(kind);
        this.finding=finding;
        if(finding!=null)sourceScope=SourceFile.Scope.forPath(finding.scope.file);
        this.responseData="API".equals(kind)?new ResponseDataAssessment():null;
        if(finding!=null&&!finding.id.equals(id))throw new IllegalArgumentException("이슈 ID 불일치");
        issueRule=finding==null?"":finding.rule;issueLocation=finding==null?"":finding.evidence;confirmedIssue=finding!=null&&finding.confirmed;
        domain=Domain.fromLabel(domainLabel);legacyDomainLabel=domainLabel;
        put(Property.ENTRY_ID,id);put(Property.ROW_TYPE,kind);
        if("API".equals(kind))put(Property.API_ID,id);
    }
    void put(Property key,String value){if(value!=null&&!value.isEmpty()){if(!properties.containsKey(key))legacyOrder.add(key.name());properties.put(key,new ArrayList<>(Collections.singletonList(value)));}}
    void add(Property key,String value){if(value!=null&&!value.isEmpty()){if(!properties.containsKey(key))legacyOrder.add(key.name());properties.computeIfAbsent(key,k->new ArrayList<>()).add(value);}}
    String get(Property key){return String.join("\n",items(key));}
    List<String> items(Property key){List<String> values=properties.get(key);return values==null?Collections.emptyList():Collections.unmodifiableList(values);}
    void remove(Property key){properties.remove(key);legacyOrder.remove(key.name());}
    // Dynamic family keys (request/response classification, sink kind) are validated against the finite vocabulary.
    void put(String key,String value){put(Property.valueOf(key),value);}
    void add(String key,String value){add(Property.valueOf(key),value);}
    String get(String key){return get(Property.valueOf(key));}
    List<String> items(String key){return items(Property.valueOf(key));}
    void remove(String key){remove(Property.valueOf(key));}
    String domainLabel(){return legacyDomainLabel;}
    /** 설명이나 요청 후보에 복제된 보호값을 의미 결과가 출력 계층으로 넘어가기 전에 제거한다. */
    void protectCredentialMetadata(){
        for(RouteCondition condition:routeConditions)if(!condition.input.isEmpty()&&credentials.protects(condition.kind.equals("params")?"query":condition.location(),condition.input)){
            int separator=condition.value.indexOf('=');
            if(separator>=0)credentials.remember(condition.value.substring(separator+1));
        }
        for(Property key:Arrays.asList(Property.NAME_KO,Property.PURPOSE,Property.CATEGORY,Property.SPEC_DIFF,Property.ENTRY_SOURCE,
                Property.REQ_PARAMS,Property.REQ_BODY,Property.RESPONSE,Property.DIAGNOSTICS,Property.CONTEXT,Property.CALL_READY,Property.CALL_HEADERS,Property.DB_MAPPING)){
            List<String> values=properties.get(key);
            if(values!=null)values.replaceAll(credentials::mask);
        }
        fieldFacts.replaceAll(field->field.protectMetadata(this,credentials));
        boolean protectedCondition=false;
        for(int i=0;i<routeConditions.size();i++){
            RouteCondition condition=routeConditions.get(i);
            if(!credentials.containsProtected(condition.value))continue;
            String input=credentials.protects(condition.kind.equals("params")?"query":condition.location(),condition.input)?condition.input:condition.credentialInput;
            routeConditions.set(i,new RouteCondition(condition.kind,"",condition.level,condition.evidence,input,condition.input,condition.match));
            protectedCondition=true;
        }
        if(credentials.containsProtected(responseStructure))responseStructure=null;
        if(protectedCondition||credentials.containsProtected(requestStructure)||syntheticRequest!=null&&(
                credentials.containsProtected(syntheticRequest.pathValues)||credentials.containsProtected(syntheticRequest.queryValues)||credentials.containsProtected(syntheticRequest.fixedHeaders)
                ||credentials.containsProtected(syntheticRequest.jsonBody)||syntheticRequest.payload!=null&&
                (credentials.containsProtected(syntheticRequest.payload.json)||syntheticRequest.payload.parts.stream().anyMatch(part->credentials.containsProtected(part.value))))){
            syntheticRequest=null;
            requestStructure=null;
            requestPayload=null;
            remove(Property.CALL_URL);remove(Property.CALL_BODY);remove(Property.CURL);remove(Property.POSTMAN_ID);
            add(Property.CALL_READY,"인증 입력값 보호 / 실행 요청 미생성");
        }
    }
    /** Only the compatibility boundary may import arbitrary legacy properties. */
    void resetImported(){properties.clear();extensions.clear();legacyOrder.clear();}
    void importProperty(String key,List<String> values){
        legacyOrder.add(key);
        try{properties.put(Property.valueOf(key),new ArrayList<>(values));}
        catch(IllegalArgumentException unknown){extensions.put(key,new ArrayList<>(values));}
    }
    Map<Property,List<String>> freezeProperties(){
        Map<Property,List<String>> copy=new LinkedHashMap<>();properties.forEach((k,v)->copy.put(k,FrozenValues.list(v)));return FrozenValues.map(copy);
    }
    Map<String,List<String>> freezeExtensions(){
        Map<String,List<String>> copy=new LinkedHashMap<>();extensions.forEach((k,v)->copy.put(k,FrozenValues.list(v)));return FrozenValues.map(copy);
    }
    List<String> freezeOrder(){return FrozenValues.list(legacyOrder);}
}
