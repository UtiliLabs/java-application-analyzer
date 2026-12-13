package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.request.*;

import java.io.*;
import java.util.*;

/** 공개 분석 API 및 결과 호환 계약. 실행 상태는 요청마다 독립적으로 생성한다. */
public final class JavaSourceAnalyzer {
    /** API와 비API 분석 레코드. 단일 모델에서 모든 출력으로 전달한다. */
    public static final class Row {
        final Set<String> evidenceFiles=new LinkedHashSet<>();
        public final Map<String,String> cells=new LinkedHashMap<>();
        final Map<String,List<String>> contributions=new LinkedHashMap<>();
        public final List<FieldFact> fieldFacts=new ArrayList<>();
        public ApiBoundary apiBoundary;
        public final String sheet;
        public final FindingFact finding;
        public final Set<String> mapperCandidates=new TreeSet<>();
        /** 이름이 같은 Mapper라도 실제 선언 모듈의 SQL만 연결한다. */
        public final Map<String,Set<String>> mapperScopes=new TreeMap<>();
        public String sourceModule="";
        public SourceFile.Scope sourceScope=SourceFile.Scope.MAIN;
        public final Set<String> methodCandidates=new TreeSet<>(), issueIds=new HashSet<>();
        final Map<String,MethodReference> reachableMethods=new TreeMap<>();
        String entryMethodId="";
        public final Map<String,Row> issueRecords=new LinkedHashMap<>();
        /** 실제 SQL 연결 후보를 원본 SQL ID 기준으로 보존한다. */
        public final Map<String,Row> relatedSql=new LinkedHashMap<>();
        /** 실제 정적 보안 설정 후보와 소스 근거. 런타임 적용을 뜻하지 않는다. */
        public final Map<String,String> relatedAccess=new LinkedHashMap<>();
        /** 명시 @Param과 실제 요청 원천의 정적 호출 관계. SQL 구문 연결은 SQL 분석기가 담당한다. */
        public final List<MapperInput> mapperInputs=new ArrayList<>();
        public final List<JdbcArgumentFact> jdbcArguments=new ArrayList<>();
        final Set<String> reachedSql=new LinkedHashSet<>(), reachedContracts=new LinkedHashSet<>();
        public final Map<String,SqlCallFact> sqlCalls=new LinkedHashMap<>();
        boolean sqlCallSite;
        boolean originPathsIncomplete,originFlowIncomplete,mapperTraceIncomplete;
        public final List<RouteCondition> routeConditions=new ArrayList<>();
        public SpecSecurity specSecurity;
        public final List<SpecOperationFact> specDeclarations=new ArrayList<>();
        /** SQL 구문에서 확인한 컬럼·바인딩·역할의 구조화된 근거. */
        public final List<SqlBinding> sqlBindings=new ArrayList<>();
        public final List<SqlFact> sqlFacts=new ArrayList<>();
        /** 분석 한도 등의 형식화된 진단. 표시 문구와 독립적으로 유지한다. */
        public final List<io.javaapplicationanalyzer.model.Diagnostic> analysisDiagnostics=new ArrayList<>();
        public final List<FlowFact> flowFacts=new ArrayList<>();
        /** 실제 선언 호출과 아직 선택되지 않은 구현 후보는 별도 관계로 유지한다. */
        public final List<DispatchFact> dispatchFacts=new ArrayList<>();
        public final List<io.javaapplicationanalyzer.model.CallFact> callFacts=new ArrayList<>();
        public final String issueRule,issueLocation;
        public final boolean confirmedIssue;
        public String sqlMethodKey="", sqlLinkName="", entryMethodKey="";
        /** SQL 선언 범위: 문자열 치환 흐름의 정책 매칭에도 원본 선언을 사용한다. */
        public FindingScope sqlDeclaration=FindingScope.UNKNOWN;
        public String activeFindingSeverity="";
        public List<SecurityRules.PolicyDecision> policyDecisions=Collections.emptyList();
        public List<RuleEvaluationFact> ruleEvaluations=Collections.emptyList();
        public final Map<String,RuleObservationFact> ruleObservations=new LinkedHashMap<>();
        public final Map<String,RuleSiteFact> ruleSites=new LinkedHashMap<>();
        public final List<Map<String,Object>> specParameters=new ArrayList<>();
        /** 명시적인 소스 상태 코드 후보만 저장하며 실제 HTTP 응답으로 확정하지 않는다. */
        public final Set<Integer> sourceStatuses=new TreeSet<>();
        public boolean specBody;
        public boolean jsonConsumes, jsonProduces;
        /** 명시 단일 HTML 매체 조건. 실제 응답 변환기는 확인하지 않는다. */
        public boolean htmlProduces;
        /** 명시 매체 조건 및 생성 가능한 합성 요청 본문을 보존한다. */
        public String consumesMedia="";
        public RequestPayload requestPayload;
        SyntheticRequest syntheticRequest;
        /** 출력 투영이 사용할 구조화 합성 입력을 반환한다. */
        public SyntheticRequest syntheticRequest(){return syntheticRequest;}
        public String bodyRequired="U";
        public Object requestStructure,responseStructure;
        /** 범위 ID는 API 또는 비API 행에 모두 사용한다. */
        public Row(String id,String type,String sheet) {this(id,type,sheet,null);}
        public Row(String id,String type,String sheet,FindingFact finding) {this.finding=finding;if(finding!=null&&!finding.id.equals(id))throw new IllegalArgumentException("이슈 ID 불일치");issueRule=finding==null?"":finding.rule;issueLocation=finding==null?"":finding.evidence;confirmedIssue=finding!=null&&finding.confirmed;this.sheet=sheet;put("ENTRY_ID",id);put("ROW_TYPE",type);if(type.equals("API"))put("API_ID",id);}
        /** 출력 전용 행을 복제한다. 공유 관계의 동일성을 유지하고 출력 중 원본을 변경하지 않는다. */
        public static List<Row> projectionRows(Collection<Row> roots){
            return freeze(roots).project();
        }
        /** Final publication boundary. No mutable Row or relationship graph is retained. */
        public static final class FrozenGraph {
            private final SemanticGraph graph;
            private FrozenGraph(Collection<Row> rows){graph=new SemanticGraph(new LegacyRowBridge().importRows(rows));}
            public List<Row> project(){return graph.project(row->io.javaapplicationanalyzer.report.RequestProjection.applySamples(row,null));}
        }
        public static FrozenGraph freeze(Collection<Row> rows){return new FrozenGraph(rows);}
        /** 공백이 아닌 확인된 항목만 저장한다. */
        public void put(String key,String value){if(value!=null&&!value.isEmpty()){cells.put(key,value);contributions.put(key,new ArrayList<>(Collections.singletonList(value)));}}
        /** 개별 분석 항목 경계를 보존한다. 원문의 내부 줄바꿈은 항목 구분자로 해석하지 않는다. */
        public List<String> items(String key){String value=get(key);if(value.isEmpty())return Collections.emptyList();List<String> values=contributions.get(key);return values!=null&&String.join("\n",values).equals(value)?Collections.unmodifiableList(values):Collections.singletonList(value);}
        /** 이전 집계값 및 항목 목록을 함께 지운다. */
        public void remove(String key){cells.remove(key);contributions.remove(key);}
        /** 복수 항목을 셀 내부에서 하나씩 구분한다. */
        public void add(String key,String value){if(value!=null&&!value.isEmpty()){List<String> previous=new ArrayList<>(items(key));previous.add(value);contributions.put(key,previous);cells.merge(key,value,(a,b)->a+"\n"+b);}}
        /** 누락된 값은 빈 문자열로 반환하며 음성으로 바꾸지 않는다. */
        public String get(String key){return cells.getOrDefault(key,"");}
    }
    /** 직접 요청에서 도달한 MyBatis 명시 인자 후보. 값·실제 실행은 포함하지 않는다. */
    public static final class MapperInput {
        public final String fieldId;
        public final String namespace,methodKey,parameter,path,type,protection,evidence,condition,classification,sourceModule;
        final SourceFile.Scope sourceScope;
        public final int depth;
        public final boolean personalPlaintext;
        MapperInput(String namespace,String methodKey,String sourceModule,SourceFile.Scope sourceScope,String parameter,DataOrigin origin,String evidence,String condition,int depth,
                    boolean reached,String fieldId){
            this.fieldId=fieldId;
            this.depth=depth;
            personalPlaintext=reached&&origin.personalPlaintext();
            this.namespace=namespace;this.methodKey=methodKey;this.sourceModule=sourceModule;this.sourceScope=sourceScope;this.parameter=parameter;path=origin.path;type=origin.type;protection=origin.protection();this.evidence=evidence;this.condition=condition;
            Set<String> kinds=new LinkedHashSet<>();for(PrivacyClassifier.Match match:origin.privacy)kinds.add(match.kind+"="+match.status);classification=String.join(", ",kinds);
        }
    }
    /** SQL의 단일 이름 바인딩 근거를 구조적으로 유지한다. 조건부 형태의 원래 조건도 보존한다. */
    public static final class SqlBinding {
        public final String column,parameter,role,condition;
        SqlBinding(String column,String parameter,String role,String condition){this.column=column;this.parameter=parameter;this.role=role;this.condition=condition;}
    }
    /** 원천·목적지·보호 상태·조건을 표시 문자열과 분리한 불변 흐름 근거이다. */
    public static final class FlowFact {
        public final String id,source,destination,type,protection,condition,evidence;
        public final int depth;
        final boolean directReference;
        FlowFact(String id,String source,String destination,String type,String protection,String condition,String evidence,int depth){
            this(id,source,destination,type,protection,condition,evidence,depth,false);
        }
        FlowFact(String id,String source,String destination,String type,String protection,String condition,String evidence,int depth,boolean direct){
            this.id=id;this.source=source;this.destination=destination;this.type=type;this.protection=protection;
            this.condition=condition;this.evidence=evidence;this.depth=depth;this.directReference=direct;
        }
    }
    /** 명시 상속 관계와 정확한 선언 시그니처를 가진 구현 후보. 실제 Bean 선택/호출을 증명하지 않는다. */
    public static final class DispatchFact {
        public final String id,caller,declared,implementation,evidence,beanDeclaration;
        DispatchFact(String id,String caller,String declared,String implementation,String evidence,String beanDeclaration){
            this.id=id;this.caller=caller;this.declared=declared;this.implementation=implementation;this.evidence=evidence;this.beanDeclaration=beanDeclaration;
        }
    }
    /** 실제 선언 필드와 직렬화 이름을 샘플값과 분리한다. 명세 비교와 보고서가 같은 근거를 사용한다. */
    public static final class FieldFact {
        public final String id,direction,location,path,sourceName,type,wireType,required,description,evidence,summary;
        public final String declaredDescription;
        public final List<String> validations;
        public final WireShape wireShape;
        public final WireShape sourceShape,specShape;
        public final String specEvidence;
        public final boolean requiredBySpec;
        public final FindingScope sourceScope;
        public final List<PrivacyClassifier.Match> privacy;
        public final PrivacyClassifier.CreditMeaning creditMeaning;
        FieldFact(SemanticEntry row,String direction,String location,String path,String sourceName,String type,WireShape wireShape,String required,String description,
                  String declaredDescription,String evidence,String summary,List<String> validations,List<PrivacyClassifier.Match> privacy,FindingScope sourceScope,
                  WireShape sourceShape,WireShape specShape,String specEvidence,boolean requiredBySpec){
            this.sourceScope=sourceScope;
            this.wireShape=wireShape;
            this.sourceShape=sourceShape;this.specShape=specShape;this.specEvidence=specEvidence;this.requiredBySpec=requiredBySpec;
            this.id=StableId.of("FIELD",row.get("ENTRY_ID"),direction,location,path,sourceName);
            this.direction=direction;this.location=location;this.path=path;this.sourceName=sourceName;this.type=type;this.wireType=wireShape.kind.isEmpty()?"미확인":wireShape.kind;this.required=required;this.description=description;this.evidence=evidence;this.summary=summary;
            this.validations=Collections.unmodifiableList(new ArrayList<>(validations));this.privacy=Collections.unmodifiableList(new ArrayList<>(privacy));
            this.declaredDescription=declaredDescription;
            this.creditMeaning=PrivacyClassifier.creditMeaning(path.isEmpty()?sourceName:path,type,this.privacy);
        }
        FieldFact protectMetadata(SemanticEntry row,RequestCredentials credentials){
            String safeDescription=credentials.mask(description);
            String safeDeclared=credentials.mask(declaredDescription);
            String safeSummary=credentials.mask(summary);
            WireShape safeWire=protectDefault(wireShape,credentials),safeSource=protectDefault(sourceShape,credentials),
                    safeSpec=protectDefault(specShape,credentials);
            if(safeDescription.equals(description)&&safeDeclared.equals(declaredDescription)&&safeSummary.equals(summary)
                    &&safeWire==wireShape&&safeSource==sourceShape&&safeSpec==specShape)return this;
            return new FieldFact(row,direction,location,path,sourceName,type,safeWire,required,safeDescription,safeDeclared,
                    evidence,safeSummary,validations,privacy,sourceScope,safeSource,safeSpec,specEvidence,requiredBySpec);
        }
        FieldFact withPrivacy(SemanticEntry row,List<PrivacyClassifier.Match> matches){
            return new FieldFact(row,direction,location,path,sourceName,type,wireShape,required,description,declaredDescription,
                    evidence,summary,validations,matches,sourceScope,sourceShape,specShape,specEvidence,requiredBySpec);
        }
        private static WireShape protectDefault(WireShape shape,RequestCredentials credentials){
            return shape!=null&&shape.defaultDeclared&&credentials.containsProtected(shape.defaultValue)?shape.withDefault(null):shape;
        }
        /** 명세 비교의 위치와 경로를 정확하게 구분한다. */
        public String specKey(){return direction+"/"+location+"/"+path;}
        /** 보호정보 분류 근거의 표시값은 원래 규칙 ID를 보존한다. */
        public String privacyText(){List<String> values=new ArrayList<>();for(PrivacyClassifier.Match m:privacy)values.add(m.kind+" / "+m.rule+" / 판단 "+m.status);return String.join("\n",values);}
    }
    /** 분석 결과와 생성 가능한 요청을 보존한다. */
    public static final class Result {
        public final List<Row> rows=new ArrayList<>(), sqlRows=new ArrayList<>();
        public final List<PostmanSamples.Request> requests=new ArrayList<>();
        public final List<io.javaapplicationanalyzer.model.Diagnostic> diagnostics=new ArrayList<>();
        public int parsed,failed;
        private List<SymbolFact> symbols=Collections.emptyList();
        public List<SymbolFact> symbols(){return symbols;}
        private List<BodyCoverageFact> bodyCoverage=Collections.emptyList();
        private boolean closedStaticScope;
        private AnalysisCoverage.Entry declarationCoverage,callCoverage,configCoverage,flowCoverage,sqlCoverage;
        public List<BodyCoverageFact> bodyCoverage(){return bodyCoverage;}
        private List<RuleObservationFact> ruleObservations=Collections.emptyList();
        public List<RuleObservationFact> ruleObservations(){return ruleObservations;}
        private List<RuleSiteFact> ruleSites=Collections.emptyList();
        private Map<String,RuleScopeProof> ruleScopeProofs=Collections.emptyMap();
        public List<RuleSiteFact> ruleSites(){return ruleSites;}
        static Result project(SemanticResult source){
            LegacyRowBridge bridge=new LegacyRowBridge();Result result=new Result();
            result.rows.addAll(bridge.exportRows(source.rows));result.sqlRows.addAll(bridge.exportRows(source.sqlRows));
            result.requests.addAll(bridge.requests());result.diagnostics.addAll(source.diagnostics);result.parsed=source.parsed;result.failed=source.failed;
            result.symbols=source.symbols;result.bodyCoverage=source.bodyCoverage;result.closedStaticScope=source.closedStaticScope;result.declarationCoverage=source.declarationCoverage;result.callCoverage=source.callCoverage;result.configCoverage=source.configCoverage;result.flowCoverage=source.flowCoverage;result.sqlCoverage=source.sqlCoverage;result.ruleObservations=source.ruleObservations;result.ruleSites=source.ruleSites;result.ruleScopeProofs=source.ruleScopeProofs;
            return result;
        }
        SemanticResult semantic(LegacyRowBridge bridge){
            SemanticResult result=new SemanticResult();
            result.rows.addAll(bridge.importRows(rows));result.sqlRows.addAll(bridge.importRows(sqlRows));
            result.diagnostics.addAll(diagnostics);result.parsed=parsed;result.failed=failed;
            result.symbols=symbols;result.bodyCoverage=bodyCoverage;result.closedStaticScope=closedStaticScope;result.declarationCoverage=declarationCoverage;result.callCoverage=callCoverage;result.configCoverage=configCoverage;result.flowCoverage=flowCoverage;result.sqlCoverage=sqlCoverage;result.ruleObservations=ruleObservations;result.ruleSites=ruleSites;result.ruleScopeProofs=ruleScopeProofs;return result;
        }
    }
    interface SourceParser { List<JavaAstParser.Parsed> parse(SourceFile file,Settings settings)throws IOException; }
    private final Settings settings;
    private final SourceParser parser;
    private int reusedCalls, reusedWrites;
    public JavaSourceAnalyzer(){this(Settings.defaults());}
    public JavaSourceAnalyzer(Settings settings){this(settings,(file,configuration)->JavaAstParser.parse(file,configuration.maxFileBytes,configuration::decode));}
    JavaSourceAnalyzer(Settings settings,SourceParser parser){this.settings=Objects.requireNonNull(settings);this.parser=Objects.requireNonNull(parser);}
    public Result analyze(Inventory inventory,String baseUrl){return Result.project(analyzeSemantic(inventory,baseUrl));}
    public Result analyze(Inventory inventory,String baseUrl,ProjectStructure structure){return Result.project(analyzeSemantic(inventory,baseUrl,structure));}
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl){
        JavaAnalysisSession session=new JavaAnalysisSession(settings,parser);
        SemanticResult result=session.analyzeSemantic(inventory,baseUrl);
        reusedCalls=session.reusedCallSummaries();reusedWrites=session.reusedWriteSummaries();return result;
    }
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl,ProjectStructure structure){
        return analyzeSemantic(inventory,baseUrl,structure,(stage,count)->{});
    }
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl,ProjectStructure structure,AnalysisPipeline.Observer observer){
        return analyzeSemantic(inventory,baseUrl,structure,observer,null,null);
    }
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl,ProjectStructure structure,AnalysisPipeline.Observer observer,SpecAnalyzer specs,DdlCatalog ddl){
        JavaAnalysisSession session=new JavaAnalysisSession(settings,parser);
        session.setSpecs(specs);
        session.setDdl(ddl);
        SemanticResult result=session.analyzeSemantic(inventory,baseUrl,structure,observer);
        reusedCalls=session.reusedCallSummaries();reusedWrites=session.reusedWriteSummaries();return result;
    }
    int reusedCallSummaries(){return reusedCalls;}
    int reusedWriteSummaries(){return reusedWrites;}
    static String safeDescription(String value){return JavaAnalysisSession.safeDescription(value);}
}
