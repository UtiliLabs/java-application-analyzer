package io.javaapplicationanalyzer.analysis;

import static io.javaapplicationanalyzer.analysis.HttpRequestSyntax.*;
import static io.javaapplicationanalyzer.analysis.BooleanSemantics.*;
import static io.javaapplicationanalyzer.analysis.DeclaredTypeResolver.typeArguments;
import io.javaapplicationanalyzer.analysis.InvocationResolver.Target;
import static io.javaapplicationanalyzer.analysis.InvocationResolver.staticArgumentType;
import io.javaapplicationanalyzer.analysis.DtoShapeAnalyzer.DtoUse;
import io.javaapplicationanalyzer.analysis.DtoShapeAnalyzer.DtoField;
import io.javaapplicationanalyzer.analysis.DtoShapeAnalyzer.Direction;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.*;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.BranchValue;
import io.javaapplicationanalyzer.analysis.ExpressionFlow.ConditionPath;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.analysis.DataOrigin.Protection;
import io.javaapplicationanalyzer.analysis.ReferenceValue.Nullness;
import io.javaapplicationanalyzer.analysis.DataOrigin.HttpRequestFact;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;
import io.javaapplicationanalyzer.analysis.SpringRouteAnalyzer.Mapping;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.JsonReader;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.request.*;

import java.io.IOException;
import java.util.*;

/**
 * 분석 실행별 업무 어댑터. 공통 실행기와 선언·업무 규칙을 연결한다.
 * 대상 코드를 AST로 읽으며 컴파일러 또는 어노테이션 프로세서를 호출하거나 대상 코드를 실행하지 않는다.
 * 정적 선언과 추론을 분리하고 미해결 타입을 음성으로 판정하지 않는다.
 */
final class JavaAnalysisSession {
    private static final String SPRING="org.springframework.web.bind.annotation.";
    private static final Set<String> KNOWN_TYPES=new HashSet<>();
    static {KNOWN_TYPES.addAll(SpringDispatchEvidence.annotationTypes());KNOWN_TYPES.add(WebDeclarationRules.RATE_LIMIT_ANNOTATION);}
    static {for(String n:Arrays.asList("RestController","ResponseBody","RequestMapping","RequestMethod","GetMapping","PostMapping","PutMapping","PatchMapping","DeleteMapping","PathVariable","RequestParam","RequestHeader","CookieValue","RequestBody","ModelAttribute","RequestPart","InitBinder"))KNOWN_TYPES.add(SPRING+n);for(String n:Arrays.asList("NotNull","NotBlank","NotEmpty","Size","Min","Max","DecimalMin","DecimalMax","Pattern","Email","Positive","Negative","PositiveOrZero","NegativeOrZero","Null","AssertTrue","AssertFalse","Digits")){KNOWN_TYPES.add("javax.validation.constraints."+n);KNOWN_TYPES.add("jakarta.validation.constraints."+n);}Collections.addAll(KNOWN_TYPES,"org.springframework.stereotype.Controller","org.springframework.stereotype.Service","org.springframework.stereotype.Component","org.springframework.stereotype.Repository","org.springframework.http.ResponseEntity","org.springframework.web.client.RestTemplate","java.util.List","java.util.Set","java.util.Collection","java.util.Random","java.util.Base64","java.security.MessageDigest","javax.crypto.Cipher","javax.crypto.spec.SecretKeySpec","javax.crypto.spec.IvParameterSpec","javax.crypto.spec.GCMParameterSpec","java.io.ObjectInputStream","java.net.URL","org.slf4j.Logger","org.apache.logging.log4j.Logger","com.fasterxml.jackson.annotation.JsonIgnore","com.fasterxml.jackson.annotation.JsonProperty","io.swagger.v3.oas.annotations.Operation","io.swagger.v3.oas.annotations.media.Schema","io.swagger.annotations.ApiOperation","io.swagger.annotations.ApiModelProperty","org.springframework.security.access.prepost.PreAuthorize","org.springframework.security.access.prepost.PostAuthorize","org.springframework.scheduling.annotation.Scheduled");}
    static {for(String name:Arrays.asList("Select","Insert","Update","Delete","SelectProvider","InsertProvider","UpdateProvider","DeleteProvider"))KNOWN_TYPES.add("org.apache.ibatis.annotations."+name);Collections.addAll(KNOWN_TYPES,"org.apache.ibatis.annotations.Param","javax.net.ssl.HostnameVerifier","javax.net.ssl.SSLSession","javax.net.ssl.X509TrustManager","java.security.cert.X509Certificate","org.springframework.jdbc.core.JdbcTemplate","org.springframework.jdbc.core.JdbcOperations","java.sql.Statement","java.sql.Connection","java.sql.PreparedStatement","java.sql.CallableStatement","org.springframework.http.HttpMethod");}
    static {for(String prefix:Arrays.asList("javax.persistence.","jakarta.persistence."))for(String name:Arrays.asList("Entity","Table","Column","Id","EmbeddedId","Transient","Access","MappedSuperclass","OneToMany","OneToOne","ManyToOne","ManyToMany","Embedded"))KNOWN_TYPES.add(prefix+name);Collections.addAll(KNOWN_TYPES,"org.springframework.data.jpa.repository.Query","org.springframework.data.jpa.repository.JpaRepository","org.springframework.data.repository.CrudRepository","org.springframework.data.repository.ListCrudRepository","org.springframework.data.repository.PagingAndSortingRepository","org.springframework.transaction.annotation.Transactional");}
    static {Collections.addAll(KNOWN_TYPES,SPRING+"ResponseStatus",SPRING+"ExceptionHandler",SPRING+"ControllerAdvice",SPRING+"RestControllerAdvice","org.springframework.http.HttpStatus","org.springframework.web.server.ResponseStatusException","org.springframework.web.multipart.MultipartFile","io.swagger.v3.oas.annotations.tags.Tag","io.swagger.v3.oas.annotations.Parameter");KNOWN_TYPES.addAll(SinkCatalog.types());Collections.addAll(KNOWN_TYPES,"java.nio.file.Paths","java.nio.file.Path","java.io.File","org.springframework.cloud.openfeign.FeignClient","javax.xml.parsers.DocumentBuilderFactory","javax.xml.parsers.SAXParserFactory","org.xml.sax.XMLReader","java.lang.Runtime","java.lang.ProcessBuilder","javax.net.ssl.SSLContext","javax.xml.XMLConstants","javax.xml.transform.TransformerFactory","javax.xml.validation.SchemaFactory","javax.xml.stream.XMLInputFactory");}
    static {for(String name:Arrays.asList("JsonIgnoreProperties","JsonAutoDetect","JsonAnyGetter","JsonAnySetter","JsonUnwrapped","JsonView","JsonAlias","JsonTypeInfo","JsonCreator","JsonFormat","JsonValue","JsonGetter","JsonSetter"))KNOWN_TYPES.add("com.fasterxml.jackson.annotation."+name);for(String name:Arrays.asList("JsonNaming","JsonSerialize","JsonDeserialize"))KNOWN_TYPES.add("com.fasterxml.jackson.databind.annotation."+name);}
    static {Collections.addAll(KNOWN_TYPES,SpringAccessAnalyzer.HTTP,SpringAccessAnalyzer.CHAIN,SpringAccessAnalyzer.BEAN,SpringAccessAnalyzer.ORDER,SpringAccessAnalyzer.METHOD,SpringAccessAnalyzer.CUSTOMIZER,SpringAccessAnalyzer.WEB_CUSTOMIZER,"org.springframework.context.annotation.Profile","org.springframework.context.annotation.Conditional","org.springframework.web.client.RestClient","org.springframework.web.reactive.function.client.WebClient");for(String prefix:Arrays.asList("org.springframework.web.servlet.function.","org.springframework.web.reactive.function.server."))for(String name:Arrays.asList("RouterFunction","RouterFunctions","RequestPredicates","ServerRequest","ServerResponse"))KNOWN_TYPES.add(prefix+name);}
    static {Collections.addAll(KNOWN_TYPES,
            SpringAccessAnalyzer.LEGACY_ADAPTER,
            SpringAccessAnalyzer.MVC_CONFIGURER,SpringAccessAnalyzer.INTERCEPTOR_REGISTRY,
            SpringAccessAnalyzer.HANDLER_INTERCEPTOR,SpringAccessAnalyzer.FILTER_REGISTRATION,
            SpringAccessAnalyzer.BOOT_APPLICATION,SpringAccessAnalyzer.SERVLET_SCAN,
            "jakarta"+SpringAccessAnalyzer.WEB_FILTER,"javax"+SpringAccessAnalyzer.WEB_FILTER,
            "jakarta.servlet.Filter","javax.servlet.Filter","org.springframework.web.filter.GenericFilterBean","org.springframework.http.HttpHeaders",
            "javax.xml.parsers.DocumentBuilder",
            "org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity",
            "org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity",
            "org.springframework.security.config.core.GrantedAuthorityDefaults",
            "org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider",
            "org.springframework.security.oauth2.server.resource.authentication.OpaqueTokenAuthenticationProvider",
            "org.springframework.web.filter.OncePerRequestFilter",
            "org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter",
            "jakarta.servlet.http.HttpServletRequest","jakarta.servlet.http.HttpServletResponse","jakarta.servlet.FilterChain",
            "javax.servlet.http.HttpServletRequest","javax.servlet.http.HttpServletResponse","javax.servlet.FilterChain","java.io.PrintWriter",
            "org.springframework.core.io.Resource","org.springframework.core.io.ByteArrayResource","org.springframework.core.io.InputStreamResource",
            "org.springframework.web.multipart.MultipartFile","org.springframework.web.servlet.ModelAndView","org.springframework.util.MultiValueMap",
            "org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody");}
    static {Collections.addAll(KNOWN_TYPES,"java.util.Map","java.util.ArrayList","java.util.HashMap","java.math.BigDecimal","java.math.BigInteger","java.net.URI","java.net.http.HttpRequest","java.net.http.HttpResponse","java.net.http.HttpRequest.BodyPublishers","java.net.http.HttpResponse.BodyHandlers",SPRING+"CrossOrigin","java.io.FileInputStream","java.io.FileOutputStream","java.io.RandomAccessFile");}
    static {KNOWN_TYPES.addAll(PlatformTypeHierarchy.names());}
    static {Collections.addAll(KNOWN_TYPES,"javax.validation.Valid","jakarta.validation.Valid",
            "org.springframework.validation.annotation.Validated","org.springframework.security.access.annotation.Secured",
            "javax.annotation.security.RolesAllowed","jakarta.annotation.security.RolesAllowed",
            "javax.annotation.security.PermitAll","jakarta.annotation.security.PermitAll",
            "javax.annotation.security.DenyAll","jakarta.annotation.security.DenyAll",
            "org.springframework.boot.autoconfigure.condition.ConditionalOnProperty");}
    private static final List<String> CLASSES=Arrays.asList("PI","CREDIT","SENSITIVE","UNIQUE","AUTH");
    private JavaDeclarationIndex declarations;
    private DeclaredTypeResolver declaredTypes;
    private InvocationResolver invocations;
    private TypeHierarchy hierarchy;
    private RuntimeTypeRelations runtimeTypes;
    private ObjectLayoutIndex objectLayouts;
    private DtoShapeAnalyzer dtoShapes;
    private final Map<Type,JpaMapping> entities=new LinkedHashMap<>();
    private ProjectStructure project;
    private final Map<String,List<CallEffect>> methodEffects=new LinkedHashMap<>();
    /** 선언 타입이 알려진 목적지 호출의 정적 근거이다. */
    private static final class CallEffect {
        final String key,value,file,location;
        final Tree site;
        CallEffect(String key,String value,String file,String location,Tree site){
            this.key=key;this.value=value;this.file=file;this.location=location;this.site=site;
        }
    }
    private final Map<String,List<SemanticEntry>> methodIssues=new LinkedHashMap<>();
    private final Map<String,List<RuleObservationFact>> methodObservations=new LinkedHashMap<>();
    private final Map<String,List<RuleSiteFact>> methodRuleSites=new LinkedHashMap<>();
    private final StandardRuleTargets standardRuleTargets=new StandardRuleTargets();
    private final SqlRuleCoverage sqlRuleCoverage=new SqlRuleCoverage();
    private final FlowCoverage flowCoverage=new FlowCoverage();
    private final RequestBodyRuleCoverage requestBodyRuleCoverage;
    private final SinkRuleCoverage sinkRuleCoverage;
    private final ResponseRuleCoverage responseRuleCoverage;
    private ObjectAccessRuleCoverage objectAccessCoverage;
    private SpringRouteAnalyzer springRoutes;
    private final Map<Type,List<Type>> implementations=new IdentityHashMap<>();
    private final Map<VariableTree,InheritedBinding> inheritedBindings=new IdentityHashMap<>();
    private static final List<String> REQUEST_BINDINGS=Arrays.asList("PathVariable","RequestParam","RequestHeader","CookieValue","RequestBody","ModelAttribute","RequestPart");
    private static final class InheritedBinding {final Unit unit;final VariableTree source;InheritedBinding(Unit unit,VariableTree source){this.unit=unit;this.source=source;}}
    /** 구현 메서드에 직접 선언이 없을 때 검증된 상위 바인딩만 사용한다. */
    private AnnotationTree binding(Type t,VariableTree v,String name){InheritedBinding parent=inheritedBindings.get(v);return parent==null?t.u.ann(v.getModifiers(),SPRING+name):parent.unit.ann(parent.source.getModifiers(),SPRING+name);}
    private Unit bindingUnit(Type t,VariableTree v){InheritedBinding parent=inheritedBindings.get(v);return parent==null?t.u:parent.unit;}
    /** 상위와 구현의 정확한 타입, 단일 바인딩, 동일한 암묵 이름 또는 명시 이름만 허용한다. */
    private Map<VariableTree,InheritedBinding> inheritedParameters(Type t,MethodTree m,Type parent,MethodTree declaration){
        Map<VariableTree,InheritedBinding> mapped=new IdentityHashMap<>();
        if(!m.getTypeParameters().isEmpty()||!declaration.getTypeParameters().isEmpty()||!parent.c.getTypeParameters().isEmpty())return null;
        for(int i=0;i<m.getParameters().size();i++){
            VariableTree v=m.getParameters().get(i),p=declaration.getParameters().get(i);
            String a=declaredTypes.resolve(t.u,variableType(v),Collections.emptyMap(),0),b=declaredTypes.resolve(parent.u,variableType(p),Collections.emptyMap(),0);
            if(a==null||!a.equals(b))return null;
            int own=0,upper=0;AnnotationTree inherited=null;
            for(String name:REQUEST_BINDINGS){if(t.u.ann(v.getModifiers(),SPRING+name)!=null)own++;AnnotationTree annotation=parent.u.ann(p.getModifiers(),SPRING+name);if(annotation!=null){upper++;inherited=annotation;}}
            if(own>1||upper!=1)return null;
            if(own==1)continue; // 명시적 구현 바인딩 우선.
            String wire=requestWireName(inherited,p.getName().toString());if(wire==null||!wire.equals(requestWireName(inherited,v.getName().toString())))return null;
            // 상위 검증 제약의 런타임 적용을 추정하지 않는다. 단순 바인딩만 안전하게 상속한다.
            if(p.getModifiers().getAnnotations().size()!=1)return null;
            mapped.put(v,new InheritedBinding(parent.u,p));
        }
        return mapped;
    }
    private ResolutionLimits resolutionLimits;
    private final Settings settings;
    /** 파서 어댑터의 경계를 고정한다. 일반 실행은 JDK 자동 선택 경로만 사용한다. */
    private final SourceParser parser;
    // AST별 불변 기본형 파라미터 및 분기 사용 정보를 한 분석 실행 안에서만 재사용한다.
    /** 설정은 한 분석 실행에만 적용하고 다른 실행과 공유하지 않는다. */
    private SpecAnalyzer specs;
    private DdlCatalog ddl;
    private final RequestCredentials.ValueIndex credentialValues=new RequestCredentials.ValueIndex();
    private final Set<String> credentialEnumConstants=new HashSet<>();
    JavaAnalysisSession(Settings settings,SourceParser parser){this.settings=Objects.requireNonNull(settings);this.parser=Objects.requireNonNull(parser);this.requestBodyRuleCoverage=new RequestBodyRuleCoverage(settings);this.sinkRuleCoverage=new SinkRuleCoverage(settings);this.responseRuleCoverage=new ResponseRuleCoverage(settings);}
    void setSpecs(SpecAnalyzer specs){this.specs=specs;}
    void setDdl(DdlCatalog ddl){this.ddl=ddl;}
    /** 각 파일을 독립 파싱한 후 타입 선언을 색인하고 API를 추출한다. */
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl){
        ProjectStructure structure=new ProjectStructure(settings);List<io.javaapplicationanalyzer.model.Diagnostic> diagnostics=new ArrayList<>();structure.analyzeSemantic(inventory,diagnostics);
        SemanticResult result=analyzeSemantic(inventory,baseUrl,structure,(stage,count)->{});result.diagnostics.addAll(diagnostics);return result;
    }
    /** 이미 수집한 모듈 선언을 공유하여 빌드 파일을 반복 분석하지 않는다. */
    SemanticResult analyzeSemantic(Inventory inventory,String baseUrl,ProjectStructure structure,AnalysisPipeline.Observer observer){
        project=Objects.requireNonNull(structure);
        if(ddl==null){ddl=new DdlCatalog(settings,project);ddl.analyzeSemantic(inventory,new ArrayList<>());}
        resolutionLimits=new ResolutionLimits(settings.maxCallDepth,settings.maxPathsPerEntry);
        declarations=new JavaDeclarationIndex(project.visibility(),KNOWN_TYPES);declaredTypes=new DeclaredTypeResolver(declarations);invocations=new InvocationResolver(declarations,declaredTypes,resolutionLimits);
        exceptions=new ExceptionTypeResolver(invocations,declarations);dtoShapes=new DtoShapeAnalyzer(declarations,declaredTypes);callSiteCoverage.reset();flowCoverage.reset();reusedCallSummaries=0;reusedWriteSummaries=0;methodShapes.clear();staticStrings.clear();initializationPlans.clear();staticCalls.clear();declaredTypeCache.clear();clearLexicalIndexes();memberTypeCache.clear();methodIssues.clear();methodObservations.clear();methodRuleSites.clear();standardRuleTargets.reset();sqlRuleCoverage.reset();requestBodyRuleCoverage.reset();sinkRuleCoverage.reset();responseRuleCoverage.reset();implementations.clear();entities.clear();methodEffects.clear();inheritedBindings.clear();SemanticResult r=new SemanticResult();
        objectAccessCoverage=new ObjectAccessRuleCoverage(settings);r.objectAccessCoverage=objectAccessCoverage;
        DeclarationCensus declarationCensus=new DeclarationCensus();
        int javaFiles=(int)inventory.files.stream().filter(f->f.kind.equals("JAVA")).count();
        observer.javaFiles(0,0,javaFiles);
        long total=0;for(SourceFile f:inventory.files)if(f.kind.equals("JAVA")){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            if((total+=f.bytes)>64L*1024*1024){r.failed++;note(r,"JAVA_TOTAL_LIMIT",f.relativePath,"현재 AST 메모리 상한 초과");}
            else try{parse(f,r,declarationCensus);r.parsed++;}catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}catch(IOException|RuntimeException|StackOverflowError e){r.failed++;note(r,"JAVA_PARSE",f.relativePath,"Java 구문 분석 실패 또는 제한 초과");}
            observer.javaFiles(r.parsed,r.failed,javaFiles);
        }
        declarations.seal();hierarchy=new TypeHierarchy(declarations,resolutionLimits);invocations.bindHierarchy(hierarchy);runtimeTypes=invocations.runtimeTypes();objectLayouts=new ObjectLayoutIndex(declarations,invocations);springRoutes=new SpringRouteAnalyzer(declarations);List<Type> ordered=declarations.types();flowCoverage.reconcile(ordered);r.symbols=declarations.snapshot(r.diagnostics);
        for(Type t:ordered)for(Tree child:t.c.getMembers())if(child instanceof ClassTree&&scopedTypes(t.u,t.fq+"."+((ClassTree)child).getSimpleName()).isEmpty())note(r,"INNER_TYPE_PARTIAL",t.u.loc(child),"비정적 내부 타입의 외부 인스턴스 문맥 미해결");
        // 선언 인덱스는 한 번만 만든다. 실제 런타임 Bean 선택을 분석 결과로 확정하지 않는다.
        for(Type t:ordered)if((t.c.getKind()==Tree.Kind.CLASS||t.c.getKind().name().equals("RECORD"))&&!t.c.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.ABSTRACT)&&t.c.getTypeParameters().isEmpty()){
            Set<Type> contracts=new LinkedHashSet<>();
            if(hierarchy.contracts(t,contracts))for(Type parent:contracts)implementations.computeIfAbsent(parent,k->new ArrayList<>()).add(t);
            else note(r,"DISPATCH_HIERARCHY_PARTIAL",t.u.loc(t.c),"구현 계층의 순환 또는 탐색 한도 초과");
        }
        for(Type t:ordered)collectEntity(t,r);
        requestBodyRuleCoverage.enumerate(ordered,JavaAnalysisSession::semanticMethodKey);
        responseRuleCoverage.enumerate(ordered,springRoutes,JavaAnalysisSession::semanticMethodKey);
        objectAccessCoverage.enumerate(ordered,JavaAnalysisSession::semanticMethodKey);
        // Enumerate all supported declaration-rule targets before evaluating any method.
        for(Type t:ordered){
            AnnotationTree cors=t.u.ann(t.c.getModifiers(),WebDeclarationRules.CORS);
            if(cors!=null)standardRuleTargets.register(cors,new StandardRuleTargets.Target("CORS_OPEN",StableId.of("SYMBOL",t.u.file.relativePath,t.fq,"TYPE"),"DECLARATION",t.u.loc(cors),t.fq,false));
            declareRateLimit(t,t.c.getModifiers(),StableId.of("SYMBOL",t.u.file.relativePath,t.fq,"TYPE"));
            for(VariableTree field:t.fields)if(secretTarget(field)){
                String typeId=StableId.of("SYMBOL",t.u.file.relativePath,t.fq,"TYPE");
                String symbol=StableId.of("SYMBOL",typeId,"FIELD",field.getName().toString());
                standardRuleTargets.register(field,new StandardRuleTargets.Target("SECRET_HARDCODE",symbol,"DECLARATION",t.u.loc(field),t.fq,false));
            }
            for(MethodTree method:t.methods){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            try{enumerateStandardRuleTargets(t,method);}
            catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
            catch(MethodLexicalIndex.Limit limit){note(r,"JAVA_RULE_TARGETS_LIMIT",t.u.loc(method),limit.getMessage()+" 상한 초과");}
            catch(RuntimeException|StackOverflowError ex){note(r,"JAVA_RULE_TARGETS",t.u.loc(method),"보안 평가 대상 열거 실패");}
            }
        }
        for(Type t:ordered){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            try{extract(t,r,baseUrl);}
            catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
            catch(MethodLexicalIndex.Limit limit){note(r,"JAVA_EXTRACT_LIMIT",t.u.file.relativePath,limit.getMessage()+" 상한 초과");}
            catch(RuntimeException|StackOverflowError e){note(r,"JAVA_EXTRACT",t.u.file.relativePath,"일부 선언 해석 실패");}
        }
        // 표준 필터 체인의 직접 선언을 API별 정적 인가 후보로 연결한다.
        SpringAccessAnalyzer accessAnalyzer=new SpringAccessAnalyzer(settings,inventory,declarations);
        for(Type t:ordered)try{
            accessAnalyzer.collect(t,name->{
                String resolved=declaredTypes.resolve(t.u,name,Collections.emptyMap(),0);
                return resolved==null?t.u.resolve(name):resolved;
            },t.u::loc);
        }catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}catch(RuntimeException|StackOverflowError ex){note(r,"ACCESS_CHAIN_PARTIAL",t.u.file.relativePath,"필터 체인 선언 해석 실패");}
        accessAnalyzer.auditCsrf(ordered);accessAnalyzer.link(r.rows);
        // 소스에서 제한 정책을 발견하지 못해도 Gateway와 운영 정책의 적용 여부는 판정할 수 없다.
        if(r.rows.stream().anyMatch(row->row.domain==SemanticEntry.Domain.API))standardRuleTargets.incomplete(WebDeclarationRules.RATE_LIMIT_RULE);
        // 같은 호출 주소가 여러 선언을 가리키면 각각의 API를 보존하되 자동 요청은 금지한다.
        rejectConflictingRequests(r);
        // 호출 후보가 연결된 보안 이슈는 동일 ID로 투영한다.
        Set<String> linked=new HashSet<>();for(SemanticEntry row:r.rows)if(Arrays.asList("API","ENTRY").contains(row.get("ROW_TYPE")))for(String method:row.methodCandidates)for(SemanticEntry issue:methodIssues.getOrDefault(method,Collections.emptyList())){SecurityRules.link(row,issue);linked.add(issue.get("ENTRY_ID"));}
        for(List<SemanticEntry> issues:methodIssues.values())for(SemanticEntry issue:issues)if(!linked.contains(issue.get("ENTRY_ID")))r.rows.add(issue);
        // Link observed static controls using the same resolved method identity as findings.
        // Unlinked observations remain in project scope without creating synthetic findings.
        for(SemanticEntry row:r.rows)if(Arrays.asList("API","ENTRY").contains(row.get("ROW_TYPE")))for(String method:row.methodCandidates)for(RuleObservationFact observation:methodObservations.getOrDefault(method,Collections.emptyList()))row.ruleObservations.putIfAbsent(observation.id,observation);
        Map<String,RuleObservationFact> allObservations=new TreeMap<>();for(List<RuleObservationFact> observations:methodObservations.values())for(RuleObservationFact observation:observations)allObservations.putIfAbsent(observation.id,observation);
        r.ruleObservations=Collections.unmodifiableList(new ArrayList<>(allObservations.values()));
        for(SemanticEntry row:r.rows)if(Arrays.asList("API","ENTRY").contains(row.get("ROW_TYPE")))for(String method:row.methodCandidates)for(RuleSiteFact site:methodRuleSites.getOrDefault(method,Collections.emptyList()))row.ruleSites.merge(site.id,site,RuleSiteFact::merge);
        Map<String,RuleSiteFact> allSites=new TreeMap<>();for(List<RuleSiteFact> sites:methodRuleSites.values())for(RuleSiteFact site:sites)allSites.merge(site.id,site,RuleSiteFact::merge);
        for(RuleSiteFact site:requestBodyRuleCoverage.sites())allSites.merge(site.id,site,RuleSiteFact::merge);
        for(RuleSiteFact site:sinkRuleCoverage.sites())allSites.merge(site.id,site,RuleSiteFact::merge);
        for(RuleSiteFact site:responseRuleCoverage.sites())allSites.merge(site.id,site,RuleSiteFact::merge);
        r.ruleSites=Collections.unmodifiableList(new ArrayList<>(allSites.values()));
        // 모든 메서드를 수집한 뒤 API/비API 진입점에 실제 선언 효과를 투영한다.
        Set<Tree> connectedEffects=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        for(SemanticEntry row:r.rows)if(row.kind==SemanticEntry.Kind.API||row.kind==SemanticEntry.Kind.ENTRY)
            for(String method:row.methodCandidates)for(CallEffect effect:methodEffects.getOrDefault(method,Collections.emptyList())){
                if(row.reachedEffects.contains(effect.site)){
                    row.add(effect.key,effect.value);
                    row.evidence(effect.file,effect.location);
                    connectedEffects.add(effect.site);
                }
            }
        for(Map.Entry<String,List<CallEffect>> e:methodEffects.entrySet()){
            List<CallEffect> unlinked=e.getValue().stream().filter(effect->!connectedEffects.contains(effect.site)).collect(java.util.stream.Collectors.toList());
            if(unlinked.isEmpty())continue;
            SemanticEntry row=new SemanticEntry(StableId.of("ENTRY",e.getKey(),"EFFECT"),"UNLINKED","데이터·호출 흐름");
            row.put("ENTRY_SOURCE",e.getKey());row.confidence(Confidence.PARTIAL);
            for(CallEffect effect:unlinked){row.add(effect.key,effect.value);row.evidence(effect.file,effect.location);}
            r.rows.add(row);
        }
        // The independent coverage producer owns the declaration proof and diagnostics.
        StaticBodyCoverage coverage=new StaticBodyCoverage(ordered,invocations,this::lexicalIndex,(owner,method)->{
            staticCallSummary(owner,method);
            return callSiteCoverage::resolvedDeclaration;
        });
        Set<MethodTree> closedRoots=Collections.newSetFromMap(new IdentityHashMap<>());
        for(Type owner:ordered){
            if(objectLayouts.staticInitializerResolved(owner))flowCoverage.certifyInitializer(owner.c,true);
            else flowCoverage.unsupportedStaticInitializer(owner.c);
        }
        for(Map.Entry<MethodTree,Type> target:coverage.targets().entrySet()){
            MethodTree method=target.getKey();
            Type owner=target.getValue();
            // 대표 호출 인자로 좁아진 방문은 전체 스칼라 입력 범위의 종료 근거가 되지 않는다.
            SemanticEntry evidence=new SemanticEntry(semanticMethodKey(owner,method),"UNLINKED","본문 종료 대조");
            FlowState direct=new FlowState(evidence);
            direct.closedRoot=method;
            direct.closedCallWitnesses=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            try{
                if(method.getReturnType()==null)executeConstructorScope(owner,method,direct);
                else executeBodyScope(owner,method,direct);
            }
            catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
            catch(MethodLexicalIndex.Limit limit){
                direct.entryExit=MethodExecutionEngine.Evidence.LIMIT;
                flowCoverage.unavailable(method,direct.entryExit);
                note(r,"JAVA_FLOW_LIMIT",owner.u.loc(method),limit.getMessage()+" 상한 초과");
            }
            catch(RuntimeException|StackOverflowError error){
                direct.entryExit=MethodExecutionEngine.Evidence.ERROR;
                flowCoverage.unavailable(method,direct.entryExit);
                note(r,"JAVA_FLOW_RECONCILIATION",owner.u.loc(method),"공통 실행의 본문 종료 근거 수집 실패");
            }
            if(!coverage.knownLayout(owner)||!closedCallScope(owner,method)){
                // 열린 디스패치의 종료 관찰은 보존하되 전체 수신자 범위로 승격하지 않는다.
                continue;
            }
            if(!flowCoverage.reconcileNoExternalFlow(method,direct.entryExit)){
                note(r,"JAVA_FLOW_EXIT_UNRESOLVED",owner.u.loc(method),"폐쇄 선언 범위에서는 본문의 정상·예외 종료 및 효과 근거가 필요합니다.");
            }else {
                closedRoots.add(method);
                direct.closedCallWitnesses.forEach(callSiteCoverage::certifyClosedExecution);
            }
        }
        for(Type owner:ordered){
            if(!coverage.knownLayout(owner)||!flowCoverage.hasInstanceInitializer(owner.c))continue;
            List<MethodTree> constructors=new ArrayList<>();
            for(MethodTree method:owner.methods)if(method.getReturnType()==null)constructors.add(method);
            if(constructors.isEmpty())executeImplicitInitializerScope(owner);
            if(constructors.stream().allMatch(closedRoots::contains))flowCoverage.certifyInitializer(owner.c,false);
        }
        r.closedStaticScope=coverage.closedScope(closedRoots::contains,owner->flowCoverage.initializersResolved(owner.c));
        r.bodyCoverage=coverage.facts(flowCoverage::boundedExit);
        r.diagnostics.addAll(coverage.diagnostics(inventory,r.diagnostics,flowCoverage::boundedExit,owner->flowCoverage.initializersResolved(owner.c)));
        r.declarationCoverage=declarationCensus.reconcile(r.symbols,r.failed==0&&r.parsed==javaFiles&&StageCoverage.discovery(inventory).state==AnalysisCoverage.State.COMPLETE&&r.diagnostics.stream().noneMatch(d->Arrays.asList("JAVA_AST_UNSUPPORTED","SYMBOL_COLLISION").contains(d.code)));
        auditStandardRuleTargets(ordered);
        sinkRuleCoverage.audit(ordered);
        boolean sourceCensusComplete=r.failed==0&&r.parsed==javaFiles&&StageCoverage.discovery(inventory).state==AnalysisCoverage.State.COMPLETE&&r.declarationCoverage.state==AnalysisCoverage.State.COMPLETE;
        boolean javaRuleEnumerationComplete=sourceCensusComplete&&inventory.diagnostics.stream().noneMatch(d->d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED)
                &&r.diagnostics.stream().noneMatch(d->Arrays.asList("JAVA_AST_UNSUPPORTED","JAVA_EXTRACT","JAVA_EXTRACT_LIMIT","JAVA_METHOD_LIMIT","JAVA_PARSE","JAVA_TOTAL_LIMIT","SYMBOL_COLLISION","JAVA_RULE_TARGETS","JAVA_RULE_TARGETS_LIMIT","ACCESS_CHAIN_PARTIAL").contains(d.code));
        sqlRuleCoverage.auditJava(ordered);
        objectAccessCoverage.javaScope(javaRuleEnumerationComplete);
        Map<String,RuleScopeProof> proofs=new TreeMap<>(standardRuleTargets.proofs(javaRuleEnumerationComplete));
        proofs.putAll(sqlRuleCoverage.proofs("JAVA_SQL_DECLARATIONS",javaRuleEnumerationComplete));
        proofs.put("API_CSRF_DISABLED",accessAnalyzer.csrfProof(javaRuleEnumerationComplete));
        for(String rule:Arrays.asList(RequestBodyRuleCoverage.RULE,RequestBodyRuleCoverage.VALIDATION_RULE))
            proofs.put(rule,requestBodyRuleCoverage.proof(rule,javaRuleEnumerationComplete));
        sinkRuleCoverage.proofs(javaRuleEnumerationComplete).forEach((rule,proof)->proofs.merge(rule,proof,RuleScopeProof::merge));
        proofs.putAll(responseRuleCoverage.proofs(javaRuleEnumerationComplete));
        r.ruleScopeProofs=Collections.unmodifiableMap(proofs);
        // 정적 호출 해석은 진입점에서 연결된 보고서 행의 수와 무관하다.
        // 모든 색인 본문을 동일 캐시로 한 번 평가하고 미방문 생성·람다·참조는 남긴다.
        for(Type t:ordered){
            if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
            for(MethodTree method:t.methods){
                if(method.getBody()==null)continue;
                try{staticCallSummary(t,method);}
                catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
                catch(MethodLexicalIndex.Limit limit){
                    callSiteCoverage.producerFailure(MethodExecutionEngine.Evidence.LIMIT);
                    flowCoverage.unavailable(method,MethodExecutionEngine.Evidence.LIMIT);
                    note(r,"JAVA_CALL_LIMIT",t.u.loc(method),limit.getMessage()+" 상한 초과");
                }
                catch(RuntimeException|StackOverflowError ex){callSiteCoverage.producerFailure(MethodExecutionEngine.Evidence.ERROR);note(r,"JAVA_CALL_COVERAGE",t.u.loc(method),"정적 호출 지점 해석 실패");}
            }
            if(flowCoverage.hasInstanceInitializer(t.c)){
                try{scanStaticCalls(t,initializationPlan(t),false);}
                catch(java.util.concurrent.CancellationException cancelled){throw cancelled;}
                catch(MethodLexicalIndex.Limit limit){
                    callSiteCoverage.producerFailure(MethodExecutionEngine.Evidence.LIMIT);
                    flowCoverage.unavailableInitializer(t.c,MethodExecutionEngine.Evidence.LIMIT);
                    note(r,"JAVA_INITIALIZER_LIMIT",t.u.loc(t.c),limit.getMessage()+" 상한 초과");
                }
                catch(RuntimeException|StackOverflowError ex){callSiteCoverage.producerFailure(MethodExecutionEngine.Evidence.ERROR);note(r,"JAVA_CALL_COVERAGE",t.u.loc(t.c),"인스턴스 초기화의 호출 지점 해석 실패");}
            }
        }
        // 공통 실행 분모는 전체 AST에서 온다. 규칙 또는 선언 색인의 실패는 파싱된 실행 대상의 수를 바꾸지 않는다.
        boolean astInputComplete=r.failed==0&&r.parsed==javaFiles
                &&StageCoverage.discovery(inventory).state==AnalysisCoverage.State.COMPLETE;
        r.callCoverage=callSiteCoverage.snapshot(astInputComplete);
        r.flowCoverage=flowCoverage.snapshot(astInputComplete);
        flowCoverage.reset();
        callSiteCoverage.reset();
        clearLexicalIndexes();
        if(!credentialEnumConstants.isEmpty()){
            List<SymbolFact> safeSymbols=new ArrayList<>(r.symbols.size());
            for(SymbolFact symbol:r.symbols){
                if(credentialEnumConstants.contains(symbol.id))
                    symbol=new SymbolFact(symbol.id,symbol.ownerId,symbol.kind,symbol.module,symbol.file,"[REDACTED]",
                            symbol.signature,symbol.declaredType,symbol.evidence,symbol.confidence,symbol.parentTypes);
                safeSymbols.add(symbol);
            }
            r.symbols=FrozenValues.list(safeSymbols);
        }
        accessAnalyzer.protectCredentials(r.rows);
        for(SemanticEntry row:r.rows)row.protectCredentialMetadata();
        return r;
    }
    /** 동일 모듈 우선, 명시 직접 의존성 후보만 검색한다. 복수 선언은 임의 선택하지 않는다. */
    private List<Type> scopedTypes(Unit unit,String name){return declarations.lookup(unit,TypeEnvironment.raw(name));}
    /** 동일 Method·경로 또는 ANY 매핑의 충돌을 발견하면 잘못된 요청을 생성하지 않는다. */
    private static void rejectConflictingRequests(SemanticResult result){
        Map<String,List<SemanticEntry>> paths=new HashMap<>();for(SemanticEntry row:result.rows)if(row.get("ROW_TYPE").equals("API"))paths.computeIfAbsent(row.sourceScope.name()+" "+row.get("PATH").replaceAll("\\{[A-Za-z_][A-Za-z0-9_]*\\}","{}"),k->new ArrayList<>()).add(row);
        for(List<SemanticEntry> samePath:paths.values()){
            if(samePath.size()<2)continue;Map<String,Integer> counts=new HashMap<>();for(SemanticEntry row:samePath)counts.merge(row.get("METHOD"),1,Integer::sum);
            for(SemanticEntry row:samePath)if(counts.containsKey("ANY")||counts.get(row.get("METHOD"))>1){
                if(!counts.containsKey("ANY")&&samePath.size()<=64&&samePath.stream().filter(peer->peer!=row
                        &&peer.get("METHOD").equals(row.get("METHOD"))).allMatch(peer->distinctRequestMappings(row,peer)))continue;
                if(row.syntheticRequest!=null)row.syntheticRequest=row.syntheticRequest.conflict();
                row.add("DIAGNOSTICS","동일 호출 경로의 복수 API 선언 — 실제 적용 모듈·매핑 조건 미확인");
                row.add("CALL_READY","충돌 API — 자동 호출 명령 및 Postman 요청 미생성");
            }
        }
    }
    /** 합성 요청에 실제 반영된 양의 동등 조건만 다른 매핑을 구별하는 데 사용한다. */
    private static boolean distinctRequestMappings(SemanticEntry left,SemanticEntry right){
        if(left.syntheticRequest==null||right.syntheticRequest==null||!left.syntheticRequest.eligible||!right.syntheticRequest.eligible
                ||!left.sourceModule.equals(right.sourceModule))return false;
        Map<String,String> values=new HashMap<>();
        for(RouteCondition condition:left.routeConditions){
            String[] parts=requestEquality(condition,left.syntheticRequest);
            if(parts!=null)values.put(parts[0],parts[1]);
        }
        for(RouteCondition condition:right.routeConditions){
            String[] parts=requestEquality(condition,right.syntheticRequest);
            if(parts!=null&&values.containsKey(parts[0])&&!parts[1].equals(values.get(parts[0])))return true;
        }
        return false;
    }
    private static String[] requestEquality(RouteCondition condition,SyntheticRequest request){
        if(condition.match!=RouteCondition.Match.EQUAL||!condition.value.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}=[A-Za-z0-9_.-]{0,64}"))return null;
        String[] parts=condition.value.split("=",2);
        if(condition.kind.equals("params"))return Collections.singletonList(parts[1]).equals(request.queryValues.get(parts[0]))?new String[]{"query:"+parts[0],parts[1]}:null;
        if(condition.kind.equals("headers")&&request.fixedHeaders.entrySet().stream().anyMatch(h->h.getKey().equalsIgnoreCase(parts[0])&&h.getValue().equals(parts[1])))
            return new String[]{"header:"+parts[0].toLowerCase(Locale.ROOT),parts[1]};
        return null;
    }
    /** 원본 파일의 읽기량을 제한하고 컴파일러에 메모리 소스만 전달한다. */
    private void parse(SourceFile f,SemanticResult result,DeclarationCensus census)throws IOException{
        List<JavaAstParser.Parsed> parsedUnits=parser.parse(f,settings);
        for(JavaAstParser.Parsed unit:parsedUnits)census.enumerate(f.relativePath,unit.tree);
        declarations.add(f,parsedUnits);
        // A parsed but unmodeled construct must not be treated as fully analyzed.
        for(JavaAstParser.Parsed unit:parsedUnits){
            Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());Deque<Tree> pending=new ArrayDeque<>();pending.add(unit.tree);boolean unsupported=false;
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree tree=pending.removeFirst();if(!seen.add(tree))continue;
                callSiteCoverage.enumerate(tree);flowCoverage.enumerate(tree);
                if(tree.getKind()==Tree.Kind.OTHER&&!unsupported){
                    unsupported=true;
                    callSiteCoverage.incomplete(MethodExecutionEngine.Evidence.UNSUPPORTED);
                    flowCoverage.incomplete(MethodExecutionEngine.Evidence.UNSUPPORTED);
                    result.diagnostics.add(new Diagnostic("JAVA_AST_UNSUPPORTED",f.relativePath,Confidence.UNSUPPORTED,
                            "Java 구문 의미 모델 미지원 / line "+tree.line(),"소스 구문과 분석 지원 범위를 확인하세요."));
                }
                pending.addAll(tree.children());
            }
        }
    }

    /** 명시적 경로와 제한된 고정 합성/직접 상위 무인자 메서드 매핑을 해석한다. */
    private void extract(Type t,SemanticResult r,String base){Unit u=t.u;ClassTree c=t.c;
        boolean controller=u.ann(c.getModifiers(),SPRING+"RestController")!=null||u.ann(c.getModifiers(),"org.springframework.stereotype.Controller")!=null;
        List<Type> parents=hierarchy.direct(t);List<Mapping> classes=springRoutes.mappings(t,c.getModifiers(),r.diagnostics,true);
        boolean unknownClass=classes.isEmpty()&&springRoutes.declaresMapping(t,c.getModifiers(),true);
        if(classes.isEmpty()&&controller&&!unknownClass)for(Type p:parents){List<Mapping> inherited=springRoutes.mappings(p,p.c.getModifiers(),r.diagnostics,true);if(inherited.isEmpty()&&springRoutes.declaresMapping(p,p.c.getModifiers(),true))unknownClass=true;classes.addAll(inherited);}
        Mapping classRoute=classes.size()==1?classes.get(0):null;
        List<String> prefixes=unknownClass||classes.size()>1?Collections.emptyList():classRoute==null?Collections.singletonList(""):paths(classRoute.owner,classRoute.annotation);
        if(prefixes.isEmpty()&&controller)note(r,"ROUTE_UNRESOLVED",u.file.relativePath,"클래스 매핑 경로 또는 복수 선언 미해결");
        for(Tree field:c.getMembers())if(field instanceof VariableTree){
            VariableTree v=(VariableTree)field;
            StandardRuleTargets.Target secret=standardRuleTargets.get(v);
            if(secret!=null&&secret.rule.equals("SECRET_HARDCODE")){
                SecretValue evaluated=secretValue(v);
                recordTargetSite(secret.symbol,secret,evaluated.known);
                if(settings.enabled(secret.rule)&&evaluated.risk)r.rows.add(SecurityRules.candidateEntry(secret.rule,u.loc(v),u.pkg+"."+t.localName+"."+v.getName(),scope(t,null)));
            }
            for(Settings.SecurityRule rule:settings.securityRules.values())if(settings.enabled(rule.id)&&rule.kind.equals("field")&&rule.owner.equals(t.fq)&&rule.field.contentEquals(v.getName())&&compatible(rule.type,invocations.lexicalType(t,variableType(v))))
                r.rows.add(SecurityRules.customCandidate(rule,u.loc(v),t.fq+"."+v.getName(),scope(t,null)));
        }
        AnnotationTree classCors=t.u.ann(c.getModifiers(),WebDeclarationRules.CORS);
        AnnotationTree classRateLimit=t.u.ann(c.getModifiers(),WebDeclarationRules.RATE_LIMIT_ANNOTATION);
        StandardRuleTargets.Target classLimitTarget=classRateLimit==null?null:standardRuleTargets.get(classRateLimit);
        if(classLimitTarget!=null)recordTargetSite(classLimitTarget.symbol,classLimitTarget,false);
        WebDeclarationRules.Decision classCorsDecision=classCors==null?WebDeclarationRules.Decision.UNRESOLVED:WebDeclarationRules.cors(classCors);
        List<SemanticEntry> classCorsRoutes=new ArrayList<>();
        for(Tree member:c.getMembers())if(member instanceof MethodTree){MethodTree m=(MethodTree)member;List<SemanticEntry> routes=new ArrayList<>();
            try{
            assessRateLimit(t,m,classLimitTarget);
            if(controller){List<Mapping> mapped=springRoutes.mappings(t,m.getModifiers(),r.diagnostics,true);
                if(mapped.isEmpty()&&!springRoutes.declaresMapping(t,m.getModifiers(),true)&&m.getBody()!=null&&!m.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)&&!m.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PRIVATE)){
                    List<Mapping> inherited=new ArrayList<>();Map<VariableTree,InheritedBinding> bindings=new IdentityHashMap<>();for(Type p:parents)for(Tree pm:p.c.getMembers())if(pm instanceof MethodTree){MethodTree declared=(MethodTree)pm;
                        if(!declared.getName().equals(m.getName())||declared.getParameters().size()!=m.getParameters().size()||declared.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PRIVATE)||declared.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC))continue;
                        List<Mapping> candidates=springRoutes.mappings(p,declared.getModifiers(),r.diagnostics,true);if(candidates.isEmpty())continue;
                        Map<VariableTree,InheritedBinding> found=inheritedParameters(t,m,p,declared);
                        if(found!=null){inherited.addAll(candidates);bindings.putAll(found);}else note(r,"ROUTE_INHERITED_UNRESOLVED",u.loc(m),"상위 메서드 요청 바인딩 및 타입 매칭 미해결");
                    }if(inherited.size()==1){mapped.add(inherited.get(0));inheritedBindings.putAll(bindings);}else if(inherited.size()>1)note(r,"ROUTE_INHERITED_UNRESOLVED",u.loc(m),"복수 상위 매핑 후보 미해결");
                }
                if(mapped.size()==1)addRoutes(t,m,prefixes,mapped.get(0),classRoute,routes,r,base);
                else if(mapped.size()>1)note(r,"ROUTE_UNRESOLVED",u.loc(m),"복수 매핑 어노테이션 미해결");
            }
            // 모든 메서드를 검사하며 관련 API가 없는 보안 후보도 별도 범위에 기록한다.
            collectFunctionalRoutes(t,m,r);collectSql(t,m,r);collectJpaQueries(t,m,r);collectEffects(t,m);scanSecuritySites(t,m);localResourceRisks(t,m);if(classCors!=null&&!routes.isEmpty()){classCorsRoutes.addAll(routes);corsFinding(t,null,classCors,classCorsDecision,routes);}corsRisk(t,m,m.getModifiers(),routes);tlsControl(t,m);for(SemanticEntry row:routes){row.entryMethodKey=methodKey(t,m);trace(t,m,row,new HashSet<>(),0);interproceduralFlow(t,m,row);access(t,m,row);responseStatuses(t,m,row);}r.rows.addAll(routes);
            if(routes.isEmpty()&&u.ann(m.getModifiers(),SPRING+"ExceptionHandler")!=null){
                SemanticEntry handler=new SemanticEntry(StableId.of("ENTRY",semanticMethodKey(t,m),"EXCEPTION_HANDLER"),"ENTRY","데이터·호출 흐름");
                handler.entryMethodKey=methodKey(t,m);handler.put("ENTRY_SOURCE",methodKey(t,m));handler.put("CONTEXT","@ExceptionHandler 선언 / 적용 대상·예외 매핑 및 실제 처리 결과 미확인");handler.confidence(Confidence.PARTIAL);handler.put("MANUAL_YN","Y");handler.evidence(u.file.relativePath,u.loc(m));responseStatuses(t,m,handler);trace(t,m,handler,new HashSet<>(),0);r.rows.add(handler);
            }
            if(routes.isEmpty())for(String annotation:Arrays.asList("org.springframework.scheduling.annotation.Scheduled","org.springframework.kafka.annotation.KafkaListener","org.springframework.jms.annotation.JmsListener","org.springframework.context.event.EventListener"))if(u.ann(m.getModifiers(),annotation)!=null){SemanticEntry entry=new SemanticEntry(StableId.of("ENTRY",methodKey(t,m),annotation),"ENTRY","데이터·호출 흐름");entry.sourceModule=t.u.module;entry.sourceScope=t.u.file.scope;entry.entryMethodKey=methodKey(t,m);entry.put("ENTRY_SOURCE",methodKey(t,m));entry.put("CONTEXT",annotation+" 진입점 선언 / 실제 활성 상태 미확인");entry.confidence(Confidence.PARTIAL);entry.put("MANUAL_YN","Y");trace(t,m,entry,new HashSet<>(),0);r.rows.add(entry);break;}
            }catch(MethodLexicalIndex.Limit limit){
                String reason=limit.getMessage()+" 상한 초과 / "+u.loc(m);
                if(m.getBody()!=null)flowCoverage.unavailable(m,MethodExecutionEngine.Evidence.LIMIT);
                note(r,"JAVA_METHOD_LIMIT",u.loc(m),reason);
                for(SemanticEntry route:routes){
                    route.entryMethodKey=methodKey(t,m);
                    route.originPathsIncomplete=true;
                    route.originFlowIncomplete=true;
                    route.mapperTraceIncomplete=true;
                    route.add("DIAGNOSTICS",reason);
                }
                r.rows.addAll(routes);
            }
        }
        if(classCors!=null){
            StandardRuleTargets.Target target=standardRuleTargets.get(classCors);
            if(target!=null){
                boolean known=!classCorsRoutes.isEmpty()&&classCorsDecision!=WebDeclarationRules.Decision.UNRESOLVED;
                RuleSiteFact site=target.site(!settings.enabled(target.rule)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
                methodRuleSites.computeIfAbsent(target.symbol,key->new ArrayList<>()).add(site);
                for(SemanticEntry route:classCorsRoutes)route.ruleSites.merge(site.id,site,RuleSiteFact::merge);
            }
        }
    }
    /** 명시적인 함수형 라우팅의 정적 경로와 핸들러 참조를 분리한다. */
    private static final class FunctionalRoute {
        final String method,path; final ExpressionTree handler; final Tree source;
        FunctionalRoute(String method,String path,ExpressionTree handler,Tree source){this.method=method;this.path=path;this.handler=handler;this.source=source;}
    }
    private static final Set<String> HTTP_VERBS=new HashSet<>(Arrays.asList("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"));
    /** 단일 반환식의 표준 RouterFunctions.route(...) 또는 route().GET(...).build()만 해석한다. */
    private void collectFunctionalRoutes(Type owner,MethodTree method,SemanticResult result){
        if(method.getReturnType()==null||owner.u.ann(method.getModifiers(),SpringAccessAnalyzer.BEAN)==null||method.getBody()==null)return;
        String type=rawType(owner.u,method.getReturnType().toString());String prefix;
        if(type.equals("org.springframework.web.servlet.function.RouterFunction"))prefix="org.springframework.web.servlet.function.";
        else if(type.equals("org.springframework.web.reactive.function.server.RouterFunction"))prefix="org.springframework.web.reactive.function.server.";else return;
        responseRuleCoverage.unsupportedRoute();objectAccessCoverage.unsupportedRoute();
        if(method.getBody().getStatements().size()!=1||!(method.getBody().getStatements().get(0) instanceof ReturnTree)){note(result,"ROUTER_UNRESOLVED",owner.u.loc(method),"복합 RouterFunction 구성 미해결");return;}
        ExpressionTree expression=((ReturnTree)method.getBody().getStatements().get(0)).getExpression();List<FunctionalRoute> discovered=new ArrayList<>();
        Map<String,String> variables=declaredTypes(owner,method);
        if(!functionalRoutes(owner,expression,prefix,variables,discovered,0)||discovered.isEmpty()){note(result,"ROUTER_UNRESOLVED",owner.u.loc(method),"지원되지 않는 함수형 라우팅 표현식 또는 동적 조건");return;}
        int ordinal=0;
        for(FunctionalRoute route:discovered){
            // 같은 Bean 내 중복 등록도 별도 레코드로 남겨 요청 충돌 검사에 전달한다.
            String id=StableId.of("API",semanticMethodKey(owner,method),"ROUTER",route.method,route.path,Integer.toString(++ordinal));SemanticEntry row=new SemanticEntry(id,"API","API 상세");row.sourceModule=owner.u.module;row.sourceScope=owner.u.file.scope;
            row.put("METHOD",route.method);row.put("PATH",route.path);row.put("ENTRY_SOURCE",methodKey(owner,method)+" / 함수형 라우팅 선언");row.evidence(owner.u.file.relativePath,owner.u.loc(route.source));row.confidence(Confidence.PARTIAL, "명시 RouterFunction 경로; 실제 라우팅 조건 미확인");row.put("MANUAL_YN","Y");row.put("REVIEW_STATUS","미검토");
            row.apiBoundary=new ApiBoundary(owner.u.loc(route.source),safeDescription(method.getName()),false,
                    ApiBoundary.Body.UNKNOWN,false,false);
            for(String key:Arrays.asList("AUTHN","AUTHZ","DB_USED","EXT_USED","EXT_PRIV","RES_CLEAR","DB_CLEAR","EXT_CLEAR","LOG_PRIV","FINDING_YNU","SUSPECT_YNU"))row.put(key,"U");for(String cls:CLASSES){row.put("REQ_"+cls,"U");row.put("RES_"+cls,"U");}
            row.put("CALL_READY","함수형 ServerRequest/ServerResponse 바인딩 미해결 — 실행 요청 미생성");row.put("DIAGNOSTICS","함수형 요청/응답 구조·필터·Bean 활성화 및 실제 적용 순서 수동 확인");
            Target target=functionalHandler(owner,route.handler,prefix,variables);
            if(target!=null){row.entryMethodKey=methodKey(target.type,target.method);row.add("ENTRY_SOURCE",row.entryMethodKey);row.evidence(target.type.u.file.relativePath,target.type.u.loc(target.method));row.put("NAME_KO",methodLabel(target.method.getName().toString()));trace(target.type,target.method,row,new HashSet<>(),0);access(target.type,target.method,row);}
            else row.add("DIAGNOSTICS","함수형 핸들러 타입/메서드 참조 미해결");
            result.rows.add(row);
        }
    }
    /** 직접 팩터리/빌더만 해석하고 미지원 필터·nest·복합 predicate는 전체 조합을 확정하지 않는다. */
    private boolean functionalRoutes(Type owner,ExpressionTree expression,String prefix,Map<String,String> vars,List<FunctionalRoute> out,int depth){
        if(depth>64||!(expression instanceof MethodInvocationTree))return false;
        MethodInvocationTree call=(MethodInvocationTree)expression;if(!(call.getMethodSelect() instanceof MemberSelectTree))return false;
        MemberSelectTree sel=(MemberSelectTree)call.getMethodSelect();String name=sel.getIdentifier().toString();List<? extends ExpressionTree> args=call.getArguments();
        if(name.equals("route")&&owner.u.resolve(sel.getExpression().toString()).equals(prefix+"RouterFunctions")&&!vars.containsKey(sel.getExpression().toString())){
            if(args.size()==0)return depth>0;
            if(depth!=0||args.size()!=2||!(args.get(0) instanceof MethodInvocationTree))return false;
            MethodInvocationTree pred=(MethodInvocationTree)args.get(0);if(!(pred.getMethodSelect() instanceof MemberSelectTree)||pred.getArguments().size()!=1)return false;
            MemberSelectTree ps=(MemberSelectTree)pred.getMethodSelect();String verb=ps.getIdentifier().toString();if(!HTTP_VERBS.contains(verb)||!owner.u.resolve(ps.getExpression().toString()).equals(prefix+"RequestPredicates")||vars.containsKey(ps.getExpression().toString()))return false;
            String path=functionalPath(owner,pred.getArguments().get(0));if(path==null)return false;out.add(new FunctionalRoute(verb,path,args.get(1),call));return true;
        }
        if(name.equals("build")&&args.isEmpty()&&depth==0)return functionalRoutes(owner,sel.getExpression(),prefix,vars,out,depth+1);
        if(depth==0||!HTTP_VERBS.contains(name)||args.size()!=2)return false;
        String path=functionalPath(owner,args.get(0));if(path==null||!functionalRoutes(owner,sel.getExpression(),prefix,vars,out,depth+1))return false;
        out.add(new FunctionalRoute(name,path,args.get(1),call));return true;
    }
    /** 리터럴 또는 안전한 정적 상수의 단일 경로만 허용한다. */
    private String functionalPath(Type owner,ExpressionTree e){String path=routeConstant(owner,e,new HashSet<>(),0);return path!=null&&path.matches("/[\\p{L}0-9_./{}:-]{0,300}")&&RouteSafety.safe(path,301)?path:null;}
    /** 선언 타입과 ServerRequest 시그니처가 일치하는 유일 인스턴스 메서드 참조만 연결한다. */
    private Target functionalHandler(Type owner,ExpressionTree expression,String prefix,Map<String,String> vars){
        if(!(expression instanceof MemberReferenceTree))return null;MemberReferenceTree ref=(MemberReferenceTree)expression;String receiver=ref.getQualifierExpression().toString();
        List<Type> choices=receiver.equals("this")?Collections.singletonList(owner):scopedTypes(owner.u,vars.get(receiver));if(choices==null||choices.size()!=1)return null;
        Type type=choices.get(0);MethodTree found=null;for(Tree node:type.c.getMembers())if(node instanceof MethodTree){MethodTree m=(MethodTree)node;
            if(!m.getName().contentEquals(ref.getName())||m.getParameters().size()!=1||m.getBody()==null||m.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)||!type.u.resolve(variableType(m.getParameters().get(0))).equals(prefix+"ServerRequest"))continue;
            if(found!=null)return null;found=m;
        }return found==null?null:new Target(type,found);
    }
    /** 매핑 조건별 API를 생성하고 구조·호출 예시를 구성한다. */
    private void addRoutes(Type t,MethodTree m,List<String> prefixes,Mapping route,Mapping classRoute,List<SemanticEntry> rows,SemanticResult r,String base){
        AnnotationTree a=route.annotation;List<String> methods=route.methods;List<String> local=paths(route.owner,a);
        // 클래스의 HTTP 조건은 메서드 선언과 합집합(Spring RequestMappingInfo.combine)으로 결합된다.
        AnnotationTree classMapping=classRoute==null?null:classRoute.annotation;
        if(classRoute!=null){List<String> parentMethods=new ArrayList<>(classRoute.methods);parentMethods.remove("ANY");if(parentMethods.isEmpty()&&!values(arg(classMapping,"method")).isEmpty()){note(r,"ROUTE_METHOD_UNRESOLVED",t.u.loc(m),"클래스 HTTP 조건 미해결");return;}if(!parentMethods.isEmpty()){Set<String> combined=new LinkedHashSet<>(parentMethods);for(String method:methods)if(!method.equals("ANY"))combined.add(method);methods=new ArrayList<>(combined);}}
        if(local.isEmpty()||prefixes.isEmpty()){note(r,"ROUTE_UNRESOLVED",t.u.loc(m),"비리터럴 경로 또는 복합 매핑 미해결");return;}
        if((long)local.size()*prefixes.size()*methods.size()>256){note(r,"ROUTE_LIMIT",t.u.loc(m),"경로 조합 제한 초과");return;}
        Set<String> seen=new HashSet<>();for(String p:prefixes)for(String q:local)for(String verb:methods){
            // 클래스/메서드 경계의 구분자만 결합하며 선언된 마지막 슬래시는 보존한다.
            String path=combinePath(p,q);if(!RouteSafety.safe(path,512)){note(r,"ROUTE_UNRESOLVED",t.u.loc(m),"결합 경로 안전성 미해결 — 원문 비출력");continue;}if(!seen.add(verb+" "+path))continue;
            RequestCredentials credentials=specs==null?new RequestCredentials(credentialValues):specs.credentials(t.u.module,t.u.file.scope,verb,path);
            List<RouteCondition> conditions=new ArrayList<>();
            if(classRoute!=null)routeConditions(classRoute.owner,classMapping,"TYPE",conditions,credentials);
            routeConditions(route.owner,a,"METHOD",conditions,credentials);
            routeActivation(t,t.c.getModifiers(),"TYPE",conditions);
            routeActivation(t,m.getModifiers(),"METHOD",conditions);
            List<String> conditionKeys=new ArrayList<>();
            for(RouteCondition c:conditions)conditionKeys.add(c.level+":"+c.kind+":"+c.value+(!c.credentialInput.isEmpty()?":"+c.credentialInput:""));
            Collections.sort(conditionKeys);
            String signature=t.localName+"."+m.getName()+"("+paramTypes(m)+")";
            String id=conditionKeys.isEmpty()?StableId.of("API",t.u.file.relativePath,signature,verb,path)
                    :StableId.of("API",t.u.file.relativePath,signature,verb,path,StableId.of("CONDITIONS",conditionKeys.toArray(new String[0])));
            SemanticEntry row=new SemanticEntry(id,"API","API 상세");row.sourceModule=t.u.module;row.sourceScope=t.u.file.scope;row.put("METHOD",verb);row.put("PATH",path);row.put("ENTRY_SOURCE",signature+" / "+t.u.loc(m));row.evidence(t.u.file.relativePath,t.u.loc(m));row.evidence(route.owner.u.file.relativePath,route.owner.u.loc(a));if(classRoute!=null)row.evidence(classRoute.owner.u.file.relativePath,classRoute.owner.u.loc(classMapping));row.confidence(Confidence.PARTIAL, "선언 기준, 런타임 조건 미확인");row.put("REVIEW_STATUS","미검토");row.put("MANUAL_YN","Y");row.put("DIAGNOSTICS","인증·인가/직렬화/동적 호출/데이터 보호 미확인");
            row.routeConditions.addAll(conditions);
            row.credentials=credentials;
            if(specs!=null){
                row.specInputs=specs.inputs(t.u.module,t.u.file.scope,verb,path);
                row.unresolvedSpecInput=specs.applyRequestGaps(row)||specs.conflictingInputs(t.u.module,t.u.file.scope,verb,path);
            }
            for(RouteCondition condition:conditions)row.add("DIAGNOSTICS","매핑 조건 "+condition.level+" "+condition.kind
                    +" / "+(!condition.credentialInput.isEmpty()?"인증 입력값 비출력: "+condition.credentialInput:condition.value.isEmpty()?"값 미확인":condition.value)+" / "+condition.evidence);
            observeRequestMetadata(t,m,row.credentials);
            routeNames(t,m,path,row);
            for(String key:Arrays.asList("AUTHN","AUTHZ","DB_USED","EXT_USED","EXT_PRIV","RES_CLEAR","DB_CLEAR","EXT_CLEAR","LOG_PRIV","FINDING_YNU","SUSPECT_YNU"))row.put(key,"U");for(String cls:CLASSES){row.put("REQ_"+cls,"U");row.put("RES_"+cls,"U");}
            Map<String,String> pv=new LinkedHashMap<>(),headerVars=new LinkedHashMap<>(),fixedHeaders=new TreeMap<>(String.CASE_INSENSITIVE_ORDER);Set<String> cookieNames=new LinkedHashSet<>();Map<String,List<String>> qv=new LinkedHashMap<>();boolean sample=!verb.equals("UNRESOLVED"),privacyComplete=true,duplicateBody=false,requestResolved=true;Object body=null;
            ApiBoundary.Body requestBody=ApiBoundary.Body.NONE;
            List<RequestPayload.Part> parts=new ArrayList<>();Set<String> partNames=new HashSet<>();
            for(String condition:Arrays.asList("params","headers","consumes","produces")){
                ExpressionTree own=arg(a,condition), parentCondition=arg(classMapping,condition);
                if(own==null&&parentCondition==null)continue;
                if(condition.equals("params")||condition.equals("headers"))continue;
                // 명시 매체 조건을 우선 해석한다. 복수/부정 조건은 자동 요청 생성을 막는다.
                ExpressionTree expression=own==null?parentCondition:own;
                List<? extends ExpressionTree> alternatives=values(expression);
                String media=alternatives.size()==1?routeConstant(own==null?classRoute.owner:route.owner,alternatives.get(0),new HashSet<>(),0):null;
                if(condition.equals("produces")){if("text/html".equalsIgnoreCase(media))row.responseMedia=ResponseRuleCoverage.Media.HTML;else if(RequestPayload.JSON.equals(media)||"text/plain".equalsIgnoreCase(media))row.responseMedia=ResponseRuleCoverage.Media.OTHER;}
                if(condition.equals("consumes")&&Arrays.asList(RequestPayload.JSON,RequestPayload.FORM,RequestPayload.MULTIPART).contains(media)){
                    row.consumesMedia=media;row.jsonConsumes=media.equals(RequestPayload.JSON);
                    row.add("DIAGNOSTICS","명시 매핑 매체: "+media+" / 실제 변환기·바인더 미확인");
                }else if(condition.equals("produces")&&"text/html".equalsIgnoreCase(media)){
                    row.htmlProduces=true;row.add("DIAGNOSTICS","명시 HTML 매핑 조건: produces / 실제 메시지 변환기 미확인");
                    // Accept 조건을 정확하게 구성하지 못하는 기존 요청 생성 계약을 유지한다.
                    sample=false;
                }else if(condition.equals("produces")&&RequestPayload.JSON.equals(media)){
                    row.jsonProduces=true;row.add("DIAGNOSTICS","명시 JSON 매핑 조건: produces / 실제 메시지 변환기 미확인");
                }else{
                    row.add("DIAGNOSTICS","매핑 조건 선언: "+condition+" / 값 및 요청 구성 미확인");sample=false;
                }
            }
            boolean form=RequestPayload.FORM.equals(row.consumesMedia),multipart=RequestPayload.MULTIPART.equals(row.consumesMedia);
            if((form||multipart)&&!Arrays.asList("POST","PUT","PATCH","DELETE").contains(verb)){sample=false;row.add("CALL_READY","본문 매체와 HTTP Method 조합 미해결");}
            Map<String,FieldFact> parameters=new LinkedHashMap<>();
            Set<String> pathVariables=RequestSample.pathVariables(path);
            for(VariableTree v:m.getParameters()){String field=v.getName().toString();String ty=variableType(v);String pos="미해결";AnnotationTree match=null;
                int bindings=0;for(String n:Arrays.asList("PathVariable","RequestParam","RequestHeader","CookieValue","RequestBody","ModelAttribute","RequestPart")){AnnotationTree x=binding(t,v,n);if(x!=null){pos=n;match=x;bindings++;}}
                if(bindings>1){pos="미해결";match=null;sample=false;privacyComplete=false;row.add("DIAGNOSTICS","복수 요청 바인딩 선언 / "+t.u.loc(v));}
                String boundName=requestWireName(match,field);
                if(boundName==null||bindings>1){
                    // 모호하거나 위험한 별칭은 명세·샘플·분류로 전달하지 않는다. 선언 자체는 누락하지 않는다.
                    sample=false;privacyComplete=false;requestResolved=false;row.add("DIAGNOSTICS","요청 이름 충돌·표현식 또는 안전성 미해결 / "+t.u.loc(v));
                    row.add("REQ_PARAMS","원래 선언 "+field+" : "+ty+" / 요청 위치·별칭 미해결 / "+t.u.loc(v));continue;
                }
                field=boundName;
                String concrete=declaredTypes.resolve(t.u,ty,memberTypes(t,m),0);
                boolean optional=match!=null&&!pos.equals("ModelAttribute")&&declaredTypes.platformOptional(t.u,
                        concrete==null?declaredTypes.resolve(t.u,TypeEnvironment.raw(ty),memberTypes(t,m),0):concrete);
                String wireType=optional?Objects.toString(declaredTypes.optionalElement(t.u,concrete),"<미확정 Optional 타입>")
                        :Objects.toString(concrete,ty);
                if(aggregateBinding(pos,match,wireType)||servletType(wireType,"HttpServletRequest")){
                    sample=false;privacyComplete=false;requestResolved=false;
                    row.add("REQ_PARAMS","동적 요청 키 / "+t.u.loc(v));
                    continue;
                }
                if(servletType(wireType,"HttpServletResponse"))continue;
                if(pos.equals("PathVariable")&&!pathVariables.contains(field)){
                    MissingBinding missing=missingBinding(match,optional,wireType);
                    if(missing==MissingBinding.REJECTED){
                        sample=false;
                        requestResolved=false;
                        privacyComplete=false;
                        row.add("CALL_READY","경로 변수 누락: "+field+" / Spring 인자 바인딩 불가 또는 미확정 / "+t.u.loc(v));
                    }
                    continue;
                }
                InheritedBinding inherited=inheritedBindings.get(v);if(inherited!=null)row.evidence(inherited.unit.file.relativePath,inherited.unit.loc(inherited.source));
                if(pos.equals("RequestBody")){if(row.specBody){sample=false;duplicateBody=true;}row.specBody=true;requestBody=apiBody(wireType,null);}
                String key=pos.equals("RequestBody")?"REQ_BODY":"REQ_PARAMS";
                String display=pos+" / "+field+" : "+ty+fieldLabel(t.u,v)+" / "+t.u.loc(v);
                String location=pos.equals("PathVariable")?"path":pos.equals("RequestParam")?(form?"form":multipart?"multipart":"query"):pos.equals("RequestHeader")?"header":pos.equals("CookieValue")?"cookie":pos.equals("RequestBody")?"body":pos.equals("RequestPart")?"multipart":pos.equals("ModelAttribute")?"form":"unknown";
                if(location.equals("unknown"))requestResolved=false;
                String requiredStatus=pos.equals("미해결")||pos.equals("ModelAttribute")?"U":pos.equals("PathVariable")?"Y":optional||arg(match,"defaultValue")!=null?"N":arg(match,"required")==null?"Y":arg(match,"required") instanceof LiteralTree?Boolean.TRUE.equals(((LiteralTree)arg(match,"required")).getValue())?"Y":"N":"U";
                boolean named=pos.equals("RequestParam")||pos.equals("RequestHeader");
                boolean omitted=named&&forbidsInput(conditions,location,field);
                if(named&&requiresInput(conditions,location,field))requiredStatus="Y";
                // 객체 Body의 Java 변수 이름은 JSON 루트 필드 이름이 아니다.
                String wirePath=pos.equals("RequestBody")||pos.equals("ModelAttribute")?"":field;
                if(pos.equals("RequestBody"))row.bodyRequired=requiredStatus;
                FieldFact fact=fieldFact(row,"REQ",location,wirePath,field,v,t.u,wireType,apiContext(t,m,row),requiredStatus,
                        display,key,scope(t,m),arg(match,"defaultValue"),!omitted);
                if(pos.equals("RequestParam"))parameters.put(field,fact);
                if(omitted){
                    // 조건상 전송하지 않는 값은 요청 원천으로 만들지 않는다. 선언·사유는 근거로 유지한다.
                    if(fact.requiredBySpec||!mayOmit(match,optional,wireType,fact)||"Y".equals(requiredStatus)){
                        sample=false;
                        requestResolved=false;
                        row.add("CALL_READY","매핑 조건에 의한 입력 부재와 인자 바인딩 충돌 또는 기본값 미확정 / "+t.u.loc(v));
                    }
                    row.add("DIAGNOSTICS","매핑 조건에 따라 전송 제외 / "+location+" / "+field+" / "+t.u.loc(v));
                    continue;
                }
                objectAccessCoverage.bind(inherited==null?v:inherited.source,fact,row);
                if(!pos.equals("미해결")){
                    classify(row,fact,field);
                    if(!Arrays.asList("PathVariable","RequestParam","RequestHeader","CookieValue").contains(pos))privacyComplete=false;
                }else privacyComplete=false;
                if(protectedInput(row,location,field,v,t.u)&&!location.equals("header")&&!location.equals("cookie")){
                    sample=false;
                    row.add("CALL_READY","인증 입력은 테스트 환경에서 직접 설정");
                    continue;
                }
                Object scalarValue=pos.equals("RequestParam")?querySample(t.u,wireType):scalarOrEnum(t.u,wireType);
                ValidationSamples.Result validated=validateSample(v,t.u,scalarValue,wireType);
                Object sampleValue=conformingSample(row,fact,v,t.u,validated.value);
                if((form||multipart)&&pos.equals("RequestParam")||multipart&&pos.equals("RequestPart")){
                    // 동일 이름 반복은 컬렉션 한 선언에서만 허용한다. 복수 바인딩은 충돌로 남긴다.
                    if(!partNames.add(field)){sample=false;row.add("CALL_READY","본문 바인딩 이름 충돌 / "+t.u.loc(v));}
                    else if(!addPayloadParts(parts,t.u,v,field,wireType,requiredStatus,multipart,row,fact)){sample=false;}
                }
                else if(form&&pos.equals("ModelAttribute")){
                    // 직접 JavaBean 필드의 단순 폼 바인딩만 지원한다. JsonProperty 이름을 폼 이름으로 오인하지 않는다.
                    if(!addModelForm(parts,partNames,t,v,row)){sample=false;requestResolved=false;}
                }
                else if(pos.equals("PathVariable")||pos.equals("RequestParam")){
                    if(!validated.failure.isEmpty())row.add("CALL_READY","제약조건 합성 불가: "+field+" / "+validated.failure);
                    if(sampleValue==null)sample=false;
                    else if(pos.equals("PathVariable")){if(pv.put(field,sampleValue.toString())!=null)sample=false;}
                    else {List<String> values=new ArrayList<>();if(sampleValue instanceof List){for(Object item:(List<?>)sampleValue)values.add(item.toString());}else values.add(sampleValue.toString());if(values.isEmpty()&&(requiredStatus.equals("Y")||fact.requiredBySpec)){sample=false;row.add("CALL_READY","필수 Query 합성값 없음: "+field);}if(qv.put(field,values)!=null)sample=false;}
                }
                else if(pos.equals("RequestHeader")){if(!validated.failure.isEmpty())sample=false;if(field.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")&&wireType.matches("String|java.lang.String")&&!field.equalsIgnoreCase("Content-Type")&&!field.equalsIgnoreCase("Cookie")){String variable="header_"+field.toLowerCase(Locale.ROOT).replace('-','_');if(headerVars.containsValue(variable))sample=false;else{headerVars.put(field,variable);row.add("CALL_HEADERS",field+": {{"+variable+"}}");}}else sample=false;}
                else if(pos.equals("CookieValue")){
                    // 쿠키 값은 생성하거나 수집하지 않는다. 전체 Cookie 헤더를 사용자가 테스트 환경에서 입력한다.
                    if(!field.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")||!cookieNames.add(field)||!validated.failure.isEmpty()||validated.value==null)sample=false;
                    else row.add("CALL_HEADERS","Cookie 항목 "+field+" / 테스트 값 직접 설정");
                }
                else if(pos.equals("RequestBody")){
                    if(form||multipart){sample=false;row.add("CALL_READY","Form/Multipart와 RequestBody 복합 바인딩 미해결");}
                    Object obj=dto(t,m,wireType,"",row,"REQ",new HashSet<>(),0);
                    requestBody=apiBody(wireType,obj);
                    if(obj==null)requestResolved=false;
                    ValidationSamples.Result bodyValidation=validateSample(v,t.u,obj,wireType);obj=conformingSample(row,fact,v,t.u,bodyValidation.value);
                    if(obj==null)sample=false;else {body=obj;row.requestStructure=obj;}
                }
                else sample=false;
            }
            if(!cookieNames.isEmpty()){
                if(headerVars.containsValue("header_cookie"))sample=false;
                else {headerVars.put("Cookie","header_cookie");row.add("CALL_HEADERS","Cookie: {{header_cookie}} / 항목 "+String.join(", ",cookieNames));}
            }
            if(!applyRouteConditions(row,qv,parts,headerVars,fixedHeaders,parameters))sample=false;
            for(String variable:pathVariables)boundaryInput(t,m,row,"path",variable,"Y",route.owner.u.loc(a));
            for(RouteCondition condition:conditions)if(!condition.location().isEmpty()){
                if(condition.input.isEmpty()||condition.match==RouteCondition.Match.UNKNOWN)requestResolved=false;
                else if(condition.match!=RouteCondition.Match.ABSENT){
                    FieldFact bound=condition.kind.equals("params")?parameters.get(condition.input):null;
                    String location=bound!=null?bound.location:condition.location();
                    if(condition.kind.equals("params")&&bound==null){
                        if(parts.stream().anyMatch(part->part.name.equals(condition.input))){
                            requestResolved=false;
                            continue;
                        }
                        location="query";
                    }
                    boundaryInput(t,m,row,location,condition.input,
                        condition.match==RouteCondition.Match.DIFFERENT?"N":"Y",condition.evidence);
                }
            }
            if(row.unresolvedSpecInput||!requiredSpecInputs(row))sample=false;
            if(row.protectedPayload){sample=false;body=null;row.requestStructure=null;row.add("CALL_READY","인증 입력은 테스트 환경에서 직접 설정");}
            if(duplicateBody){
                requestResolved=false;
                row.bodyRequired="U";row.requestStructure=null;row.remove("CALL_BODY");body=null;
                row.add("CALL_READY","복수 RequestBody 선언 — 본문 구조 및 실행 샘플 미해결");
            }
            if(row.jsonConsumes&&body==null){sample=false;row.add("CALL_READY","JSON consumes 조건의 Body 미해결");}
            RequestPayload payload=null;
            try{
                if((form||multipart)&&!row.protectedPayload){
                    if(parts.isEmpty()||row.specBody){sample=false;row.add("CALL_READY","Form/Multipart 본문 구성이 미해결");}
                    else {payload=form?RequestPayload.form(parts):RequestPayload.multipart(parts);row.add("CALL_READY","명시 매체의 합성 입력 / 실제 바인딩·업무 조건 검토");if(multipart)row.add("CALL_READY","합성 업로드 파일은 형식·크기·업무 조건을 검토 후 테스트용으로 교체");}
                }
            }catch(IllegalArgumentException ex){sample=false;row.add("CALL_READY","합성 본문 제한 초과 또는 매체 구성 미해결");}
            if(specs!=null&&!specs.acceptsPayload(row,body,payload))sample=false;
            // 완전한 정적 샘플만 표준 매체 스키마 및 실행 명령으로 연결한다.
            if(sample)row.requestPayload=payload;
            if(privacyComplete&&requestResolved)completeRequestClassification(row);
            String ret=m.getReturnType()==null?"void":m.getReturnType().toString();row.add("RESPONSE","선언 반환 타입: "+ret+" / 실제 직렬화 미확인");
            String responseType=declaredTypes.resolve(t.u,ret,memberTypes(t,m),0);
            boolean view=isMvcView(t,m,responseType);
            // 선언 타입으로 전송 형식만 준비하고 필드와 분류는 정상 종료를 합산한 뒤 게시한다.
            boolean servletResponse=m.getParameters().stream().anyMatch(v->servletType(t.u.resolve(variableType(v)),"HttpServletResponse"));
            ApiBoundary.Body responseBody=view?ApiBoundary.Body.VIEW:apiBody(responseType,null);
            if(responseBody==ApiBoundary.Body.NONE&&servletResponse)responseBody=ApiBoundary.Body.UNKNOWN;
            row.apiBoundary=new ApiBoundary(route.owner.u.loc(a),safeDescription(m.getName()),requestResolved,
                    responseBody,responseBody==ApiBoundary.Body.NONE||responseBody==ApiBoundary.Body.FILE,noDirectDb(m)).request(requestBody);
            row.syntheticRequest=new SyntheticRequest(id,signature,verb,path,base,pv,qv,headerVars,fixedHeaders,payload,body,
                    sample,payload!=null&&(form||multipart));

            for(VariableTree parameter:m.getParameters())if(binding(t,parameter,"RequestBody")!=null){
                InheritedBinding inherited=inheritedBindings.get(parameter);
                String type=t.u.resolve(variableType(parameter));
                requestBodyRuleCoverage.evaluate(inherited==null?parameter:inherited.source,scopedTypes(t.u,type),
                        finalScalar(t,type)||type.matches("boolean|byte|short|int|long|float|double|char"),row,t.u.loc(parameter),id+":"+parameter.getName(),scope(t,m));
                Unit bindingUnit=inherited==null?t.u:inherited.unit;
                VariableTree bindingParameter=inherited==null?parameter:inherited.source;
                boolean guarded=validationGuard(t.u,parameter)||validationGuard(bindingUnit,bindingParameter);
                requestBodyRuleCoverage.validation(bindingParameter,row.requestStructure!=null&&!duplicateBody,
                        guarded,row,id+":"+parameter.getName(),scope(t,m));
            }
            rows.add(row);
        }
    }
    private static boolean noDirectDb(MethodTree method){
        if(method.getBody()==null)return false;
        List<? extends StatementTree> statements=method.getBody().getStatements();
        if(statements.isEmpty())return true;
        if(statements.size()!=1||!(statements.get(0) instanceof ReturnTree))return false;
        ExpressionTree returned=((ReturnTree)statements.get(0)).getExpression();
        return returned==null||returned instanceof LiteralTree||returned instanceof IdentifierTree
                &&method.getParameters().stream().anyMatch(p->p.getName().equals(((IdentifierTree)returned).getName()));
    }
    /** 선언된 본문 형태와 샘플의 생성 여부를 분리한다. */
    private static ApiBoundary.Body apiBody(String type,Object shape){
        if(type!=null){
            if(type.equals("void")||type.equals("java.lang.Void")||type.equals("org.springframework.http.ResponseEntity<java.lang.Void>"))return ApiBoundary.Body.NONE;
            String raw=TypeEnvironment.raw(type);
            if(raw.equals("org.springframework.http.ResponseEntity")){
                List<String> args=typeArguments(type);
                if(args!=null&&args.size()==1&&!args.get(0).startsWith("org.springframework.http.ResponseEntity"))return apiBody(args.get(0),shape);
            }
            if(Arrays.asList("byte[]","org.springframework.core.io.Resource","org.springframework.core.io.ByteArrayResource",
                    "org.springframework.core.io.InputStreamResource","org.springframework.web.multipart.MultipartFile",
                    "org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody").contains(raw))return ApiBoundary.Body.FILE;
            if(raw.endsWith("[]")||Arrays.asList("java.util.List","java.util.Set","java.util.Collection").contains(raw))return ApiBoundary.Body.ARRAY;
            if(raw.equals("java.util.Map")||raw.equals("org.springframework.util.MultiValueMap")||raw.equals("java.lang.Object"))return ApiBoundary.Body.DYNAMIC;
            if(Arrays.asList("string","integer","number","boolean").contains(WireShape.scalar(type).kind))return ApiBoundary.Body.SCALAR;
        }
        if(shape instanceof Map)return ApiBoundary.Body.OBJECT;
        if(shape instanceof List)return ApiBoundary.Body.ARRAY;
        return shape!=null?ApiBoundary.Body.SCALAR:ApiBoundary.Body.UNKNOWN;
    }
    private static boolean isMvcView(Type owner,MethodTree method,String type){
        return type!=null&&(type.equals("org.springframework.web.servlet.ModelAndView")||type.equals("java.lang.String")
                &&owner.u.ann(owner.c.getModifiers(),"org.springframework.stereotype.Controller")!=null)
                &&owner.u.ann(owner.c.getModifiers(),SPRING+"RestController")==null
                &&owner.u.ann(owner.c.getModifiers(),SPRING+"ResponseBody")==null
                &&owner.u.ann(method.getModifiers(),SPRING+"ResponseBody")==null;
    }
    private static boolean servletType(String type,String name){
        return ("jakarta.servlet.http."+name).equals(type)||("javax.servlet.http."+name).equals(type);
    }
    /** 이름 없는 Map 바인딩은 모든 헤더/파라미터의 집계이다. */
    private static boolean aggregateBinding(String binding,AnnotationTree annotation,String type){
        return (binding.equals("RequestParam")||binding.equals("RequestHeader"))&&"".equals(requestWireName(annotation,""))
                &&Arrays.asList("java.util.Map","org.springframework.util.MultiValueMap","org.springframework.http.HttpHeaders").contains(TypeEnvironment.raw(type));
    }
    private static String apiContext(Type owner,MethodTree method,SemanticEntry row){
        return owner.localName+" "+method.getName()+" "+row.get("PURPOSE");
    }
    /** URL이나 표준 요청 API로 확인된 전송 키도 선언 인자와 같은 필드 모델에 넣는다. */
    private void boundaryInput(Type owner,MethodTree method,SemanticEntry row,String location,String input,String required,String evidence){
        if(!WireNamePolicy.safe(input)||row.fieldFacts.stream().anyMatch(f->f.direction.equals("REQ")&&f.location.equals(location)
                &&(location.equals("header")?f.path.equalsIgnoreCase(input):f.path.equals(input))))return;
        String type="java.lang.String";
        WireShape shape=WireShape.scalar(type);
        List<PrivacyClassifier.Match> privacy=PrivacyClassifier.classify(input,input,type,"",apiContext(owner,method,row),settings);
        FieldFact fact=new FieldFact(row,"REQ",location,input,input,type,shape,required,"","",evidence,
                location+" / "+input,Collections.emptyList(),privacy,scope(owner,method),shape,null,"",false);
        row.fieldFacts.add(fact);
        row.add("REQ_PARAMS","["+fact.id+"] "+fact.summary+" / "+evidence);
        classify(row,fact,input);
    }
    private static boolean validationGuard(Unit unit,VariableTree parameter){
        for(String name:Arrays.asList("javax.validation.Valid","jakarta.validation.Valid","org.springframework.validation.annotation.Validated"))
            if(unit.ann(parameter.getModifiers(),name)!=null)return true;
        return false;
    }
    private void routeConditions(Type owner,AnnotationTree mapping,String level,List<RouteCondition> conditions,RequestCredentials credentials){
        for(String kind:Arrays.asList("params","headers","consumes","produces"))
            for(ExpressionTree expression:values(arg(mapping,kind))){
                String raw=routeConstant(owner,expression,new HashSet<>(),0);
                String location=kind.equals("params")?"query":kind.equals("headers")?"header":"";
                String field=raw==null||location.isEmpty()?"":raw.replaceFirst("^!","").split("[=!]",2)[0];
                if(!field.matches("[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")||!WireNamePolicy.safe(field))field="";
                boolean protect=!field.isEmpty()&&credentials.protects(location,field);
                if(protect&&raw.indexOf('=')>=0)credentials.remember(raw.substring(raw.indexOf('=')+1));
                String safe=raw==null||protect?"":credentials.description(raw);
                RouteCondition.Match predicate=RouteCondition.Match.UNKNOWN;
                if(!field.isEmpty()&&raw!=null){
                    if(raw.equals(field))predicate=RouteCondition.Match.PRESENT;
                    else if(raw.equals("!"+field))predicate=RouteCondition.Match.ABSENT;
                    else if(raw.startsWith(field+"!="))predicate=RouteCondition.Match.DIFFERENT;
                    else if(raw.startsWith(field+"="))predicate=RouteCondition.Match.EQUAL;
                }
                conditions.add(new RouteCondition(kind,safe,level,owner.u.loc(expression),protect?field:"",field,predicate));
            }
    }
    private void routeActivation(Type owner,ModifiersTree modifiers,String level,List<RouteCondition> conditions){
        AnnotationTree profile=owner.u.ann(modifiers,"org.springframework.context.annotation.Profile");
        for(ExpressionTree expression:values(arg(profile,"value"))){
            String value=literal(expression);
            conditions.add(new RouteCondition("profile",value==null?"":safeDescription(value),level,owner.u.loc(expression)));
        }
        for(String name:Arrays.asList("org.springframework.context.annotation.Conditional",
                "org.springframework.boot.autoconfigure.condition.ConditionalOnProperty")){
            AnnotationTree condition=owner.u.ann(modifiers,name);
            if(condition!=null)conditions.add(new RouteCondition("activation","",level,owner.u.loc(condition)));
        }
    }
    /** 실제 전송할 요청에서 Servlet 파라미터와 전송 헤더의 매핑 조건을 대조한다. */
    private static boolean applyRouteConditions(SemanticEntry row,Map<String,List<String>> query,
            List<RequestPayload.Part> parts,Map<String,String> headers,Map<String,String> fixedHeaders,Map<String,FieldFact> parameters){
        boolean ready=true;
        Map<String,String> requiredQueryValues=new HashMap<>();
        for(RouteCondition condition:row.routeConditions){
            if(!condition.kind.equals("params")&&!condition.kind.equals("headers"))continue;
            if(condition.match==RouteCondition.Match.ABSENT&&!condition.input.isEmpty())continue;
            if(condition.match!=RouteCondition.Match.PRESENT&&condition.match!=RouteCondition.Match.EQUAL){
                ready=false;
                continue;
            }
            String value=condition.value;
            int equals=value.indexOf('=');
            String name=equals<0?value:value.substring(0,equals), expected=equals<0?"":value.substring(equals+1);
            if(!name.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")||!expected.matches("[A-Za-z0-9_.-]{0,64}")
                    ||!condition.credentialInput.isEmpty()){
                ready=false;
                continue;
            }
            if(condition.kind.equals("params")){
                if(equals>=0){
                    String prior=requiredQueryValues.putIfAbsent(name,expected);
                    if(prior!=null&&!prior.equals(expected)){ready=false;continue;}
                }
                List<Integer> positions=new ArrayList<>();
                for(int i=0;i<parts.size();i++)if(parts.get(i).name.equals(name))positions.add(i);
                if(!positions.isEmpty()){
                    FieldFact field=parameters.get(name);
                    if(query.containsKey(name)||field==null||positions.stream().anyMatch(i->parts.get(i).file)){
                        ready=false;
                    }else if(equals>=0&&(positions.size()!=1||!conditionSample(field,expected))){
                        ready=false;
                    }else if(equals>=0){
                        int index=positions.get(0);
                        parts.set(index,parts.get(index).withValue(expected));
                    }
                }else if(query.containsKey(name)){
                    if(equals>=0&&!query.get(name).equals(Collections.singletonList(expected))){
                        FieldFact field=row.fieldFacts.stream().filter(f->f.direction.equals("REQ")&&f.location.equals("query")&&f.path.equals(name)).findFirst().orElse(null);
                        if(field!=null&&conditionSample(field,expected))query.put(name,Collections.singletonList(expected));
                        else ready=false;
                    }
                }else if(parameters.containsKey(name))ready=false;
                else query.put(name,Collections.singletonList(equals<0?"sample":expected));
            }else{
                if(name.equalsIgnoreCase("Content-Type")||name.equalsIgnoreCase("Accept")){ready=false;continue;}
                if(equals>=0){
                    FieldFact declared=row.fieldFacts.stream().filter(f->f.direction.equals("REQ")&&f.location.equals("header")&&f.path.equalsIgnoreCase(name)).findFirst().orElse(null);
                    if(expected.isEmpty()||name.equalsIgnoreCase("Cookie")||row.credentials.protects("header",name)
                            ||declared!=null&&(!declared.privacy.isEmpty()||!conditionSample(declared,expected))){ready=false;continue;}
                    String existing=fixedHeaders.keySet().stream().filter(name::equalsIgnoreCase).findFirst().orElse(name);
                    String prior=fixedHeaders.putIfAbsent(existing,expected);
                    if(prior!=null&&!prior.equals(expected)){ready=false;continue;}
                    if(prior==null)row.add("CALL_HEADERS",name+": "+expected+" / 매핑 필수");
                    continue;
                }
                String variable="header_"+name.toLowerCase(Locale.ROOT).replace('-','_');
                boolean already=headers.keySet().stream().anyMatch(existing->existing.equalsIgnoreCase(name));
                if(!already&&headers.containsValue(variable)){ready=false;continue;}
                if(!already)headers.put(name,variable);
                if(!fixedHeaders.containsKey(name))row.add("CALL_HEADERS",name+": {{"+variable+"}} / 매핑 필수");
            }
        }
        headers.keySet().removeIf(key->fixedHeaders.keySet().stream().anyMatch(key::equalsIgnoreCase));
        if(!fixedHeaders.isEmpty()){
            List<String> details=new ArrayList<>(row.items("CALL_HEADERS"));
            row.remove("CALL_HEADERS");
            for(String detail:details){
                int variable=detail.indexOf(": {{");
                if(variable<0||fixedHeaders.keySet().stream().noneMatch(detail.substring(0,variable)::equalsIgnoreCase))row.add("CALL_HEADERS",detail);
            }
        }
        for(RouteCondition condition:row.routeConditions){
            if(condition.match!=RouteCondition.Match.ABSENT||condition.input.isEmpty())continue;
            String name=condition.input;
            if(condition.kind.equals("params")){
                boolean specRequires=row.fieldFacts.stream().anyMatch(field->field.direction.equals("REQ")
                        &&Arrays.asList("query","form","multipart").contains(field.location)&&field.path.equals(name)&&field.requiredBySpec);
                if(specRequires||query.containsKey(name)||parts.stream().anyMatch(p->p.name.equals(name)&&p.required))ready=false;
                else parts.removeIf(part->part.name.equals(name)&&!part.required);
            }else if(condition.kind.equals("headers")){
                // 클라이언트가 자체로 쓰는 헤더의 부재는 두 출력에서 공통으로 보장할 수 없다.
                if(Arrays.asList("user-agent","host","accept","accept-encoding","connection","content-type",
                        "content-length","transfer-encoding","postman-token").contains(name.toLowerCase(Locale.ROOT))
                        ||fixedHeaders.keySet().stream().anyMatch(name::equalsIgnoreCase)
                        ||headers.keySet().stream().anyMatch(name::equalsIgnoreCase))ready=false;
            }
        }
        if(!ready)row.add("CALL_READY","매핑 조건과 요청 입력 조합을 수동 확인");
        return ready;
    }
    private static boolean conditionSample(FieldFact field,String expected){
        if(field.validations.stream().anyMatch(rule->rule.startsWith("Digits(")||rule.startsWith("NotBlank")
                ||rule.startsWith("Pattern(")&&field.wireShape.safePatterns.isEmpty()))return false;
        try{
            Object value;
            switch(field.wireShape.kind){
                case "integer":case "number":value=conformNumericType(new java.math.BigDecimal(expected),field.type);break;
                case "boolean":if(!expected.matches("true|false"))return false;value=Boolean.valueOf(expected);break;
                case "string":value=expected;break;
                default:return false;
            }
            if(value==null||value instanceof Float&&!Float.isFinite((Float)value)
                    ||value instanceof Double&&!Double.isFinite((Double)value))return false;
            return SpecConstraints.accepts(field.wireShape,value);
        }catch(NumberFormatException invalid){return false;}
    }
    /** Spring 매핑의 경계 슬래시만 결합하고 개별 경로의 후행 슬래시는 보존한다. */
    private static String combinePath(String prefix,String suffix){
        String p=prefix.isEmpty()?"":prefix.startsWith("/")?prefix:"/"+prefix;
        String q=suffix.isEmpty()?"":suffix.startsWith("/")?suffix:"/"+suffix;
        if(p.isEmpty())return q.isEmpty()?"/":q;if(q.isEmpty())return p;
        return p.endsWith("/")?p+q.substring(1):p+q;
    }
    /** 명시적인 폼/멀티파트의 스칼라·배열·파일을 합성한다. 파일 원문·소스 경로는 사용하지 않는다. */
    private boolean addPayloadParts(List<RequestPayload.Part> parts,Unit u,VariableTree v,String name,String type,String required,boolean multipart,SemanticEntry row,FieldFact fact){
        if(required.equals("U")){row.add("CALL_READY","본문 필수 여부 미해결 / "+u.loc(v));return false;}
        try{
            if(multipart&&u.resolve(type).equals("org.springframework.web.multipart.MultipartFile")){
                if(!ValidationSamples.generate(v,u::name,null).constraints.isEmpty()&&!ValidationSamples.generate(v,u::name,null).constraints.stream().allMatch(x->x.equals("NotNull"))){row.add("CALL_READY","파일 제약 수동 확인 / "+u.loc(v));return false;}
                parts.add(RequestPayload.Part.declared(name,"",true,required.equals("Y"),WireShape.binary()));return true;
            }
            ValidationSamples.Result validated=validateSample(v,u,querySample(u,type),type);
            Object sample=conformingSample(row,fact,v,u,validated.value);
            if(sample==null){row.add("CALL_READY","본문 합성값 미해결: "+name+" / "+(validated.failure.isEmpty()?"타입·바인딩 제한":validated.failure));return false;}
            List<?> values=sample instanceof List?(List<?>)sample:Collections.singletonList(sample);
            if(values.isEmpty()){row.add("CALL_READY","빈 본문 컬렉션 바인딩 미해결: "+name);return false;}
            for(Object value:values)parts.add(RequestPayload.Part.declared(name,value.toString(),false,required.equals("Y")||fact.requiredBySpec,fact.wireShape));return true;
        }catch(IllegalArgumentException ex){row.add("CALL_READY","본문 항목 이름 또는 값 제한 / "+u.loc(v));return false;}
    }
    /** JavaBean의 직접 필드와 명시적인 public setter만 폼 후보로 사용한다. 복합 바인딩은 U이다. */
    private boolean addModelForm(List<RequestPayload.Part> parts,Set<String> names,Type controller,VariableTree variable,SemanticEntry row){
        String concrete=declaredTypes.resolve(controller.u,variableType(variable),Collections.emptyMap(),0);DtoUse use=concrete==null?null:dtoShapes.use(controller.u,concrete);
        if(use==null||use.owner.c.getExtendsClause()!=null){row.add("CALL_READY","ModelAttribute 타입 또는 상속 미해결 / "+controller.u.loc(variable));return false;}
        for(Tree m:controller.c.getMembers())if(m instanceof MethodTree&&controller.u.ann(((MethodTree)m).getModifiers(),SPRING+"InitBinder")!=null){row.add("CALL_READY","사용자 InitBinder 선언 / 폼 바인딩 수동 검토");return false;}
        Type t=use.owner;boolean complete=true;int before=parts.size();
        for(Tree member:t.c.getMembers())if(member instanceof VariableTree){
            VariableTree v=(VariableTree)member;Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=v.getModifiers().getFlags();if(flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)||flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.TRANSIENT)||flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.FINAL))continue;
            String field=v.getName().toString();String type=declaredTypes.resolve(t.u,variableType(v),use.arguments,0);String setter="set"+Character.toUpperCase(field.charAt(0))+field.substring(1);boolean writable=false;
            for(Tree method:t.c.getMembers())if(method instanceof MethodTree){MethodTree m=(MethodTree)method;if(m.getName().contentEquals(setter)&&m.getParameters().size()==1&&m.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC)&&!m.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)&&Objects.equals(type,declaredTypes.resolve(t.u,variableType(m.getParameters().get(0)),use.arguments,0)))writable=true;}
            String resolved=type==null?variableType(v):type;String required="U";for(AnnotationTree ann:v.getModifiers().getAnnotations())if(t.u.name(ann.getAnnotationType()).matches("(?:javax|jakarta)\\.validation\\.constraints\\.(NotNull|NotBlank|NotEmpty)"))required="Y";
            FieldFact fact=fieldFact(row,"REQ","form",field,field,v,t.u,resolved,t.c.getSimpleName().toString(),required,
                    "ModelAttribute / "+field+" : "+resolved+" / 선언 후보 / "+t.u.loc(v),"REQ_PARAMS",scope(t,null));
            classify(row,fact,field);
            if(!writable||type==null||!names.add(field)){complete=false;row.add("CALL_READY","ModelAttribute setter/필드 충돌 미해결 / "+t.u.loc(v));continue;}
            // Bean Validation의 필수 선언 외에는 필수 여부를 단정하지 않는다. 샘플에는 모든 지원 필드를 포함한다.
            if(!addPayloadParts(parts,t.u,v,field,resolved,required.equals("Y")?"Y":"N",false,row,fact))complete=false;
        }
        return complete&&parts.size()>before;
    }
    /** 요청/응답 선언과 합성 JSON을 분리하고 구체 제네릭 및 상속 필드를 정규화한다. */
    private Object dto(Type owner,MethodTree method,String ty,String prefix,SemanticEntry row,String dir,Set<String> active,int depth){
        // 직접 선언된 멤버 타입은 파일 전체의 단순 이름 후보와 섞지 않는다.
        // 미지원 제네릭 타입 변수와 상속 경계에서는 기존 보수적 해석을 유지한다.
        String concrete=declaredTypes.resolve(owner.u,ty,memberTypes(owner,method),0);if(concrete==null)return null;
        return dtoResolved(owner.u,concrete,prefix,row,dir,active,depth);
    }
    private Object dtoResolved(Unit u,String concrete,String prefix,SemanticEntry row,String dir,Set<String> active,int depth){
        if(depth>8){row.add("DIAGNOSTICS","DTO 중첩 깊이 제한 / "+prefix);return null;}
        if(concrete.endsWith("[]")){Object element=dtoResolved(u,concrete.substring(0,concrete.length()-2),prefix+"[]",row,dir,active,depth+1);return element==null?null:Collections.singletonList(element);}
        int generic=concrete.indexOf('<');if(generic>0){String raw=concrete.substring(0,generic);List<String> args=typeArguments(concrete);if(args==null)return null;if(args.size()==1&&Arrays.asList("java.util.List","java.util.Set","java.util.Collection").contains(raw)){Object element=dtoResolved(u,args.get(0),prefix+"[]",row,dir,active,depth+1);return element==null?null:Collections.singletonList(element);}if(args.size()==1&&dir.equals("RES")&&raw.equals("org.springframework.http.ResponseEntity"))return dtoResolved(u,args.get(0),prefix,row,dir,active,depth+1);}
        Object scalar=scalarOrEnum(u,concrete);if(scalar!=null)return scalar;
        DtoUse use=dtoShapes.use(u,concrete);if(use==null)return null;
        if(!active.add(concrete)){row.add("DIAGNOSTICS","DTO 순환 참조 / "+prefix+" / "+use.owner.u.loc(use.owner.c));return null;}
        try{
            if(use.owner.c.getKind()==Tree.Kind.ENUM){row.add("DIAGNOSTICS","enum 직렬화 또는 생성자 미해결 / "+use.owner.u.loc(use.owner.c));return null;}
            DtoShapeAnalyzer.Shape shape=dtoShapes.analyze(use,dir.equals("REQ")?Direction.REQUEST:Direction.RESPONSE);
            List<DtoField> fields=shape.fields;boolean complete=shape.complete;for(String diagnostic:shape.diagnostics)row.add("DIAGNOSTICS",diagnostic);
            Map<String,Object> out=new LinkedHashMap<>();
            for(DtoField f:fields){
                Type t=f.use.owner;VariableTree v=f.field;String n=f.wire,p=prefix.isEmpty()?n:prefix+"."+n;
                if(shape.duplicateWires.contains(n)){complete=false;row.add("DIAGNOSTICS","DTO 직렬화 이름 충돌 후보: "+p+" / "+t.u.loc(v));continue;}
                String original=variableType(v),resolved=declaredTypes.resolve(t.u,original,declaredTypes.lexicalTypes(t,null,f.use.arguments),0),vt=resolved==null?original:resolved;
                String fieldRequired="U";for(AnnotationTree va:v.getModifiers().getAnnotations()){String an=t.u.name(va.getAnnotationType());if(an.matches("(?:javax|jakarta)\\.validation\\.constraints\\.(NotNull|NotBlank|NotEmpty)"))fieldRequired="Y";}
                AnnotationTree property=t.u.ann(v.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty");ExpressionTree jsonRequired=arg(property,"required");if(jsonRequired instanceof LiteralTree&&Boolean.TRUE.equals(((LiteralTree)jsonRequired).getValue()))fieldRequired="Y";
                String context=use.owner.c.getSimpleName().toString()+" "+t.c.getSimpleName()+" "+row.get("PURPOSE");
                String display=p+" : "+vt+(original.equals(vt)?"":" / 원래 타입 "+original)+fieldLabel(t.u,v)+" / 선언 필드, 보호 미확인 / "+t.u.loc(v);
                FieldFact fact=fieldFact(row,dir,"body",p,p,v,t.u,vt,context,fieldRequired,display,dir.equals("REQ")?"REQ_BODY":"RESPONSE",scope(t,null));
                classify(row,fact,p);
                Object value=resolved==null?null:dtoResolved(t.u,resolved,p,row,dir,active,depth+1);
                ValidationSamples.Result verified=validateSample(v,t.u,value,vt);
                Object sample=dir.equals("REQ")?conformingSample(row,fact,v,t.u,verified.value):verified.value;
                if(sample==null){complete=false;if(!verified.failure.isEmpty())row.add("DIAGNOSTICS","합성값 제약 미해결: "+p+" / "+verified.failure);}else out.put(n,sample);
            }
            if(!ValidationSamples.boundedShape(out)){row.add("DIAGNOSTICS","합성 객체 크기 안전 상한 초과 / "+prefix);return null;}
            return complete&&!out.isEmpty()?out:null;
        }finally{active.remove(concrete);}
    }
    /** 메서드명 사전 후보는 소스에 명시된 업무명과 구분한다. */
    private String methodLabel(String name){
        String label=SourceNames.infer(name,settings.dictionary);
        return label.isEmpty()?"미확인":"[추론] "+label;
    }
    /** 업무 설명은 명시적 Swagger/Javadoc에서 추출하고 안전한 원문만 보존한다. */
    private String fieldDescription(Unit u,VariableTree v){
        return fieldDescription(u,v,JavaAnalysisSession::safeDescription);
    }
    private String fieldDescription(Unit u,VariableTree v,java.util.function.UnaryOperator<String> protection){
        return SourceNames.description(declarations,u,v.getModifiers(),v,protection,"io.swagger.v3.oas.annotations.media.Schema#description",
                "io.swagger.annotations.ApiModelProperty#value","io.swagger.v3.oas.annotations.Parameter#description");
    }
    /** 한글 설명의 원문과 이름 기반 사전 후보를 명확하게 구분한다. */
    private String fieldLabel(Unit u,VariableTree v){
        return fieldLabel(v,fieldDescription(u,v));
    }
    private String fieldLabel(VariableTree v,String description){
        if(!description.isEmpty())return " / 설명: "+description+" (소스 명시)";
        String label=SourceNames.infer(v.getName(),settings.dictionary);
        return label.isEmpty()?"":" / 한글명 후보: "+label+" [추론]";
    }
    /** 실제 필드 선언을 구조화하고 마스터에도 같은 Field ID 및 근거를 기록한다. */
    private FieldFact fieldFact(SemanticEntry row,String direction,String location,String path,String classificationPath,VariableTree variable,Unit unit,String type,String context,String required,String display,String key,FindingScope sourceScope){
        return fieldFact(row,direction,location,path,classificationPath,variable,unit,type,context,required,display,key,sourceScope,null,true);
    }
    private FieldFact fieldFact(SemanticEntry row,String direction,String location,String path,String classificationPath,VariableTree variable,Unit unit,String type,String context,String required,String display,String key,FindingScope sourceScope,ExpressionTree defaultExpression,boolean transmitted){
        boolean protectedValue=direction.equals("REQ")&&protectedInput(row,location,classificationPath,variable,unit);
        if(protectedValue){
            protectEnumConstants(unit,type);
            display=location+" / "+classificationPath+" : "+type+" / 인증 입력값 비출력 / "+unit.loc(variable);
            if(Arrays.asList("body","form","multipart").contains(location))row.protectedPayload=true;
        }
        ValidationSamples.Result validation=ValidationSamples.generate(variable,unit::name,scalarValue(type),type);
        List<String> checks=validation.constraints;
        List<String> enumeration=protectedValue?Collections.emptyList():enumValues(unit,type);
        if(!enumeration.isEmpty())display+=" / enum 선언 후보: "+String.join(", ",enumeration);
        String description=protectedValue?"":SourceNames.evidence(declarations,unit,variable.getModifiers(),variable,
                row.credentials::description,row,direction+" / "+path,"io.swagger.v3.oas.annotations.media.Schema#description",
                "io.swagger.annotations.ApiModelProperty#value","io.swagger.v3.oas.annotations.Parameter#description");
        List<PrivacyClassifier.Match> privacy=PrivacyClassifier.classify(classificationPath,variable.getName().toString(),type,description,context,settings);
        WireShape wireShape=(protectedValue?WireShape.scalar(type):parameterShape(unit,type,location)).constrained(validation.limits);
        if(!protectedValue&&wireShape.kind.equals("string")){
            for(AnnotationTree annotation:variable.getModifiers().getAnnotations()){
                if(!unit.name(annotation.getAnnotationType()).matches("(?:javax|jakarta)\\.validation\\.constraints\\.Pattern"))continue;
                String pattern=literal(arg(annotation,"regexp"));
                if(arg(annotation,"flags")==null&&BoundedPatternSample.supported(pattern))wireShape=wireShape.withPattern(pattern);
            }
        }
        if(defaultExpression!=null){
            if(protectedValue&&defaultExpression instanceof LiteralTree)
                row.credentials.remember(((LiteralTree)defaultExpression).getValue());
            Object value=protectedValue?null:declaredDefault(defaultExpression,wireShape,privacy);
            if(row.credentials.containsProtected(value))value=null;
            wireShape=wireShape.withDefault(value);
            display+=" / 선언 기본값 "+(value==null?"미확정 또는 보호 처리":value);
        }
        WireShape sourceShape=wireShape;
        SpecAnalyzer.InputContract spec=direction.equals("REQ")?row.specInputs.get(inputKey(location,path)):null;
        if(spec!=null){
            WireShape merged=protectedValue?null:spec.constraints.combine(sourceShape);
            if(merged==null){
                if(!protectedValue||!location.equals("header")&&!location.equals("cookie")){
                    row.unresolvedSpecInput=true;
                    if(!protectedValue&&spec.constraints.complete)
                        row.add("CALL_READY","소스·명세 요청 제약의 공통 해석 불가 / "+location+" "+path);
                }
                row.add("SPEC_DIFF","요청 제약의 일치 여부 미확정 / "+location+" "+path+" / 소스 "+unit.loc(variable)+" / 명세 "+spec.evidence);
            }else{
                wireShape=merged.defaultValue!=null&&!SpecConstraints.accepts(merged,merged.defaultValue)?merged.withDefault(null):merged;
                if(!spec.constraints.shape.constraints.isEmpty()||!spec.constraints.shape.options.isEmpty()
                        ||!spec.constraints.shape.safePatterns.isEmpty()||spec.constraints.shape.defaultDeclared){
                    String detail="로컬 명세 요청 제약 / "+location+" "+path+" / 소스 "+unit.loc(variable)+" / 명세 "+spec.evidence;
                    row.add("VALIDATION",detail);
                    row.add("SPEC_DIFF","소스·명세 제약을 각각 적용 / "+detail);
                }
            }
        }
        FieldFact fact=new FieldFact(row,direction,location,path,variable.getName().toString(),type,wireShape,required,
                fieldLabel(variable,description),description,unit.loc(variable),display,checks,privacy,sourceScope,sourceShape,
                spec==null?null:spec.constraints.shape,spec==null?"":spec.evidence,spec!=null&&spec.required);
        if(!transmitted)return fact;
        row.fieldFacts.add(fact);row.add(key,"["+fact.id+"] "+display+" / 원래 선언명 "+fact.sourceName+" / 위치 "+location+" / 필수 선언 "+required);
        // 실제 필드 ID를 관련 근거와 연결하고 후보 상태도 그대로 보존한다.
        for(String check:checks)row.add("VALIDATION","["+fact.id+"] "+check+" / "+unit.loc(variable));
        return fact;
    }
    private static String inputKey(String location,String path){
        return location+"/"+(path.isEmpty()?"$":location.equals("header")?path.toLowerCase(Locale.ROOT):path);
    }
    private static boolean requiredSpecInputs(SemanticEntry row){
        Set<String> declared=new HashSet<>();
        for(FieldFact field:row.fieldFacts)if(field.direction.equals("REQ")){
            declared.add(inputKey(field.location,field.path));
            if(field.location.equals("multipart")||field.location.equals("form"))declared.add(inputKey(field.location,""));
        }
        boolean complete=true;
        for(Map.Entry<String,SpecAnalyzer.InputContract> input:row.specInputs.entrySet())if(input.getValue().required
                &&!input.getKey().startsWith("body/")&&!declared.contains(input.getKey())){
            row.add("CALL_READY","필수 명세 입력의 소스 선언 미확인 / "+input.getKey()+" / "+input.getValue().evidence);
            complete=false;
        }
        return complete;
    }
    private Object conformingSample(SemanticEntry row,FieldFact fact,VariableTree field,Unit unit,Object initial){
        if(initial==null)return null;
        if(fact.specShape==null){
            return fact.wireShape.options.isEmpty()||SpecConstraints.accepts(fact.wireShape,initial)?initial:null;
        }
        Object result=SpecConstraints.sample(fact.wireShape,initial);
        if(result!=null&&!result.equals(initial)){
            // 소스의 콜백 없는 검증 경계를 다시 대조한다. 숫자·컬렉션은 선언 타입으로 환원한다.
            result=conformNumericType(result,fact.type);
            if(result!=null&&!Objects.equals(validateSample(field,unit,result,fact.type).value,result)){
                boolean modeledPattern=!fact.sourceShape.safePatterns.isEmpty()
                        &&fact.validations.stream().noneMatch(check->check.startsWith("Digits(")||check.startsWith("NotBlank"));
                if(!modeledPattern||!SpecConstraints.accepts(fact.sourceShape,result))result=null;
            }
        }
        if(result==null||!SpecConstraints.accepts(fact.wireShape,result)){
            row.add("CALL_READY","소스·명세 제약의 공통 합성값 미확정 / "+fact.path+" / "+fact.specEvidence);
            return null;
        }
        return result;
    }
    private static Object conformNumericType(Object value,String type){
        if(value instanceof List){
            String element=type.endsWith("[]")?type.substring(0,type.length()-2):null;
            List<String> args=typeArguments(type);
            if(element==null&&args!=null&&args.size()==1)element=args.get(0);
            if(element==null)return value;
            List<Object> result=new ArrayList<>();
            for(Object item:(List<?>)value){Object adjusted=conformNumericType(item,element);if(adjusted==null)return null;result.add(adjusted);}
            return result;
        }
        if(!(value instanceof Number))return value;
        java.math.BigDecimal number=new java.math.BigDecimal(value.toString());
        try{
            switch(type.replace("java.lang.","")){
                case "byte":case "Byte":return number.byteValueExact();
                case "short":case "Short":return number.shortValueExact();
                case "int":case "Integer":return number.intValueExact();
                case "long":case "Long":return number.longValueExact();
                case "float":case "Float":return number.floatValue();
                case "double":case "Double":return number.doubleValue();
                case "java.math.BigInteger":return number.toBigIntegerExact();
                default:return number;
            }
        }catch(ArithmeticException invalid){return null;}
    }
    /** 전송 인증값으로 쓰이는 enum 리터럴은 선언 목록에서도 이름을 보호한다. */
    private void protectEnumConstants(Unit unit,String type){
        List<Type> matches=scopedTypes(unit,unit.resolve(type));
        if(matches.size()!=1||matches.get(0).c.getKind()!=Tree.Kind.ENUM)return;
        Type owner=matches.get(0);
        String ownerId=StableId.of("SYMBOL",owner.u.file.relativePath,owner.fq,"TYPE");
        for(VariableTree field:owner.fields)if(field.getInitializer() instanceof NewClassTree
                &&variableType(field).equals(owner.c.getSimpleName().toString()))
            credentialEnumConstants.add(StableId.of("SYMBOL",ownerId,"FIELD",field.getName().toString()));
    }
    private static boolean protectedInput(SemanticEntry row,String location,String field,VariableTree variable,Unit unit){
        if(row.credentials.protects(location,field)||row.credentials.protects(location,variable.getName().toString()))return true;
        if(location.equals("body")&&row.credentials.protects(location,"$"))return true;
        AnnotationTree schema=unit.ann(variable.getModifiers(),"io.swagger.v3.oas.annotations.media.Schema");
        return "password".equals(literal(arg(schema,"format")));
    }
    /** 공개 가능한 선언 기본값만 정규화한다. 요청 샘플 값에는 사용하지 않는다. */
    private static Object declaredDefault(ExpressionTree expression,WireShape shape,List<PrivacyClassifier.Match> privacy){
        String raw=literal(expression);
        if(raw==null||!privacy.isEmpty()
                ||!raw.isEmpty()&&!safeDescription(raw).equals(raw)||raw.contains("${")||raw.contains("#{"))return null;
        try{
            switch(shape.kind){
                case "integer":
                    return "int32".equals(shape.format)?Integer.valueOf(raw):"int64".equals(shape.format)?Long.valueOf(raw):new java.math.BigInteger(raw);
                case "number":return new java.math.BigDecimal(raw);
                case "boolean":return "true".equalsIgnoreCase(raw)||"false".equalsIgnoreCase(raw)?Boolean.valueOf(raw):null;
                case "string":return !"binary".equals(shape.format)&&(shape.names.isEmpty()||shape.names.contains(raw))?raw:null;
                default:return null;
            }
        }catch(NumberFormatException invalid){return null;}
    }
    /** 선언 필드·직렬화 이름·타입·설명과 사전의 규칙별 근거를 기록한다. */
    private void classify(SemanticEntry row,FieldFact fact,String field){
        List<PrivacyClassifier.Match> matches=fact.privacy;
        String dir=fact.direction,ty=fact.type;
        boolean neutral=matches.isEmpty()&&PrivacyClassifier.knownNeutral(field,ty);
        if(dir.equals("RES"))row.responseData.declaration(matches,neutral);
        String prefix="["+fact.id+"] ";
        for(PrivacyClassifier.Match match:matches){
            if(match.status.equals("Y"))row.put(dir+"_"+match.kind,"Y");
            else if(!row.get(dir+"_"+match.kind).equals("Y"))row.put(dir+"_"+match.kind,"U");
            row.add("CLASS_REASON",prefix+dir+" "+field+" : "+match.kind+" / "+match.rule+" / 판단 "+match.status+" / 선언 타입 "+ty+" / "+fact.evidence);
        }
        if(neutral)row.add("CLASS_REASON",prefix+dir+" "+field+" / 기술 파라미터 규칙 / 선언 범위 비보호정보 / "+fact.evidence);
    }
    /** 실제 전송 대상만 합산한다. 다른 분류의 판정과 관계없이 양성, 미확정, 확인된 부재 순으로 처리한다. */
    private static void completeRequestClassification(SemanticEntry row){
        Set<String> uncertain=new HashSet<>();
        boolean empty=true;
        for(FieldFact field:row.fieldFacts){
            if(!field.direction.equals("REQ"))continue;
            empty=false;
            if(field.privacy.isEmpty()&&!PrivacyClassifier.knownNeutral(field.path,field.type))return;
            for(PrivacyClassifier.Match match:field.privacy)if(!"Y".equals(match.status))uncertain.add(match.kind);
        }
        for(String kind:CLASSES){
            if(!"Y".equals(row.get("REQ_"+kind))&&!uncertain.contains(kind))row.put("REQ_"+kind,"N");
        }
        row.add("CLASS_REASON",empty?"REQ / 확인된 요청 입력 없음 / 선언 범위 N"
                :"REQ / 전송 입력의 분류별 미확정 유지, 지원 분류 규칙 범위에서 미검출 N; 런타임 추가 데이터 미확인");
    }
    /** 메서드에 선언한 상태가 클래스 기본 상태보다 우선한다. */
    private static AnnotationTree responseAnnotation(Type owner,MethodTree method){
        AnnotationTree status=owner.u.ann(method.getModifiers(),SPRING+"ResponseStatus");
        return status!=null?status:owner.u.ann(owner.c.getModifiers(),SPRING+"ResponseStatus");
    }

    private static Integer annotationCode(Unit unit,AnnotationTree status){
        ExpressionTree code=arg(status,"code"),value=arg(status,"value");
        Integer first=statusCode(unit,code),second=statusCode(unit,value);
        return code==null?second:value==null?first:Objects.equals(first,second)?first:null;
    }

    /** 커밋된 응답은 선언된 상태로 다시 쓰지 않는다. */
    private static ServletResponseFlow annotatedResponse(Type owner,MethodTree method,ServletResponseFlow effect){
        AnnotationTree annotation=responseAnnotation(owner,method);
        if(annotation==null||effect.committed())return effect;
        ExpressionTree reason=arg(annotation,"reason");
        return reason!=null&&!"".equals(literal(reason))?effect.replaced(false,true)
                :effect.status(annotationCode(owner.u,annotation));
    }

    /** 상태 선언은 근거로 유지하되 다른 반환 경로의 본문을 결정하는 데 사용하지 않는다. */
    private static ServletResponseFlow.Delivery returnDelivery(Type owner,MethodTree method,FlowState state,
            FlowPath<DataOrigin> path,ReturnTree site,DataOrigin value){
        ServletResponseFlow effect=annotatedResponse(owner,method,servletEffect(path));
        Integer status=effect.status;
        if(!effect.committed()){
            if(method.getReturnType()!=null&&"org.springframework.http.ResponseEntity".equals(rawType(owner.u,method.getReturnType().toString()))){
                status=entityStatus(owner.u,site.getExpression(),path.receivers);
                if(status==null&&value!=null)status=state.entityCodes.get(value);
            }
            if(effect.commit==ServletResponseFlow.Commit.POSSIBLE&&!Objects.equals(effect.status,status))status=null;
        }
        return ServletResponseFlow.delivery(state.row.get("METHOD"),status);
    }

    /** 정상 종료에서 구분한 반환값의 존재 여부. HTTP 상태의 허용 여부와 독립이다. */
    private enum Presence { PRESENT, ABSENT, UNKNOWN }

    private Presence returnPresence(Type owner,MethodTree method,FlowState state,FlowPath<DataOrigin> path,
                                    ReturnTree site,DataOrigin origin){
        ExpressionTree result=PathValueSemantics.unwrap(site.getExpression());
        if(path.completion.facts.reference==ReferenceValue.NULL)return Presence.ABSENT;
        boolean entity=method.getReturnType()!=null&&"org.springframework.http.ResponseEntity".equals(
                rawType(owner.u,method.getReturnType().toString()));
        if(entity&&origin!=null&&state.entityPresence.containsKey(origin))return state.entityPresence.get(origin);
        ExpressionTree body=entity?entityBody(owner.u,result,path.receivers):result;
        if(entity&&body==null&&result instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)result;
            if(call.getMethodSelect() instanceof MemberSelectTree&&call.getArguments().isEmpty()
                    &&((MemberSelectTree)call.getMethodSelect()).getIdentifier().contentEquals("build")
                    &&entityStatus(owner.u,result,path.receivers)!=null)return Presence.ABSENT;
        }
        if(entity&&result instanceof NewClassTree&&entityStatus(owner.u,result,path.receivers)!=null){
            List<? extends ExpressionTree> args=((NewClassTree)result).getArguments();
            if(args.size()==1)return Presence.ABSENT;
            if(args.size()==3)body=args.get(0);
        }
        if(body!=null){
            ExpressionTree value=PathValueSemantics.unwrap(body);
            while(value instanceof TypeCastTree)value=PathValueSemantics.unwrap(((TypeCastTree)value).getExpression());
            ValueFacts facts=entity?PathValueSemantics.captureFacts(value,path,stableBooleanParameters(method),state.selectedArguments)
                    :path.completion.facts;
            if(facts.reference==ReferenceValue.NULL){
                if(result instanceof MethodInvocationTree&&optionalFactory(owner.u,(MethodInvocationTree)result,path.receivers)!=null)
                    return Presence.UNKNOWN;
                return Presence.ABSENT;
            }
            if(value instanceof NewClassTree||value instanceof NewArrayTree||value instanceof LiteralTree
                    ||facts.reference==ReferenceValue.NON_NULL||facts.integer!=null||facts.flag!=null||facts.floating!=null)
                return Presence.PRESENT;
        }
        if(origin!=null&&(!entity||origin.entityBody!=null))return Presence.PRESENT;
        return Presence.UNKNOWN;
    }

    private void finalizeDeclaration(Type owner,MethodTree method,FlowState state){
        SemanticEntry row=state.row;
        if(row.apiBoundary==null)return;
        boolean head="HEAD".equals(row.get("METHOD"));
        if(!head&&row.apiBoundary.responseBody==ApiBoundary.Body.VIEW)return;
        boolean returns=method.getReturnType()!=null&&!"void".equals(method.getReturnType().toString());
        if(!returns&&!head)return;
        String ret=returns?method.getReturnType().toString():"void";
        if(head||!state.bodyAllowed){
            // 선언 후보를 분석하는 동안 실제 응답 필드, 위험 판정, 원천에는 부수 효과를 주지 않는다.
            if(returns){
                SemanticEntry schema=new SemanticEntry(row.id,"API","API 상세");
                schema.credentials=row.credentials;
                schema.put("PURPOSE",row.get("PURPOSE"));
                row.responseStructure=dto(owner,method,ret,"",schema,"RES",new HashSet<>(),0);
                for(String detail:schema.items("RESPONSE"))row.add("RESPONSE","선언 후보 / "+detail);
                for(String key:Arrays.asList("SPEC_DIFF","ENTRY_SOURCE","DIAGNOSTICS"))
                    for(String detail:schema.items(key))if(!row.items(key).contains(detail))row.add(key,detail);
            }
            boolean absent=head||state.bodyAbsent&&!state.bodyUnknown&&!row.originPathsIncomplete;
            row.apiBoundary=row.apiBoundary.response(absent?ApiBoundary.Body.NONE:ApiBoundary.Body.UNKNOWN,absent,absent);
            row.responseData.shapeResolved(absent);
            if(absent)for(String kind:CLASSES)row.put("RES_"+kind,"N");
            return;
        }
        Object shape=dto(owner,method,ret,"",row,"RES",new HashSet<>(),0);
        row.responseStructure=shape;
        row.responseData.shapeResolved(shape!=null&&!state.bodyUnknown);
        ApiBoundary.Body body=apiBody(declaredTypes.resolve(owner.u,ret,memberTypes(owner,method),0),shape);
        row.apiBoundary=row.apiBoundary.response(body,!state.bodyUnknown&&(shape!=null||body==ApiBoundary.Body.NONE||body==ApiBoundary.Body.FILE),false);
    }

    private void responseStatuses(Type t,MethodTree m,SemanticEntry row){
        Unit u=t.u;AnnotationTree status=responseAnnotation(t,m);
        if(status!=null){Integer known=annotationCode(u,status);
            if(known!=null)addStatus(row,known,"@ResponseStatus 선언",u.loc(status));else row.add("STATUS_ERRORS","@ResponseStatus 상태값 미해결 / "+u.loc(status));
            if(arg(status,"reason")!=null)row.add("STATUS_ERRORS","@ResponseStatus reason 선언 / 메시지 원문 비출력, 오류 본문 미확인 / "+u.loc(status));
        }
        if(m.getBody()==null)return;
        // 상태 수집은 AST 전체를 순회하므로 어떤 범위에서라도 가려지는 이름은 보수적으로 제외한다.
        Map<String,String> shadowed=declaredTypes(t,m);
        new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitVariable(VariableTree node,Void n){shadowed.put(node.getName().toString(),"");return super.visitVariable(node,n);}
        }.scan(m.getBody(),null);
        new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitReturn(ReturnTree node,Void n){Integer code=entityStatus(u,node.getExpression(),shadowed);if(code!=null)addStatus(row,code,"ResponseEntity 반환 선언 후보",u.loc(node));return super.visitReturn(node,n);}
            @Override public Void visitThrow(ThrowTree node,Void n){if(node.getExpression() instanceof NewClassTree){NewClassTree expression=(NewClassTree)node.getExpression();if(u.resolve(expression.getIdentifier().toString()).equals("org.springframework.web.server.ResponseStatusException")&&!expression.getArguments().isEmpty()){Integer code=safeEntityStatus(u,expression.getArguments().get(0),shadowed)?statusCode(u,expression.getArguments().get(0)):null;if(code!=null)addStatus(row,code,"ResponseStatusException throw 후보; catch/처리기 미확인",u.loc(node));else row.add("STATUS_ERRORS","ResponseStatusException 상태값 미해결 / "+u.loc(node));}}return super.visitThrow(node,n);}
        }.scan(m.getBody(),null);
    }
    /** 명시적으로 확인된 정적 상태값과 각각의 선언 근거를 함께 보존한다. */
    private static void addStatus(SemanticEntry row,int code,String kind,String proof){row.sourceStatuses.add(code);String text=code+" / "+kind+" / 실제 응답 미확인 / "+proof;if(!row.items("STATUS_ERRORS").contains(text))row.add("STATUS_ERRORS",text);}
    /** 숫자 상태값과 실제 Spring HttpStatus 상수의 제한 목록만 해석한다. 동명 사용자 타입은 제외한다. */
    private static Integer statusCode(Unit u,ExpressionTree expression){
        if(expression instanceof LiteralTree){Object value=((LiteralTree)expression).getValue();if(value instanceof Integer){int code=(Integer)value;return code>=100&&code<=599?code:null;}}
        if(!(expression instanceof MemberSelectTree))return null;MemberSelectTree selected=(MemberSelectTree)expression;
        if(!u.resolve(selected.getExpression().toString()).equals("org.springframework.http.HttpStatus"))return null;
        switch(selected.getIdentifier().toString()){
            case "CONTINUE":return 100;case "SWITCHING_PROTOCOLS":return 101;case "OK":return 200;case "CREATED":return 201;case "ACCEPTED":return 202;case "NON_AUTHORITATIVE_INFORMATION":return 203;case "NO_CONTENT":return 204;case "RESET_CONTENT":return 205;case "PARTIAL_CONTENT":return 206;case "MULTI_STATUS":return 207;case "ALREADY_REPORTED":return 208;case "IM_USED":return 226;
            case "MULTIPLE_CHOICES":return 300;case "MOVED_PERMANENTLY":return 301;case "FOUND":return 302;case "SEE_OTHER":return 303;case "NOT_MODIFIED":return 304;case "TEMPORARY_REDIRECT":return 307;case "PERMANENT_REDIRECT":return 308;
            case "BAD_REQUEST":return 400;case "UNAUTHORIZED":return 401;case "PAYMENT_REQUIRED":return 402;case "FORBIDDEN":return 403;case "NOT_FOUND":return 404;case "METHOD_NOT_ALLOWED":return 405;case "NOT_ACCEPTABLE":return 406;case "PROXY_AUTHENTICATION_REQUIRED":return 407;case "REQUEST_TIMEOUT":return 408;case "CONFLICT":return 409;case "GONE":return 410;case "LENGTH_REQUIRED":return 411;case "PRECONDITION_FAILED":return 412;case "PAYLOAD_TOO_LARGE":return 413;case "URI_TOO_LONG":return 414;case "UNSUPPORTED_MEDIA_TYPE":return 415;case "REQUESTED_RANGE_NOT_SATISFIABLE":return 416;case "EXPECTATION_FAILED":return 417;case "I_AM_A_TEAPOT":return 418;case "UNPROCESSABLE_ENTITY":return 422;case "LOCKED":return 423;case "FAILED_DEPENDENCY":return 424;case "TOO_EARLY":return 425;case "UPGRADE_REQUIRED":return 426;case "PRECONDITION_REQUIRED":return 428;case "TOO_MANY_REQUESTS":return 429;case "REQUEST_HEADER_FIELDS_TOO_LARGE":return 431;case "UNAVAILABLE_FOR_LEGAL_REASONS":return 451;
            case "INTERNAL_SERVER_ERROR":return 500;case "NOT_IMPLEMENTED":return 501;case "BAD_GATEWAY":return 502;case "SERVICE_UNAVAILABLE":return 503;case "GATEWAY_TIMEOUT":return 504;case "HTTP_VERSION_NOT_SUPPORTED":return 505;case "INSUFFICIENT_STORAGE":return 507;case "LOOP_DETECTED":return 508;case "NETWORK_AUTHENTICATION_REQUIRED":return 511;default:return null;
        }
    }
    /** 표준 ResponseEntity의 직접 반환, body/build 체인, 명시적 생성자만 해석한다. 동적 결과와 로컬 변수는 미해결이다. */
    /** 표준 Optional 팩토리만 한 번 펼친다. 동명 사용자 타입과 변수는 제외한다. */
    private static MethodInvocationTree optionalFactory(Unit unit,MethodInvocationTree call,Map<String,String> scope){
        if(call.getArguments().size()!=1||!(call.getArguments().get(0) instanceof MethodInvocationTree))return null;
        MethodInvocationTree nested=(MethodInvocationTree)call.getArguments().get(0);
        if(!(nested.getMethodSelect() instanceof MemberSelectTree))return null;
        MemberSelectTree factory=(MemberSelectTree)nested.getMethodSelect();
        String qualifier=factory.getExpression().toString();
        if(scope.containsKey(qualifier)||!"java.util.Optional".equals(unit.resolve(qualifier)))return null;
        if(factory.getIdentifier().contentEquals("empty")&&nested.getArguments().isEmpty())return nested;
        return factory.getIdentifier().contentEquals("of")&&nested.getArguments().size()==1?nested:null;
    }

    private static Integer entityStatus(Unit u,ExpressionTree expression,Map<String,String> shadowed){
        if(expression instanceof ParenthesizedTree)return entityStatus(u,((ParenthesizedTree)expression).getExpression(),shadowed);
        if(expression instanceof NewClassTree){NewClassTree created=(NewClassTree)expression;List<? extends ExpressionTree> args=created.getArguments();if(rawType(u,created.getIdentifier().toString()).equals("org.springframework.http.ResponseEntity")&&!args.isEmpty()&&safeEntityStatus(u,args.get(args.size()-1),shadowed))return statusCode(u,args.get(args.size()-1));return null;}
        if(!(expression instanceof MethodInvocationTree))return null;MethodInvocationTree call=(MethodInvocationTree)expression;
        if(!(call.getMethodSelect() instanceof MemberSelectTree))return null;MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();String name=select.getIdentifier().toString();
        if(entityTypeReceiver(u,select.getExpression(),shadowed)){
            if(name.equals("of")){
                MethodInvocationTree optional=optionalFactory(u,call,shadowed);
                if(optional==null)return null;
                return optional.getArguments().isEmpty()?404:200;
            }
            switch(name){case "ok":return 200;case "created":return 201;case "accepted":return 202;case "noContent":return 204;case "badRequest":return 400;case "notFound":return 404;case "unprocessableEntity":return 422;case "internalServerError":return 500;case "status":return call.getArguments().size()==1&&safeEntityStatus(u,call.getArguments().get(0),shadowed)?statusCode(u,call.getArguments().get(0)):null;default:return null;}
        }
        if(Arrays.asList("body","build","header","headers","contentType","contentLength","eTag","lastModified","location","cacheControl","varyBy","allow").contains(name))return entityStatus(u,select.getExpression(),shadowed);
        return null;
    }
    /** 보안 어노테이션 선언을 기록하되 필터 활성화 및 실제 권한 검증은 확정하지 않는다. */
    /** 메서드/클래스의 인가 선언 근거를 각각 보존한다. 활성화 및 우선 적용은 추론하지 않는다. */
    private static void access(Type t,MethodTree m,SemanticEntry row){
        for(String name:Arrays.asList("org.springframework.security.access.prepost.PreAuthorize","org.springframework.security.access.prepost.PostAuthorize","org.springframework.security.access.annotation.Secured","javax.annotation.security.RolesAllowed","jakarta.annotation.security.RolesAllowed","javax.annotation.security.PermitAll","jakarta.annotation.security.PermitAll","javax.annotation.security.DenyAll","jakarta.annotation.security.DenyAll")){
            AnnotationTree method=t.u.ann(m.getModifiers(),name),type=t.u.ann(t.c.getModifiers(),name);
            if(type!=null)row.add("ACCESS_DETAIL",name+" 클래스 선언 / 활성화·조건·필터 적용 미확인 / "+t.u.loc(type));
            if(method!=null)row.add("ACCESS_DETAIL",name+" 메서드 선언 / 활성화·조건·필터 적용 미확인 / "+t.u.loc(method));
            AnnotationTree selected=method==null?type:method;
            if(selected==null)continue;
            String permission=SpringAccessAnalyzer.methodPermission(selected,name);
            row.methodPermissions.put(name,permission);
            String expression=literal(arg(selected,"value"));
            boolean guarded=name.endsWith(".DenyAll")||name.endsWith(".RolesAllowed")||name.endsWith(".Secured")
                    ||expression!=null&&expression.matches("(?s).*(has(Role|Authority|AnyRole|AnyAuthority)|isAuthenticated|denyAll)\\s*\\(.*");
            if(guarded)row.methodAccessEvidence=t.u.loc(selected);
        }
    }
    /** 단일 블록의 직접 전달만 추적한다. 분기·루프·복합 표현식 뒤에는 추론을 중단한다. */
    /** 기존 직접 참조 ID를 유지할 수 있는 표현식인지 확인한다. 원천 판정에는 사용하지 않는다. */
    private static boolean legacySafeValue(ExpressionTree value){
        if(value==null||InvocationFlow.safePrefix(value))return true;
        if(!(value instanceof MethodInvocationTree))return false;
        MethodInvocationTree call=(MethodInvocationTree)value;
        if(call.getMethodSelect() instanceof MemberSelectTree&&!(((MemberSelectTree)call.getMethodSelect()).getExpression() instanceof IdentifierTree))return false;
        return call.getArguments().stream().allMatch(InvocationFlow::safePrefix);
    }
    /** 메서드 간 데이터 흐름의 실행별 한도 및 중복 방지. */
    private static final class FlowState extends ExecutionContext<DataOrigin> {
        final Map<Object,String> boundaryReceivers=new IdentityHashMap<>();
        final Set<ServletResponseFlow> responseExits=new LinkedHashSet<>();
        final Map<Object,Integer> writerGenerations=new IdentityHashMap<>();
        boolean responseExitUnresolved,bodyAllowed,bodyAbsent,bodyUnknown;
        final Map<DataOrigin,Integer> entityCodes=new IdentityHashMap<>();

        // 전송할 원천이 없어도 래퍼 자체에는 고유한 상태와 본문 유무가 있다.
        final Map<DataOrigin,Presence> entityPresence=new IdentityHashMap<>();

        DataOrigin envelope(Presence presence,Integer code){
            DataOrigin value=new DataOrigin("ResponseEntity","org.springframework.http.ResponseEntity",Protection.UNKNOWN,Collections.emptyList());
            entityPresence.put(value,presence);
            if(code!=null)entityCodes.put(value,code);
            return value;
        }

        DataOrigin entity(DataOrigin body,Integer code){
            DataOrigin entity=body.asEntity();
            if(code!=null)entityCodes.put(entity,code);
            return entity;
        }
        Set<Tree> closedCallWitnesses;
        MethodTree closedRoot;
        final SemanticEntry row;
        MethodExecutionEngine.Evidence entryExit=MethodExecutionEngine.Evidence.UNVISITED;
        final Set<Tree> reachedSinkSites=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        final Set<String> emitted=new HashSet<>();
        final Set<DataOrigin> legacyOrigins=Collections.newSetFromMap(new IdentityHashMap<DataOrigin,Boolean>());
        FlowState(SemanticEntry row){this.row=row;}
        @Override protected void onInvalidHeap(){row.add("DIAGNOSTICS","객체 상태 분석 상한 또는 불일치");}
    }
    /** 실제 선언된 요청 위치의 원천을 만들고 제한된 직접 메서드 흐름을 분석한다. */
    private void interproceduralFlow(Type type,MethodTree method,SemanticEntry row){
        Map<String,DataOrigin> origins=new HashMap<>();
        List<ValueFacts> bindingValues=new ArrayList<>(Collections.nCopies(method.getParameters().size(),ValueFacts.UNKNOWN));
        FlowState state=new FlowState(row);
        boolean bindingIncomplete=false;
        Set<String> pathVariables=RequestSample.pathVariables(row.get("PATH"));
        for(int parameterIndex=0;parameterIndex<method.getParameters().size();parameterIndex++){
            VariableTree p=method.getParameters().get(parameterIndex);
            AnnotationTree binding=null;int count=0;
            for(String annotation:Arrays.asList("RequestParam","PathVariable","RequestHeader","CookieValue","RequestBody","ModelAttribute","RequestPart")){
                AnnotationTree candidate=binding(type,p,annotation);if(candidate==null)continue;
                count++;
                // Multipart의 명시적 문자열 part만 지원한다. 파일 객체·복합 변환기·ModelAttribute의 원천은 추측하지 않는다.
                boolean scalarPart=annotation.equals("RequestPart")&&RequestPayload.MULTIPART.equals(row.consumesMedia)&&compatible(type.u.resolve(variableType(p)),"String");
                if(!annotation.equals("ModelAttribute")&&(!annotation.equals("RequestPart")||scalarPart))binding=candidate;
            }
            String declared=flowDeclaredType(type,method,variableType(p));
            String bindingName=binding==null?"":bindingUnit(type,p).name(binding.getAnnotationType());
            String collector=servletType(declared,"HttpServletRequest")?"servlet-request"
                    :servletType(declared,"HttpServletResponse")?"servlet-response"
                    :aggregateBinding(bindingName.replace(SPRING,""),binding,declared)?(bindingName.endsWith("RequestHeader")?"header":"query"):"";
            if(row.apiBoundary!=null&&!collector.isEmpty()){
                DataOrigin transport=new DataOrigin("TRANSPORT",declared,Protection.UNKNOWN,Collections.emptyList(),null,false,null,null,type.u);
                state.boundaryReceivers.put(transport.identity,collector);
                origins.put(p.getName(),transport);
                bindingValues.set(parameterIndex,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));
                continue;
            }
            if(count==0)continue;
            if(count!=1||binding==null){
                bindingIncomplete=true;
                row.add("DIAGNOSTICS","요청 원천 바인딩 충돌 또는 지원 범위 밖 / "+type.u.loc(p));
                continue;
            }
            String wire=requestWireName(binding,p.getName().toString());
            if(wire==null){bindingIncomplete=true;row.add("DIAGNOSTICS","요청 원천 바인딩 이름 미해결 / "+type.u.loc(p));continue;}
            if(RequestPayload.MULTIPART.equals(row.consumesMedia)&&(bindingUnit(type,p).name(binding.getAnnotationType()).equals(SPRING+"RequestPart")||bindingUnit(type,p).name(binding.getAnnotationType()).equals(SPRING+"RequestParam"))){
                int sameName=0;
                for(VariableTree other:method.getParameters())for(String annotation:Arrays.asList("RequestPart","RequestParam")){
                    AnnotationTree part=binding(type,other,annotation);
                    if(part!=null&&wire.equals(requestWireName(part,other.getName().toString())))sameName++;
                }
                if(sameName!=1){bindingIncomplete=true;row.add("DIAGNOSTICS","Multipart 원천 이름 충돌 / "+type.u.loc(p));continue;}
            }
            String ty=declared;
            boolean absentNamed=(bindingName.equals(SPRING+"RequestParam")&&forbidsInput(row.routeConditions,"query",wire))
                    ||(bindingName.equals(SPRING+"RequestHeader")&&forbidsInput(row.routeConditions,"header",wire));
            if(absentNamed&&arg(binding,"defaultValue")!=null){
                // 기본값은 요청 데이터가 아니며 실행 중 상수로 확정되지 않으면 미확정으로 둔다.
                bindingIncomplete=true;
                continue;
            }
            if(absentNamed||bindingName.equals(SPRING+"PathVariable")&&!pathVariables.contains(wire)){
                boolean optional=declaredTypes.platformOptional(type.u,declared);
                switch(missingBinding(binding,optional,declared)){
                    case FALSE:bindingValues.set(parameterIndex,new ValueFacts(true,null,null,Boolean.FALSE));break;
                    case NULL:bindingValues.set(parameterIndex,new ValueFacts(true,null,ReferenceValue.NULL,null));break;
                    case OPTIONAL_EMPTY:bindingValues.set(parameterIndex,new ValueFacts(true,null,ReferenceValue.NON_NULL,null));break;
                    default:bindingIncomplete=true;
                }
                continue;
            }
            DataOrigin origin=new DataOrigin(wire,ty,Protection.ORIGINAL,privacy(wire,p,type.u,apiContext(type,method,row)),null,bindingName.equals(SPRING+"RequestBody"),null,null,type.u);
            for(FieldFact field:row.fieldFacts)if(field.direction.equals("REQ")&&field.sourceName.equals(p.getName().toString())
                    &&field.path.equals(wire)&&field.evidence.equals(type.u.loc(p)))row.requestFields.put(origin.identity,field.id);
            // 필수 본문이 없는 요청은 Spring이 메서드 진입 전에 거절한다.
            if(origin.structured&&"Y".equals(row.bodyRequired))
                bindingValues.set(parameterIndex,new ValueFacts(true,null,ReferenceValue.NON_NULL,null));
            if(origin.structured)origin=seedRequestHeap(origin,new HashSet<>(),0,new int[]{128},row,wire);
            origins.put(p.getName().toString(),origin);
            // 기존 직접 참조 ID의 적용 대상은 타입 문자열과 실제 바인딩 선언으로 결정한다.
            if(!bindingName.equals(SPRING+"RequestPart")&&Arrays.asList("String","java.lang.String","int","long","Integer","Long","boolean","Boolean").contains(variableType(p)))state.legacyOrigins.add(origin);
        }
        // 진입점의 인스턴스는 존재하지만 생성 이력과 기존 필드 값은 제공되지 않는다.
        if(!method.getModifiers().getFlags().contains(Modifier.STATIC)){
            ObjectLayoutIndex.Layout layout=objectLayouts.layout(type);
            if(!layout.storage.isEmpty()){
                Map<String,DataOrigin> slots=new LinkedHashMap<>();
                for(String key:layout.storage.keySet())slots.put(key,null);
                DataOrigin receiver=new DataOrigin("RECEIVER",type.fq,Protection.UNKNOWN,Collections.emptyList(),null,false,null,null,type.u);
                origins.put("this",receiver.externalObject(slots));
            }
        }
        // 빈 원천도 공통 실행 대상이다. 미해결 바인딩은 빈 원천과 구분한다.
        CallInputFacts bound=CallInputFacts.capture(method.getParameters(),
                Collections.nCopies(bindingValues.size(),(DataOrigin)null),bindingValues,origins.keySet(),
                methodShape(method).stableInputs,value->flowDeclaredType(type,method,value));
        propagate(type,method,origins,bound,state,0,false);
        row.requestFields.clear();
        if(bindingIncomplete&&method.getBody()!=null)flowCoverage.unavailable(method,MethodExecutionEngine.Evidence.UNRESOLVED);
        row.originPathsIncomplete=bindingIncomplete||state.limited||state.pathsIncomplete||method.getBody()==null;
        row.originFlowIncomplete=row.originPathsIncomplete||state.flowIncomplete;
        boolean exitsReconciled=!row.originPathsIncomplete&&(state.entryExit==MethodExecutionEngine.Evidence.BOUNDED
                ||state.entryExit==MethodExecutionEngine.Evidence.PROVEN);
        sinkRuleCoverage.finishEntry(row,row.originPathsIncomplete,exitsReconciled,state.reachedSinkSites);
        finalizeDeclaration(type,method,state);
        responseRuleCoverage.finish(method,row,row.originPathsIncomplete,exitsReconciled);
        responseRuleCoverage.excess(method,row,row.originFlowIncomplete,type.u.loc(method),scope(type,method));
        if(row.apiBoundary!=null){
            if(!"HEAD".equals(row.get("METHOD"))&&state.boundaryReceivers.containsValue("servlet-response")
                    &&row.apiBoundary.responseBody!=ApiBoundary.Body.VIEW
                    &&(row.apiBoundary.responseBody==ApiBoundary.Body.UNKNOWN
                    ||state.responseExits.stream().anyMatch(exit->exit.body!=ApiBoundary.Body.NONE)))
                publishServletResponse(state,exitsReconciled);
            else if(row.apiBoundary.responseBody==ApiBoundary.Body.SCALAR)
                row.apiBoundary=row.apiBoundary.response(ApiBoundary.Body.SCALAR,!state.bodyUnknown,
                        responseRuleCoverage.responseResolved(method,row));
        }
    }
    /** name/value 별칭 충돌·비리터럴·비밀값 형태를 모든 요청 분석에서 동일하게 처리한다. */
    static String requestWireName(AnnotationTree binding,String fallback){
        ExpressionTree a=arg(binding,"name"),b=arg(binding,"value");String av=literal(a),bv=literal(b);
        if(a!=null&&av==null||b!=null&&bv==null||av!=null&&!av.isEmpty()&&bv!=null&&!bv.isEmpty()&&!av.equals(bv))return null;
        String name=av!=null&&!av.isEmpty()?av:bv!=null&&!bv.isEmpty()?bv:fallback;
        return name.length()<=200&&!name.matches(".*[\\p{Cntrl}].*")&&WireNamePolicy.safe(name)?name:null;
    }
    private static boolean matchesInput(RouteCondition condition,String location,String name){
        return location.equals("header")?condition.kind.equals("headers")&&condition.input.equalsIgnoreCase(name)
                :condition.kind.equals("params")&&condition.input.equals(name);
    }

    private static boolean forbidsInput(List<RouteCondition> conditions,String location,String name){
        return conditions.stream().anyMatch(c->c.match==RouteCondition.Match.ABSENT&&matchesInput(c,location,name));
    }

    private static boolean requiresInput(List<RouteCondition> conditions,String location,String name){
        return conditions.stream().anyMatch(c->(c.match==RouteCondition.Match.PRESENT||c.match==RouteCondition.Match.EQUAL)
                &&matchesInput(c,location,name));
    }

    /** 매핑이 값을 제거해도 Spring이 실제 인자를 만들 수 있어야 한다. */
    private static boolean mayOmit(AnnotationTree binding,boolean optional,String type,FieldFact field){
        if(arg(binding,"defaultValue")==null)return missingBinding(binding,optional,type)!=MissingBinding.REJECTED;
        Object value=field.sourceShape.defaultValue;
        return value!=null&&conditionSample(field,value.toString());
    }

    private static boolean optionalNamedValue(AnnotationTree annotation){
        ExpressionTree required=PathValueSemantics.unwrap(arg(annotation,"required"));
        return required instanceof LiteralTree&&Boolean.FALSE.equals(((LiteralTree)required).getValue());
    }
    private enum MissingBinding { REJECTED, FALSE, NULL, OPTIONAL_EMPTY }
    /** 한 매핑에서 변수가 없을 때 Spring 기본 리졸버가 사용하는 인자 값. */
    private static MissingBinding missingBinding(AnnotationTree annotation,boolean optional,String type){
        if(optional)return MissingBinding.OPTIONAL_EMPTY;
        if(!optionalNamedValue(annotation))return MissingBinding.REJECTED;
        if(type.equals("boolean"))return MissingBinding.FALSE;
        return RuntimeTypeRelations.primitive(type)||type.startsWith("<")?MissingBinding.REJECTED:MissingBinding.NULL;
    }
    /** 실제 바인딩 및 소스 필드의 분류 근거를 변환 후에도 보존한다. */
    private List<PrivacyClassifier.Match> privacy(String wire,VariableTree field,Unit unit,String context){
        return PrivacyClassifier.classify(wire,field.getName().toString(),variableType(field),fieldDescription(unit,field),context,settings);
    }
    /** 직접 반환의 ResponseEntity 본문만 분리한다. 헤더·상태 인자는 응답 데이터가 아니다. */
    private static ExpressionTree entityBody(Unit unit,ExpressionTree expression,Map<String,String> receivers){
        while(expression instanceof ParenthesizedTree)expression=((ParenthesizedTree)expression).getExpression();
        if(expression instanceof NewClassTree){NewClassTree creation=(NewClassTree)expression;List<? extends ExpressionTree> args=creation.getArguments();
            // 익명 하위 클래스, 별도 헤더 인자 및 동적 상태는 현재 해석 범위 밖이다.
            if(creation.getClassBody()==null&&rawType(unit,creation.getIdentifier().toString()).equals("org.springframework.http.ResponseEntity")&&args.size()==2&&safeEntityStatus(unit,args.get(1),receivers))return args.get(0);
            return null;
        }
        if(!(expression instanceof MethodInvocationTree))return null;
        MethodInvocationTree call=(MethodInvocationTree)expression;
        if(!(call.getMethodSelect() instanceof MemberSelectTree)||call.getArguments().size()!=1)return null;
        MemberSelectTree selector=(MemberSelectTree)call.getMethodSelect();
        if(entityTypeReceiver(unit,selector.getExpression(),receivers)){
            if(selector.getIdentifier().contentEquals("ok"))return call.getArguments().get(0);
            if(selector.getIdentifier().contentEquals("of")){
                MethodInvocationTree optional=optionalFactory(unit,call,receivers);
                if(optional!=null&&!optional.getArguments().isEmpty())return optional.getArguments().get(0);
            }
        }
        if(!selector.getIdentifier().contentEquals("body")||!(selector.getExpression() instanceof MethodInvocationTree))return null;
        MethodInvocationTree builder=(MethodInvocationTree)selector.getExpression();
        if(!(builder.getMethodSelect() instanceof MemberSelectTree))return null;
        MemberSelectTree factory=(MemberSelectTree)builder.getMethodSelect();
        if(!entityTypeReceiver(unit,factory.getExpression(),receivers))return null;
        String name=factory.getIdentifier().toString();
        if(builder.getArguments().isEmpty()&&Arrays.asList("ok","accepted","badRequest","unprocessableEntity","internalServerError").contains(name))return call.getArguments().get(0);
        if(name.equals("status")&&builder.getArguments().size()==1&&safeEntityStatus(unit,builder.getArguments().get(0),receivers))return call.getArguments().get(0);
        return null;
    }
    /** 타입 이름과 같은 필드·지역 변수·파라미터를 표준 정적 팩토리로 오인하지 않는다. */
    private static boolean entityTypeReceiver(Unit unit,ExpressionTree receiver,Map<String,String> receivers){
        String name=receiver.toString();return !receivers.containsKey(name)&&unit.resolve(name).equals("org.springframework.http.ResponseEntity");
    }
    /** 상태 상수 또는 숫자만 허용한다. 부작용이 있는 인자와 동명 값은 해석하지 않는다. */
    private static boolean safeEntityStatus(Unit unit,ExpressionTree expression,Map<String,String> receivers){
        if(expression instanceof MemberSelectTree&&receivers.containsKey(((MemberSelectTree)expression).getExpression().toString()))return false;
        return statusCode(unit,expression)!=null;
    }
    /** 선언된 ResponseEntity의 구체 본문 타입만 반환한다. raw/wildcard 타입은 미확인이다. */
    private String entityBodyType(Unit unit,MethodTree method){return method.getReturnType()==null?null:entityBodyType(unit,method.getReturnType().toString());}
    /** 변수 및 메서드 선언에 동일한 구체 타입 계약을 적용한다. */
    private String entityBodyType(Unit unit,String declared){
        String type=declaredTypes.resolve(unit,declared,Collections.emptyMap(),0);
        if(type==null||!type.startsWith("org.springframework.http.ResponseEntity<"))return null;
        List<String> arguments=typeArguments(type);return arguments!=null&&arguments.size()==1?arguments.get(0):null;
    }
    /** 정적 팩토리의 기본형 자동 박싱을 제한된 표준 타입에 한해 반영한다. */
    private static boolean bodyCompatible(String declared,String actual){
        if(compatible(declared,actual))return true;
        List<String> primitives=Arrays.asList("boolean","byte","short","int","long","float","double","char");
        List<String> boxed=Arrays.asList("Boolean","Byte","Short","Integer","Long","Float","Double","Character");
        int index=primitives.indexOf(actual);return index>=0&&declared.replace("java.lang.","").equals(boxed.get(index));
    }
    /** 응답 래퍼는 구체 본문 타입이 일치할 때만 선언과 연결한다. */
    private boolean entityCompatible(Unit unit,String declared,DataOrigin value){
        if(value==null||value.entityBody==null)return false;
        String bodyType=entityBodyType(unit,declared);return bodyType!=null&&bodyCompatible(bodyType,value.entityBody.type)&&sameDeclaration(unit,bodyType,value.entityBody);
    }
    /** 명시적 응답 본문에서 해석된 스칼라 반환 원천을 응답 포함 여부로 연결한다. */
    private void publishReturn(FlowState state,Type owner,MethodTree method,ReturnTree at,DataOrigin origin,boolean entity){
        Unit u=owner.u;
        boolean responseBody=entity||u.ann(owner.c.getModifiers(),SPRING+"RestController")!=null||u.ann(owner.c.getModifiers(),SPRING+"ResponseBody")!=null||u.ann(method.getModifiers(),SPRING+"ResponseBody")!=null;
        String declared=entity?entityBodyType(u,method):method.getReturnType()==null?null:u.resolve(method.getReturnType().toString());
        if(!responseBody||declared==null||!(entity?bodyCompatible(declared,origin.type):compatible(declared,origin.type))){responseRuleCoverage.unresolved(state.row,at);state.row.responseData.unresolved(at);return;}
        if(state.currentPath.uncertainReachability){
            responseRuleCoverage.unresolved(state.row,at);state.row.responseData.unresolved(at);return;
        }
        if(origin.heapFields()!=null){responseRuleCoverage.unresolved(state.row,at);state.row.responseData.unresolved(at);publishObjectReturn(state,owner,method,at,origin,entity);return;}
        if(!immutable(origin.type)&&!origin.type.equals("byte[]")){responseRuleCoverage.unresolved(state.row,at);state.row.responseData.unresolved(at);return;}
        // Preserve origin classification and delegate HTML rule evaluation to the response rule producer.
        boolean retained=origin.retainsClassification();
        state.row.responseData.origin(at,origin);
        String evidence=owner.u.loc(at)+conditionSuffix(state);
        responseRuleCoverage.scalar(state.row,at,origin,compatible(origin.type,"String"),owner.u.loc(at),semanticMethodKey(owner,method)+":"+origin.path+":"+structuralNodeIndex(method,at),scope(owner,method),evidence);
        String display=origin.path+" : "+origin.type+" / "+(entity?"ResponseEntity 본문 원천 후보":"반환 원천 후보")+" / "+origin.protection()+" / "+evidence;
        if(!state.row.items("RESPONSE").contains(display))state.row.add("RESPONSE",display);
        for(PrivacyClassifier.Match match:origin.privacy){
            String status=retained?match.status:"U";
            if(status.equals("Y"))state.row.put("RES_"+match.kind,"Y");
            String reason="RES "+origin.path+" : "+match.kind+" / "+match.rule+" / 판단 "+status+" / 반환 원천·보호 "+origin.protection()+" / "+evidence;
            if(!state.row.items("CLASS_REASON").contains(reason))state.row.add("CLASS_REASON",reason);
        }
    }
    /** 반환 시점 슬롯과 직렬화 후보인 공개 필드 또는 직접 접근자를 연결한다. */
    private void publishObjectReturn(FlowState state,Type caller,MethodTree method,Tree at,DataOrigin object,boolean entity){
        ObjectLayoutIndex.Layout layout=objectStorage(object);if(layout==null)return;
        Type owner=layout.owner;
        DtoShapeAnalyzer.Shape shape=dtoShapes.analyze(new DtoUse(owner,layout.typeBindings),Direction.RESPONSE);
        List<DtoField> fields=shape.fields;if(!shape.complete){
            state.row.add("DIAGNOSTICS","객체 응답 직렬화 미해결 / "+caller.u.loc(at));return;
        }
        if(!shape.duplicateWires.isEmpty()){
            state.row.add("DIAGNOSTICS","객체 응답 이름 충돌 / "+caller.u.loc(at));return;
        }
        for(DtoField f:fields){
            String name=f.field.getName().toString();ObjectLayoutIndex.Slot field=layout.stored(f.use.owner.fq+"#"+name);
            if(field==null||field.declaration!=f.field)continue;
            DataOrigin value=object.heapFields().get(field.key);if(value==null)continue;
            String suffix=Character.toUpperCase(name.charAt(0))+name.substring(1);boolean accessor=false,ambiguous=false;
            for(String getterName:Arrays.asList("get"+suffix,"is"+suffix))for(MethodTree getter:owner.namedMethods(getterName)){
                if(!getter.getParameters().isEmpty()||!getter.getModifiers().getFlags().contains(Modifier.PUBLIC))continue;
                ObjectLayoutIndex.Accessor direct=requestAccessor(owner,object,getterName);
                if(accessor||direct==null||!field.key.equals(direct.slot.key))ambiguous=true;accessor=true;
            }
            if(ambiguous||!accessor&&!f.field.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC)&&owner.u.ann(f.field.getModifiers(),"com.fasterxml.jackson.annotation.JsonProperty")==null){
                state.row.add("DIAGNOSTICS","객체 응답 접근자 미해결 / "+caller.u.loc(at));continue;
            }
            String evidence=caller.u.loc(at)+conditionSuffix(state),path=f.wire;
            String destination=(entity?"ResponseEntity 객체 본문 필드 ":"응답 객체 필드 ")+path;
            record(state,caller,at,value,destination,0);
            state.row.add("RESPONSE",path+" / "+destination+" / 요청 원천 "+value.path+" / "+value.protection()+" / 실제 직렬화 미확인 / "+evidence);
            boolean retained=value.retainsClassification();
            state.row.responseData.objectField(value);
            for(PrivacyClassifier.Match match:value.privacy){String status=retained?match.status:"U";if(status.equals("Y"))state.row.put("RES_"+match.kind,"Y");
                state.row.add("CLASS_REASON","RES "+path+" ← "+value.path+" / "+match.kind+" / "+match.rule+" / 판단 "+status+" / "+value.protection()+" / "+evidence);}
        }
    }
    /** 추론형 지역 변수는 파서가 타입 노드를 제공하지 않을 수 있다.
     * 직접 리터럴/명시 생성/캐스트만 추론하고 나머지는 동명 클래스나 정적 수신자로 오연결하지 않는다. */
    private static String variableType(VariableTree v){
        if(v.getType()!=null)return v.getType().toString();
        ExpressionTree init=v.getInitializer();
        while(init instanceof ParenthesizedTree)init=((ParenthesizedTree)init).getExpression();
        if(init instanceof LiteralTree){Object x=((LiteralTree)init).getValue();
            if(x instanceof String)return "java.lang.String";if(x instanceof Integer)return "int";if(x instanceof Long)return "long";if(x instanceof Boolean)return "boolean";if(x instanceof Character)return "char";if(x instanceof Float)return "float";if(x instanceof Double)return "double";
        }
        if(init instanceof NewClassTree){NewClassTree c=(NewClassTree)init;String type=c.getIdentifier().toString();if(c.getClassBody()==null&&!type.contains("<"))return type;}
        if(init instanceof NewArrayTree){NewArrayTree array=(NewArrayTree)init;if(array.getType()!=null){String type=array.getType().toString();int dimensions=array.getInitializers()!=null?1:array.getDimensions().size();for(int i=0;i<dimensions;i++)type+="[]";return type;}}
        if(init instanceof TypeCastTree)return ((TypeCastTree)init).getType().toString();
        return "<unresolved-local-type>";
    }
    /** 선언 분석과 흐름이 공유하는 직접 멤버 타입 바인딩. 동명 파일·메서드 타입 변수와 섞지 않는다. */
    private final Map<MethodTree,Map<String,String>> memberTypeCache=new IdentityHashMap<>(),declaredTypeCache=new IdentityHashMap<>();
    private Map<String,String> memberTypes(Type owner,MethodTree method){return memberTypeCache.computeIfAbsent(method,k->buildMemberTypes(owner,method));}
    private Map<String,String> buildMemberTypes(Type owner,MethodTree method){
        return declaredTypes.lexicalTypes(owner,method,Collections.emptyMap());
    }
    private String declaredType(Type owner,MethodTree method,String type){String member=memberTypes(owner,method).get(type);return member==null?owner.u.resolve(type):member;}
    private String flowDeclaredType(Type owner,MethodTree method,String syntax){
        String resolved=declaredTypes.resolve(owner.u,syntax,memberTypes(owner,method),0);
        if(resolved!=null&&(flowElementType(resolved)!=null||typeArguments(resolved)!=null&&scopedTypes(owner.u,TypeEnvironment.raw(resolved)).size()==1))return resolved;
        return declaredType(owner,method,syntax);
    }
    /** 직접 선언된 변수의 수신자 타입을 구성한다. 지역 변수와 파라미터가 필드를 가리는 경우를 반영한다. */
    private Map<String,String> declaredTypes(Type t,MethodTree m){return new HashMap<>(declaredTypeCache.computeIfAbsent(m,k->buildDeclaredTypes(t,m)));}
    private Map<String,String> buildDeclaredTypes(Type t,MethodTree m){
        Map<String,String> result=new HashMap<>();for(ObjectLayoutIndex.Slot slot:objectLayouts.layout(t).fields.values()){result.put(slot.name,slot.type);result.put("this."+slot.name,slot.type);}for(VariableTree v:t.fields){String ty=receiverDeclaration(t,m,variableType(v));result.put(v.getName().toString(),ty);result.put("this."+v.getName(),ty);}
        for(VariableTree p:m.getParameters())result.put(p.getName().toString(),receiverDeclaration(t,m,variableType(p)));return Collections.unmodifiableMap(result);
    }
    private final Map<MethodTree,MethodLexicalIndex> lexicalIndexes=new LinkedHashMap<>(64,0.75f,true);
    private long lexicalCacheBindings;
    private final Map<MethodTree,MethodLexicalIndex.Limit> lexicalLimits=new IdentityHashMap<>();
    private void clearLexicalIndexes(){lexicalIndexes.clear();lexicalLimits.clear();lexicalCacheBindings=0;}
    private MethodLexicalIndex lexicalIndex(Type owner,MethodTree method){
        MethodLexicalIndex prior=lexicalIndexes.get(method);if(prior!=null)return prior;
        MethodLexicalIndex.Limit limited=lexicalLimits.get(method);if(limited!=null)throw limited;
        Set<String> parameters=new HashSet<>();for(TypeParameterTree parameter:owner.c.getTypeParameters())parameters.add(parameter.getName());for(TypeParameterTree parameter:method.getTypeParameters())parameters.add(parameter.getName());
        for(Tree child:owner.c.getMembers())if(child instanceof ClassTree){String name=((ClassTree)child).getSimpleName();if(!memberTypes(owner,method).containsKey(name))parameters.add(name);}
        Map<String,String> generic=invocations.declarationVariables(owner,method);
        Map<String,String> outer=invocations.declarationOwnerVariables(owner);
        Map<String,String> bindings=declaredTypes(owner,method);
        if(!outer.isEmpty()&&!method.getModifiers().getFlags().contains(Modifier.STATIC))
            bindings.put("this",owner.fq+"<"+String.join(",",outer.values())+">");
        for(VariableTree field:owner.fields){
            String syntax=variableType(field);
            String type=parameters.contains(syntax)&&!outer.containsKey(syntax)?"":lexicalVariableType(owner,method,field,outer);
            bindings.put(field.getName(),type);bindings.put("this."+field.getName(),type);
        }
        for(VariableTree parameter:method.getParameters()){
            String syntax=variableType(parameter);
            bindings.put(parameter.getName(),parameters.contains(syntax)&&!generic.containsKey(syntax)?"":lexicalVariableType(owner,method,parameter,generic));
        }
        MethodLexicalIndex index;
        try{
            index=new MethodLexicalIndex(method,bindings,(variable,scope,lexical)->variable.getType()==null
                    ?invocations.inferredLocalType(owner,variable.getInitializer(),scope,generic,lexical)
                    :lexicalVariableType(owner,method,variable,generic),
                    syntax->invocations.resolveType(owner,syntax,generic),(record,position)->{
                        String type=invocations.resolveType(owner,record.getType().toString(),generic);
                        ObjectLayoutIndex.Layout layout=type==null?null:objectLayouts.allocation(owner.u,type);
                        return layout==null||position>=layout.components.size()?null:layout.components.get(position).type;
                    },parameters,generic.keySet());
        }catch(MethodLexicalIndex.Limit limit){
            lexicalLimits.put(method,limit);
            throw limit;
        }
        while(!lexicalIndexes.isEmpty()&&(lexicalIndexes.size()>=256||lexicalCacheBindings+index.retainedBindings()>1_000_000)){
            Iterator<MethodLexicalIndex> iter=lexicalIndexes.values().iterator();lexicalCacheBindings-=iter.next().retainedBindings();iter.remove();
        }
        lexicalIndexes.put(method,index);lexicalCacheBindings+=index.retainedBindings();return index;
    }
    private String lexicalVariableType(Type owner,MethodTree method,VariableTree variable,Map<String,String> typeVariables){
        String syntax=variableType(variable);
        if(!typeVariables.isEmpty()){
            String declared=declaredTypes.resolve(owner.u,syntax,typeVariables,0);
            if(declared!=null)return declared;
        }
        return receiverDeclaration(owner,method,syntax);
    }
    private String lexicalStandardType(Type owner,MethodTree method,MethodLexicalIndex lexical,String syntax){
        if(lexical.typeShadowed(syntax))return "<unresolved-local-type>";
        String member=memberTypes(owner,method).get(syntax);if(member!=null)return member;
        for(Tree child:owner.c.getMembers())if(child instanceof ClassTree&&((ClassTree)child).getSimpleName().equals(syntax))return "<unresolved-local-type>";
        return standardType(owner.u,syntax);
    }
    /** 직접 선언 또는 java.lang 표준 타입을 확인한다. 소스의 동명 타입을 우선한다. */
    private static String standardType(Unit unit,String name){
        String resolved=unit.resolve(name);
        if(resolved.equals(name)&&Arrays.asList("Runtime","ProcessBuilder").contains(name)&&!unit.known.contains(name))return "java.lang."+name;
        return resolved;
    }
    /** 실제 선언 및 업무 증거를 공통 메서드 호출 실행기에 연결한다. */
    private CallEffects.Outcome<DataOrigin> propagate(Type t,MethodTree m,Map<String,DataOrigin> supplied,CallInputFacts inputFacts,FlowState state,int depth,boolean summarizeEffects){
        return propagate(t,m,supplied,inputFacts,state,depth,summarizeEffects,Collections.emptyMap());
    }
    private CallEffects.Outcome<DataOrigin> propagate(Type t,MethodTree m,Map<String,DataOrigin> supplied,CallInputFacts inputFacts,FlowState state,int depth,boolean summarizeEffects,Map<String,String> bindings){
        return propagate(t,m,supplied,inputFacts,state,depth,summarizeEffects,bindings,bindings);
    }
    private CallEffects.Outcome<DataOrigin> propagate(Type t,MethodTree m,Map<String,DataOrigin> supplied,CallInputFacts inputFacts,FlowState state,int depth,boolean summarizeEffects,Map<String,String> bindings,Map<String,String> ownerBindings){
        return MethodInvocationEngine.execute(m,methodKey(t,m),methodShape(m),supplied,inputFacts,state,depth,summarizeEffects,
                settings.maxCallDepth,settings.maxPathsPerEntry,OriginValueAdapter.DOMAIN,new MethodInvocationEngine.Domain<DataOrigin>(){
            public Map<String,String> declaredTypes(){Map<String,String> types=JavaAnalysisSession.this.declaredTypes(t,m);if(!bindings.isEmpty()){
                for(VariableTree parameter:m.getParameters()){String type=invocations.resolveType(t,variableType(parameter),bindings);if(type!=null)types.put(parameter.getName(),type);}
                for(VariableTree field:t.fields){String type=invocations.resolveType(t,variableType(field),ownerBindings);if(type!=null){types.put(field.getName(),type);types.put("this."+field.getName(),type);}}
            }return types;}
            public Map<String,String> typeBindings(){return bindings;}
            public String receiverType(){Map<String,String> owner=new LinkedHashMap<>();for(TypeParameterTree p:t.c.getTypeParameters()){String value=ownerBindings.get(p.getName());if(value==null)return t.fq;owner.put(p.getName(),value);}return owner.isEmpty()?t.fq:t.fq+"<"+String.join(",",owner.values())+">";}
            public Map<String,String> receiverFields(){
                Map<String,String> fields=new LinkedHashMap<>();
                ObjectLayoutIndex.Layout layout=objectLayouts.layout(t,receiverType());
                if(layout!=null)for(Map.Entry<String,ObjectLayoutIndex.Slot> entry:layout.fields.entrySet()){
                    ObjectLayoutIndex.Slot slot=entry.getValue();
                    if(ObjectLayoutIndex.accessible(slot.owner,t,slot.declaration.getModifiers().getFlags()))fields.put(entry.getKey(),slot.type);
                }
                return fields;
            }
            public boolean closedStaticInitialization(){return objectLayouts.closedStaticInitialization(t);}
            public boolean tracksDomainEffects(){return supplied.values().stream().anyMatch(value->responseCarrier(state,value));}
            public void exited(FlowPath<DataOrigin> path){
                if(depth!=0||!state.boundaryReceivers.containsValue("servlet-response"))return;
                ServletResponseFlow response=servletEffect(path);
                if(path.completion.normalMethodExit())response=annotatedResponse(t,m,response);
                if(path.completion.normalMethodExit()||path.thrown()&&response.committed())
                    state.responseExits.add(response);
                else state.responseExitUnresolved=true;
            }
            public MethodExecutionEngine<DataOrigin> engine(){return executionEngine(t,m,state,depth);}
            public void limit(){limitFlow(state);}
            public void cycle(){state.row.add("DIAGNOSTICS","재귀·순환 호출의 반환 원천 미해결 / "+t.u.loc(m));}
            public void observe(MethodExecutionEngine.Evidence evidence){
                if(depth==0)state.entryExit=evidence;
                flowCoverage.observe(m,evidence);
            }
            public void unavailable(MethodExecutionEngine.Evidence reason){
                if(depth==0)state.entryExit=reason;
                flowCoverage.unavailable(m,reason);
            }
            public void returned(FlowPath<DataOrigin> path){
                if(state.closedCallWitnesses==null)publishCompletedReturn(t,m,path,state,depth);
            }
            public void reused(boolean writes){reusedCallSummaries++;if(writes)reusedWriteSummaries++;}
            public void differingReturns(){state.row.add("DIAGNOSTICS","분기별 반환 원천 또는 보호 상태 상이 / 단일 반환값 전파 중단 / "+t.u.loc(m));}
            public Collection<DataOrigin> children(DataOrigin value){
                List<DataOrigin> children=new ArrayList<>();
                if(value.heapFields()!=null)children.addAll(value.heapFields().values());
                if(value.entityBody!=null)children.add(value.entityBody);
                return children;
            }
        });
    }
    /** 탐색 한도는 모든 분기에 공유하고 중단 근거를 한 번 기록한다. */
    private static void limitFlow(FlowState state){if(!state.limited){state.row.add("DIAGNOSTICS","메서드간 데이터 흐름 탐색 상한 도달");state.limited=true;}}
    /** 업무 모델의 값·증거를 공통 실행기의 입력 경계에 연결한다. */
    private MethodExecutionEngine<DataOrigin> executionEngine(Type t,MethodTree m,FlowState state,int depth){
        PatternFlow<DataOrigin> patterns=patterns(t,state);
        return new MethodExecutionEngine<>(methodShape(m).control,new MethodExecutionEngine.Domain<DataOrigin>(){
            public StatementFlow<DataOrigin> statements(){return statementFlow(t,m,state,depth);}
            public boolean completeLoopProof(){return state.closedCallWitnesses!=null;}
            public boolean allow(int nesting,boolean valueSwitch){
                if(valueSwitch)return nesting<16&&++state.steps<=settings.maxPathsPerEntry;
                if(state.limited)return false;
                if(++state.steps>settings.maxPathsPerEntry||nesting>16){limitFlow(state);return false;}
                return true;
            }
            public void bind(FlowPath<DataOrigin> path){state.bind(path);}
            public void limit(){limitFlow(state);}
            public void diagnostic(Tree site,String message){state.row.add("DIAGNOSTICS",message+" / "+t.u.loc(site==null?m:site));}
            public String location(Tree site){return t.u.loc(site);}
            public String captureName(){return "<loop:"+state.steps+">";}
            public void prepare(StatementTree site,FlowPath<DataOrigin> path){if(depth!=0||!legacyDirectStatement(site))path.legacyDirect=false;}
            public List<ConditionPath<FlowPath<DataOrigin>>> conditions(ExpressionTree site,FlowPath<DataOrigin> path,int nesting,String label){return conditionPaths(t,m,path,site,state,depth,nesting,label);}
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> values(ExpressionTree site,FlowPath<DataOrigin> path,int nesting){return selectValue(t,m,site,path,state,depth,nesting);}
            public String switchResultType(SwitchExpressionTree site,FlowPath<DataOrigin> path){
                return switchDeclaredType(t,m,site,path);
            }
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> convertSwitchResult(ExpressionTree operand,String target,BranchValue<FlowPath<DataOrigin>,DataOrigin> value){
                return convertEvaluatedBranch(t,m,operand,null,target,value,state,depth);
            }
            public String switchSelectorType(ExpressionTree selector,FlowPath<DataOrigin> path){
                MethodLexicalIndex lexical=lexicalIndex(t,m);
                String type=invocations.expressionType(t,selector,path.receivers,path.typeBindings,lexical);
                if("String".equals(type)&&!isStandardString(t,type))return null;
                return scalarDeclaration(t,type);
            }
            public boolean knownPatternValue(DataOrigin value){return value!=null&&(value.localFields!=null||finalScalar(t,value.type));}
            public boolean allocatedPatternValue(DataOrigin value){return value!=null&&value.localFields!=null;}
            public Boolean matchPattern(ExpressionTree label,DataOrigin value,String exact,FlowPath<DataOrigin> path){return patterns.select(label,value,exact,path);}
            public Set<Object> nullPointer(){return exceptions.exceptionLineage(t,"java.lang.NullPointerException");}
            public Object assertionOwner(){return t;}
            public Set<Object> assertionError(){return exceptions.exceptionLineage(t,"java.lang.AssertionError");}
            public Set<Object> selfSuppressionError(){return exceptions.exceptionLineage(t,"java.lang.IllegalArgumentException");}
            public Boolean catches(CatchTree handler,FlowCompletion<DataOrigin> thrown){return exceptions.catches(t,handler.getParameter().getType(),thrown.exception);}
            public List<FlowPath<DataOrigin>> close(TryTree site,EvaluatedValue<DataOrigin> resource,FlowPath<DataOrigin> path){return closeResource(t,m,site,resource,path,state,depth);}
            public void resumed(TryTree site,FlowPath<DataOrigin> exit,FlowCompletion<DataOrigin> suspended,boolean empty){
                if(suspended.value==null||empty)return;
                DataOrigin saved=suspended.value,body=saved.entityBody==null?saved:saved.entityBody;
                if(!immutable(body.type)){
                    DataOrigin current=localObject(saved)&&!exit.values.failed()?exit.values.current(saved):null;
                    exit.completion=suspended.withValue(current);
                    if(current==null)diagnostic(site,"finally 이후 가변 반환 객체 원천 미해결");
                }
            }
            public boolean pure(ExpressionTree expression){return pureCondition(expression,0);}
            public Boolean fixed(ExpressionTree expression,FlowPath<DataOrigin> path){return pathCondition(m,expression,path);}
            public FlowPath<DataOrigin> restrict(FlowPath<DataOrigin> path,ExpressionTree expression,boolean truth,String label){return forkCondition(m,path,expression,truth,label);}
            public boolean stableFormula(ExpressionTree expression){return booleanFormula(expression,stableBooleanParameters(m),new HashSet<>(),0);}
            public void bindElement(VariableTree variable,DataOrigin collection,FlowPath<DataOrigin> path,Tree site){
                String name=variable.getName();DataOrigin element=collectionElement(t,variable,collection);String declared=variableType(variable);
                if(variable.getType()==null&&element!=null)declared=element.type;
                path.receivers.put(name,rawType(t.u,invocations.lexicalType(t,declared)));
                if(element!=null)path.values.put(name,element);else diagnostic(site,"컬렉션 요소 원천 또는 타입 미해결");
            }
        });
    }
    /** The common statement engine owns the leaf routing. This adapter only
     * supplies type/value transfer and emits evidence. */
    private StatementFlow<DataOrigin> statementFlow(Type t,MethodTree m,FlowState state,int depth){
        boolean booleanReturn=m.getReturnType()!=null&&m.getReturnType().toString().equals("boolean");
        return new StatementFlow<>(expressionFlow(t,m,state,depth),new StatementFlow.Domain<DataOrigin>(){
            public void bind(FlowPath<DataOrigin> path){state.bind(path);}
            public boolean trackingEffects(){return state.trackEffects;}
            public boolean commonUpdate(ExpressionTree site,FlowPath<DataOrigin> path){return new OriginDomain(t,m,path.values,path.receivers,state,depth).scalarUpdate(site);}
            public void declare(VariableTree site,ExpressionTree value){
                if(value instanceof NewArrayTree&&((NewArrayTree)value).getType()==null){String declared=pathType(t,variableType(site),state.currentPath);if(declared!=null&&declared.endsWith("[]"))state.arrayTypes.put((NewArrayTree)value,declared.substring(0,declared.length()-2));}
                if(value instanceof NewClassTree){String declared=declaredTypes.resolve(t.u,TypeEnvironment.substitute(variableType(site),state.currentPath==null?Collections.emptyMap():state.currentPath.typeBindings),memberTypes(t,m),0);if(localCollectionElement(declared)!=null)state.collectionTypes.put((NewClassTree)value,declared);}
            }
            public void store(StatementTree site,FlowPath<DataOrigin> path,DataOrigin value){store(site,path,value,null);}
            public void store(StatementTree site,FlowPath<DataOrigin> path,DataOrigin value,ValueFacts facts){applyValue(t,m,site,path,value,facts,state,depth);}
            public boolean conditionReturn(ExpressionTree value){return state.conditionTarget!=null&&booleanReturn&&value!=null&&!pureCondition(value,0);}
            public String location(Tree tree){return t.u.loc(tree);}
            public Boolean returnFlag(ExpressionTree value,FlowPath<DataOrigin> path){return booleanReturn&&pureCondition(value,0)?pathCondition(m,value,path):null;}
            public String conversionTarget(StatementFlow.Plan plan,FlowPath<DataOrigin> path){
                if(plan.kind==StatementFlow.Kind.RETURN)return m.getReturnType()==null?null:pathType(t,m.getReturnType().toString(),path);
                if(plan.kind==StatementFlow.Kind.DECLARE)return scalarDeclaration(t,localDeclarationType(t,m,(VariableTree)plan.site,path));
                return null;
            }
            public String conversionSource(ExpressionTree expression,FlowPath<DataOrigin> path){return new OriginDomain(t,m,path.values,path.receivers,state,depth).declaredScalarType(expression);}
            public ValueFacts returnFacts(ValueFacts facts){if(facts==null||m.getReturnType()==null)return ValueFacts.UNKNOWN;String type=m.getReturnType().toString();return ValueFacts.stored(pathType(t,type,state.currentPath),facts);}
            public DataOrigin returnValue(DataOrigin value){return value!=null&&value.entityBody!=null&&(m.getReturnType()==null||!entityCompatible(t.u,m.getReturnType().toString(),value))?null:value;}
            public ExceptionOutcome thrown(ExpressionTree value,FlowPath<DataOrigin> path,ReferenceValue reference){
                Set<Object> exact=exceptions.explicitException(t,value);
                if(exact!=null)return ExceptionOutcome.primary(exact);
                String declared=conversionSource(value,path);
                Set<Object> bound=declared==null?null:exceptions.exceptionLineage(t,declared);
                return bound==null?ExceptionOutcome.primary(null):ExceptionOutcome.bounded(bound,!ReferenceValue.knownNullness(reference));
            }
            public Set<Object> nullThrow(){return exceptions.exceptionLineage(t,"java.lang.NullPointerException");}
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> uncertainUnbox(StatementFlow.Plan plan,BranchValue<FlowPath<DataOrigin>,DataOrigin> evaluated,String target){
                state.bind(evaluated.path);
                return state.continueImplicitFault(new EvaluatedValue<>(evaluated.origin,ValueFacts.UNKNOWN.typed(target)),nullThrow(),settings.maxPathsPerEntry,"UNBOX "+t.u.loc(plan.site),()->limitFlow(state),plan.value);
            }
            public void unresolved(StatementTree site,StatementFlow.Unresolved reason){state.row.add("DIAGNOSTICS",(reason==StatementFlow.Unresolved.CONTROL_TARGET?"제어 이전 대상 미해결 / ":"미지원 제어 또는 변경으로 데이터 흐름 중단 / ")+t.u.loc(site));}
        });
    }
    static {KNOWN_TYPES.addAll(ExceptionTypeResolver.STANDARD_EXCEPTIONS.keySet());Collections.addAll(KNOWN_TYPES,"java.lang.AutoCloseable","java.io.Closeable");}
    private ExceptionTypeResolver exceptions;
    /** 첫 일치 처리기 및 자원 종료를 공통 엔진에 위임한다. 미확인 암묵 예외 및 종료 효과는 추측하지 않는다. */
    /** 실제 할당 타입의 close 선언과 수신자 상태를 일반 호출 효과 엔진에 연결한다. */
    private List<FlowPath<DataOrigin>> closeResource(Type caller,MethodTree method,TryTree site,EvaluatedValue<DataOrigin> resource,FlowPath<DataOrigin> path,FlowState state,int depth){
        state.bind(path);
        DataOrigin object=resource.origin==null?null:path.values.current(resource.origin);
        if(path.stopped())return Collections.singletonList(path);
        ObjectLayoutIndex.Layout layout=object==null||object.localFields==null||!path.values.owns(object.identity)?null:objectLayouts.allocation(object.scope,object.type);
        ObjectLayoutIndex.ResourceMethod resourceMethod=objectLayouts.resourceClose(layout);
        if(resourceMethod!=null){
            Type owner=resourceMethod.layout.owner;MethodTree close=resourceMethod.method;
            Map<String,DataOrigin> supplied=path.values.emptyScope();
            if(bindInvocationReceiver(owner,close,object,path.values,supplied)){
                CallInputFacts facts=CallInputFacts.capture(close.getParameters(),Collections.emptyList(),Collections.emptyList(),supplied.keySet(),Collections.emptySet());
                CallEffects.Outcome<DataOrigin> outcome=propagate(owner,close,supplied,facts,state,depth+1,true,resourceMethod.layout.typeBindings,resourceMethod.layout.typeBindings);
                List<FlowPath<DataOrigin>> exits=state.resumeResourceClose(OriginValueAdapter.EFFECTS,outcome,
                        settings.maxPathsPerEntry,"RESOURCE CLOSE "+caller.u.loc(site),()->limitFlow(state));
                if(exits!=null){
                    state.row.add("CALL_PATH",semanticMethodKey(caller,method)+" → "+semanticMethodKey(owner,close)+" / 자원 자동 종료 / "+caller.u.loc(site));
                    return exits;
                }
            }
        }
        return unknownResourceExit(caller,site,resource,path,state);
    }
    private List<FlowPath<DataOrigin>> unknownResourceExit(Type caller,TryTree site,EvaluatedValue<DataOrigin> resource,FlowPath<DataOrigin> path,FlowState state){
        state.bind(path);
        if(path.terminal())return Collections.singletonList(path);
        // Closing can mutate the acquired object even on exceptional completion.
        if(resource.origin!=null)invalidateObjects(path.values,Collections.singleton(resource.origin),state,caller.u.loc(site));
        state.row.add("DIAGNOSTICS","자원 close 효과 미확정; 정상/예외 종료 분리 / "+caller.u.loc(site));
        List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> branches=state.continueUnknownEffect(EvaluatedValue.unknown(),settings.maxPathsPerEntry,"UNKNOWN RESOURCE CLOSE "+caller.u.loc(site),()->limitFlow(state));
        if(branches==null||branches.isEmpty())return Collections.singletonList(path);
        List<FlowPath<DataOrigin>> exits=new ArrayList<>();for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:branches)exits.add(branch.path);return exits;
    }
    /** Value-switch selection uses the shared domain; the graph owns yield and case routing. */
    private Boolean pathCondition(MethodTree m,ExpressionTree e,FlowPath<DataOrigin> path){
        return PathValueSemantics.condition(e,path,stableBooleanParameters(m));
    }
    /** 승인된 직접 배열 및 표준 컬렉션만 요소 타입을 분리한다. raw·wildcard·사용자 동명 타입은 추측하지 않는다. */
    private static String collectionElementType(String type){
        if(type==null)return null;if(type.endsWith("[]"))return type.substring(0,type.length()-2);
        int generic=type.indexOf('<');if(generic<=0||!Arrays.asList("java.util.List","java.util.Set","java.util.Collection","java.lang.Iterable").contains(type.substring(0,generic)))return null;
        List<String> args=typeArguments(type);return args!=null&&args.size()==1?args.get(0):null;
    }
    /** Only concrete List<E> and Map<String,E> created locally with known standard implementations. */
    private static String localCollectionElement(String type){
        return CollectionExecution.elementType(type);
    }
    private static String flowElementType(String type){String element=collectionElementType(type);return element!=null?element:localCollectionElement(type);}
    private static boolean localCollection(DataOrigin value){return value!=null&&value.localFields!=null&&value.path.equals("LOCAL_COLLECTION")&&localCollectionElement(value.type)!=null;}
    private DataOrigin collectionElement(Type owner,VariableTree variable,DataOrigin collection){
        if(collection==null||collection.scope==null||collection.localFields!=null||collection.entityBody!=null||collection.httpRequest!=null)return null;
        String element=collectionElementType(collection.type);if(element==null)return null;
        String declared=variable.getType()==null?element:declaredTypes.resolve(owner.u,variableType(variable),Collections.emptyMap(),0);
        if(declared==null||!compatible(declared,element))return null;
        boolean structured=collection.structured&&!immutable(element)&&scopedTypes(collection.scope,element).size()==1;
        if(!immutable(element)&&!structured&&collectionElementType(element)==null)return null;
        return new DataOrigin(collection.path+"[]",element,collection.state,collection.privacy,collection.policy,structured||collection.structured&&collectionElementType(element)!=null,null,null,collection.scope,collection.identity);
    }
    /** Domain transfer adapter. Recursive expression decisions belong to ExpressionFlow. */
    private ExpressionFlow<FlowPath<DataOrigin>,DataOrigin> expressionFlow(Type t,MethodTree m,FlowState state,int depth){
        InvocationFlow<DataOrigin> calls=invocationFlow(t,m,state,depth);
        PatternFlow<DataOrigin> patterns=patterns(t,state);
        return new ExpressionFlow<>(new ExpressionFlow.Domain<FlowPath<DataOrigin>,DataOrigin>(){
            public void bind(FlowPath<DataOrigin> path){state.bind(path);}
            public boolean feasible(FlowPath<DataOrigin> path){return path.feasible();}
            public boolean terminal(FlowPath<DataOrigin> path){return path.terminal();}
            public boolean limited(){return state.limited;}
            public boolean allow(int nesting,boolean condition){return (condition?nesting<=16:nesting<16)&&++state.steps<=settings.maxPathsPerEntry;}
            public FlowPath<DataOrigin> stop(FlowPath<DataOrigin> path,String label,boolean budget){if(budget)limitFlow(state);FlowPath<DataOrigin> stopped=label==null?path:path.fork(label);stopped.abort();return stopped;}
            public FlowPath<DataOrigin> fork(FlowPath<DataOrigin> path,String label){return path.fork(label);}
            public FlowPath<DataOrigin> unresolvedComparison(FlowPath<DataOrigin> path,ExpressionTree expression,String label){
                state.row.add("DIAGNOSTICS","비교 피연산자 의미 미확정 / "+t.u.loc(expression));return stop(path,label+" COMPARISON UNRESOLVED",false);
            }
            public String location(Tree tree){return t.u.loc(tree);}
            public List<ConditionPath<FlowPath<DataOrigin>>> pure(ExpressionTree e,FlowPath<DataOrigin> path,String label){
                if(!pureCondition(e,0))return null;
                java.util.function.Predicate<String> boxed=name->path.locals.contains(name)
                        &&"java.lang.Boolean".equals(scalarDeclaration(t,path.receivers.get(name)));
                BooleanSemantics.FlagRef flag=BooleanSemantics.flagRef(e);
                if(flag!=null&&boxed.test(flag.name))
                    return state.boxedCondition(path,flag,exceptions.exceptionLineage(t,"java.lang.NullPointerException"),
                            settings.maxPathsPerEntry,label,()->limitFlow(state));
                if(BooleanSemantics.readsBoxedBoolean(e,boxed,0))return null;
                Boolean fixed=pathCondition(m,e,path);List<ConditionPath<FlowPath<DataOrigin>>> out=new ArrayList<>();
                for(boolean truth:new boolean[]{true,false})if(fixed==null||fixed==truth){FlowPath<DataOrigin> branch=forkCondition(m,path,e,truth,label+(truth?" TRUE":" FALSE"));if(branch.feasible())out.add(new ConditionPath<>(branch,truth));}
                return out;
            }
            public Boolean booleanConstant(ExpressionTree e){return BooleanSemantics.booleanConstant(e);}
            public boolean effectFreeCondition(ExpressionTree e){return pureCondition(e,0);}
            public boolean evaluatedBoolean(ExpressionTree e,FlowPath<DataOrigin> path){
                java.util.function.Function<String,String> local=n->path.locals.contains(n)?path.receivers.get(n):null;
                return BooleanSemantics.expression(e,local,site->invocations.expressionType(t,site,path.receivers,lexicalIndex(t,m)::typeShadowed),0);
            }
            public List<ConditionPath<FlowPath<DataOrigin>>> conditionLeaf(ExpressionTree e,FlowPath<DataOrigin> path,int nesting,String label){return evaluateConditionLeaf(t,m,path,e,state,depth,nesting,label,patterns);}
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> switchValue(ExpressionTree expression,FlowPath<DataOrigin> path,int nesting){return state.execution.switchValue((SwitchExpressionTree)expression,path,nesting);}
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> convertSwitchCondition(SwitchExpressionTree expression,BranchValue<FlowPath<DataOrigin>,DataOrigin> selected){
                String type=switchDeclaredType(t,m,expression,selected.path);
                if("boolean".equals(type))return Collections.singletonList(selected);
                if("java.lang.Boolean".equals(type))return convertEvaluatedBranch(t,m,expression,type,"boolean",selected,state,depth);
                return Collections.singletonList(new BranchValue<>(selected.path,null));
            }
            public ExpressionTree wrappedBody(ExpressionTree expression,FlowPath<DataOrigin> path){return entityBody(t.u,expression,path.receivers);}
            public DataOrigin wrap(ExpressionTree expression,FlowPath<DataOrigin> path,DataOrigin origin){
                if(origin!=null&&(immutable(origin.type)||origin.type.equals("byte[]")||origin.heapFields()!=null)){record(state,t,expression,origin,"ResponseEntity 본문 구성 후보",depth);return state.entity(origin,entityStatus(t.u,expression,path.receivers));}return null;
            }
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> invocation(MethodInvocationTree call,FlowPath<DataOrigin> path,int nesting){
                List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> selected=calls.direct(call,path,nesting);
                return selected==null?calls.evaluate(call,path,nesting):selected;
            }
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> atom(ExpressionTree expression,FlowPath<DataOrigin> path,int nesting){return calls.evaluate(expression,path,nesting);}
            public String conditionalType(ConditionalExpressionTree site,FlowPath<DataOrigin> path){
                String type=conditionalDeclaredType(t,m,site,path.receivers);
                return RuntimeTypeRelations.primitive(type)?type:null;
            }
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> convertConditionalArm(ExpressionTree arm,String type,BranchValue<FlowPath<DataOrigin>,DataOrigin> selected){
                return convertEvaluatedBranch(t,m,arm,null,type,selected,state,depth);
            }
            public void enterConditional(FlowPath<DataOrigin> input,FlowPath<DataOrigin> branch,ExpressionTree condition,boolean truth){PatternScope.retainPatterns(input,branch,PatternScope.patternScope(condition,truth,0));}
            public void leaveConditional(FlowPath<DataOrigin> input,FlowPath<DataOrigin> branch){for(String name:new HashSet<>(branch.patternBindings.keySet()))if(!input.patternBindings.containsKey(name))PatternScope.restorePattern(input,branch,name);}
        });
    }
    private List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> selectValue(Type t,MethodTree m,ExpressionTree expression,FlowPath<DataOrigin> path,FlowState state,int depth,int nesting){
        return expressionFlow(t,m,state,depth).value(expression,path,nesting);
    }

    private Set<String> stableBooleanParameters(MethodTree method){return methodShape(method).stableFlags;}
    private Set<String> usedBranchFlags(MethodTree method){return methodShape(method).branchFlags;}
    /** 분기에서 확인한 기본형 값은 현재 메서드의 변경 불가능한 변수에만 연결한다. */
    private FlowPath<DataOrigin> forkCondition(MethodTree m,FlowPath<DataOrigin> path,ExpressionTree condition,boolean truth,String label){
        FlowPath<DataOrigin> next=path.fork(label);
        PathValueSemantics.restrict(next,condition,truth,stableBooleanParameters(m));
        return next;
    }
    private Boolean conditionValue(MethodTree m,ExpressionTree e,Map<String,Boolean> known,BooleanPathDomain domain){
        return BooleanSemantics.conditionValue(e,stableBooleanParameters(m),known,domain);
    }
    /** Common invocation flow receives the declaration facts, not a business analyzer. */
    private InvocationFlow<DataOrigin> invocationFlow(Type t,MethodTree m,FlowState state,int depth){
        return new InvocationFlow<>(new InvocationFlow.Domain<DataOrigin>(){
            public Set<String> primitiveFlags(){Set<String> names=new HashSet<>();for(VariableTree p:m.getParameters())if(variableType(p).equals("boolean"))names.add(p.getName());return names;}
            public Set<String> stableFlags(){return stableBooleanParameters(m);}
            public Map<ConditionalExpressionTree,ExpressionTree> selections(){return state.selectedArguments;}
            public String location(Tree site){return t.u.loc(site);}
            public boolean limited(){return state.limited;}
            public boolean spend(){return ++state.steps<=settings.maxPathsPerEntry;}
            public void limit(){limitFlow(state);}
            public void bind(FlowPath<DataOrigin> path){state.bind(path);}
            public ExpressionTree wrappedBody(ExpressionTree expression,FlowPath<DataOrigin> path){return entityBody(t.u,expression,path.receivers);}
            public boolean supportedConstruction(NewClassTree creation){return localClass(t.u,invocations.lexicalType(t,creation.getIdentifier().toString()))!=null;}
            public BitSet branchArguments(MethodInvocationTree call,FlowPath<DataOrigin> path){
                BitSet result=new BitSet();Target target=invocations.target(t,call,path.receivers);
                if(target!=null&&target.method.getBody()!=null){Set<String> flags=usedBranchFlags(target.method);List<? extends VariableTree> parameters=target.method.getParameters();
                    for(int i=0;i<Math.min(call.getArguments().size(),parameters.size());i++)if(flags.contains(parameters.get(i).getName()))result.set(i);
                }
                return result;
            }
            public DataOrigin evaluateAtomic(ExpressionTree e,FlowPath<DataOrigin> path){
                return evaluatePacket(e,path).origin;
            }
            public EvaluatedValue<DataOrigin> evaluatePacket(ExpressionTree e,FlowPath<DataOrigin> path){
                return new ValueEvaluator<>(new OriginDomain(t,m,path.values,path.receivers,state,depth)).evaluatePacket(e);
            }
            public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> evaluateBranches(ExpressionTree e,FlowPath<DataOrigin> path){
                OriginDomain adapter=new OriginDomain(t,m,path.values,path.receivers,state,depth);
                adapter.branching=true;
                return new ValueEvaluator<>(adapter).evaluateBranches(e,path);
            }
        });
    }
    /** 선언·대입·반환의 공통 반영 규칙. 각 분기의 보호 상태 및 응답 계약을 그대로 유지한다. */
    private String scalarDeclaration(Type owner,String name){return invocations.scalarDeclaration(owner,name);}
    private String conditionalDeclaredType(Type owner,MethodTree method,ConditionalExpressionTree site,Map<String,String> receivers){
        MethodLexicalIndex lexical=lexicalIndex(owner,method);
        Map<String,String> generic=invocations.declarationVariables(owner,method);
        Map<String,String> declaration=generic.isEmpty()?receivers:lexical.declarationTypesAt(site,receivers);
        return scalarDeclaration(owner,invocations.expressionType(owner,site,declaration,generic,lexical));
    }
    private String switchDeclaredType(Type owner,MethodTree method,SwitchExpressionTree site,FlowPath<DataOrigin> path){
        MethodLexicalIndex lexical=lexicalIndex(owner,method);
        Map<String,String> variables=invocations.declarationVariables(owner,method);
        Map<String,String> receivers=path.receivers;
        String type=invocations.switchResultType(owner,method,methodShape(method),site,receivers,variables,lexical);
        return scalarDeclaration(owner,InvocationResolver.substitute(type,invocations.runtimeArguments(owner,method,receivers,path.typeBindings)));
    }
    private String pathType(Type owner,String syntax,FlowPath<DataOrigin> path){return scalarDeclaration(owner,TypeEnvironment.substitute(syntax,path==null?Collections.emptyMap():path.typeBindings));}
    private String receiverDeclaration(Type owner,MethodTree method,String syntax){
        String concrete=declaredTypes.resolve(owner.u,syntax,memberTypes(owner,method),0);
        if(concrete!=null&&concrete.contains("<")&&(CollectionExecution.elementType(concrete)!=null
                ||!scopedTypes(owner.u,TypeEnvironment.raw(concrete)).isEmpty()))return concrete;
        return rawType(owner.u,declaredType(owner,method,syntax));
    }
    private String localDeclarationType(Type owner,MethodTree method,VariableTree declaration,FlowPath<DataOrigin> path){
        return invocations.localDeclarationType(owner,method,declaration,path,declaration.getType()==null?lexicalIndex(owner,method):null);
    }
    private void applyValue(Type t,MethodTree m,StatementTree stmt,FlowPath<DataOrigin> path,DataOrigin origin,ValueFacts facts,FlowState state,int depth){
        if(path.stopped())return;
        if(!(stmt instanceof VariableTree))throw new IllegalArgumentException("declaration required");
        VariableTree declaration=(VariableTree)stmt;String name=declaration.getName();String declared=localDeclarationType(t,m,declaration,path);
        ExpressionTree initializer=declaration.getInitializer();
        String type=declared.indexOf('<')>=0?receiverDeclaration(t,m,declared):scalarDeclaration(t,declared);
        PathValueSemantics.declareLocal(path,name,type);
        bindLocalValue(t,m,path,name,declared,stmt,initializer,new EvaluatedValue<>(origin,facts==null?ValueFacts.UNKNOWN:facts),state,depth);
    }
    /** Single local binding transfer for declarations and every assignment
     * expression. It consumes a completed evaluation packet, not a second AST
     * evaluation. Framework/provenance compatibility is a domain policy. */
    private DataOrigin bindLocalValue(Type t,MethodTree m,FlowPath<DataOrigin> path,String name,String declared,Tree site,
            ExpressionTree expression,EvaluatedValue<DataOrigin> packet,FlowState state,int depth){
        DataOrigin value=packet.origin;Map<String,DataOrigin> values=path.values;
        if(!path.locals.contains(name)||declared==null){invalidateObjects(values,value==null?Collections.emptySet():Collections.singleton(value),state,t.u.loc(site));state.unknownEffect();path.abort();return null;}
        String type=scalarDeclaration(t,declared);
        value=PathValueSemantics.storeLocal(path,name,type,packet,
                origin->retainedLocalOrigin(t,m,declared,type,site,origin,values,state));
        if(value!=null&&value.localFields==null)recordAssignment(state,t,site,expression,path,value,name,depth);
        return value;
    }

    /** 프레임워크 래퍼와 호환되지 않는 원천만 걸러내며 지역 슬롯 저장은 공통 엔진이 맡는다. */
    private DataOrigin retainedLocalOrigin(Type t,MethodTree m,String declared,String type,Tree site,DataOrigin value,
            Map<String,DataOrigin> values,FlowState state){
        if(value.httpRequest!=null&&!"java.net.http.HttpRequest".equals(type))return null;
        if(value.localFields!=null){
            boolean collection=localCollection(value)&&compatible(value.type,Objects.toString(declaredTypes.resolve(t.u,declared,memberTypes(t,m),0),""));
            if(!collection&&!allocationUpcast(t,type,value)&&!recordObjectUpcast(t,type,value)&&!(compatible(type,value.type)&&sameDeclaration(t.u,type,value))){
                invalidateObjects(values,Collections.singleton(value),state,t.u.loc(site));
                return null;
            }
        }
        if(value.entityBody!=null&&!(entityCompatible(t.u,declared,value)||site instanceof AssignmentTree&&"org.springframework.http.ResponseEntity".equals(type))){
            if(localObject(value))invalidateObjects(values,Collections.singleton(value),state,t.u.loc(site));
            return null;
        }
        return value;
    }
    /** finally 및 명시적 throw를 거친 실제 정상 반환 경로만 응답 데이터에 연결한다. */
    private void publishCompletedReturn(Type t,MethodTree m,FlowPath<DataOrigin> path,FlowState state,int depth){
        ReturnTree at=path.completion.returnSite;state.bind(path);if(path.stopped())return;
        DataOrigin value=path.values.current(path.completion.value);
        if(depth==0&&state.row.apiBoundary!=null&&at!=null&&at.getExpression()!=null){
            if(path.completion.facts.reference==ReferenceValue.NULL&&!path.uncertainReachability&&!path.condition.isEmpty()){
                // 경로에서 증명한 null 반환은 입력 원천을 되살리지 않고 별도 값으로 표시한다.
                String location=t.u.loc(at),id=StableId.of("FLOW",state.row.get("ENTRY_ID"),location,"NULL_RETURN",path.condition);
                if(state.emitted.add(id))state.row.recordJavaFlow(new FlowFact(id,"null","API 반환 후보","null","UNKNOWN",path.condition,location,0));
            }
            ServletResponseFlow.Delivery delivery=returnDelivery(t,m,state,path,at,value);
            Presence presence=returnPresence(t,m,state,path,at,value);
            if(delivery==ServletResponseFlow.Delivery.FORBIDDEN||presence==Presence.ABSENT){
                state.bodyAbsent=true;
                state.row.responseData.literal(at);
                responseRuleCoverage.literal(state.row,at);
                return;
            }
            if(delivery==ServletResponseFlow.Delivery.UNKNOWN||presence==Presence.UNKNOWN){
                state.bodyUnknown=true;
                state.row.responseData.unresolved(at);
                responseRuleCoverage.unresolved(state.row,at);
                if(delivery==ServletResponseFlow.Delivery.UNKNOWN)
                    state.row.add("DIAGNOSTICS","최종 응답 상태 또는 ResponseEntity 본문 원천 미해결 / "+t.u.loc(at));
                if(delivery==ServletResponseFlow.Delivery.UNKNOWN||value==null)return;
            }
            state.bodyAllowed=true;
        }
        if(state.entityPresence.containsKey(value))return;
        if(depth==0&&!path.uncertainReachability)responseRoot(t,m,at,path.completion.facts,value,state.row);
        if(value!=null&&value.entityBody!=null){DataOrigin body=value.entityBody;record(state,t,at,body,depth==0?"ResponseEntity 본문 반환 후보":"ResponseEntity 메서드 본문 반환 후보",depth);if(depth==0)publishReturn(state,t,m,at,body,true);}
        else if(value!=null){
            if(depth==0&&path.legacyDirect&&state.legacyOrigins.contains(value)&&at.getExpression() instanceof IdentifierTree)recordDirect(state,t,at,path,value,"반환식 (실제 응답 직렬화 미확인)");
            else record(state,t,at,value,depth>0?"메서드 반환":"API 반환 후보",depth);
            if(depth==0)publishReturn(state,t,m,at,value,false);
        }
        if(value==null&&depth==0&&state.row.responseData!=null){
            boolean returnsNull=path.completion.facts.reference==ReferenceValue.NULL&&!path.uncertainReachability;
            ExpressionTree returned=PathValueSemantics.unwrap(at.getExpression());
            IntegralRange integer=path.completion.facts.integer;
            boolean knownNumber=integer!=null&&integer.lower==integer.upper||path.completion.facts.floating!=null;
            if(knownNumber&&!path.uncertainReachability&&state.row.apiBoundary!=null&&state.row.apiBoundary.responseBody==ApiBoundary.Body.SCALAR
                    &&(returned instanceof IdentifierTree||returned instanceof LiteralTree)){
                String name=returned instanceof IdentifierTree?((IdentifierTree)returned).getName():"$";
                String declared=returned instanceof IdentifierTree?lexicalIndex(t,m).atOr(at,Collections.emptyMap()).get(name):literalArgumentType(returned);
                if(declared!=null){
                    String description=returned instanceof LiteralTree?state.row.get("PURPOSE"):"";
                    List<PrivacyClassifier.Match> matches=PrivacyClassifier.classify(name,name,declared,description,apiContext(t,m,state.row),settings);
                    if(matches.stream().anyMatch(match->match.kind.equals("CREDIT"))){
                        publishReturn(state,t,m,at,new DataOrigin(name,declared,Protection.ORIGINAL,matches,null,false,null,null,t.u),false);
                        return;
                    }
                }
            }
            if(returnsNull||!path.uncertainReachability&&returned instanceof LiteralTree){
                responseRuleCoverage.literal(state.row,at);state.row.responseData.literal(at);
            }else{
                responseRuleCoverage.unresolved(state.row,at);state.row.responseData.unresolved(at);
            }
        }
        if(value==null&&depth==0&&m.getReturnType()!=null&&rawType(t.u,m.getReturnType().toString()).equals("org.springframework.http.ResponseEntity"))state.row.add("DIAGNOSTICS","ResponseEntity 본문 원천 미해결 / "+t.u.loc(at));
    }
    /** 실제 반환 근거를 루트 전송 경로에 연결한다. 반환값이나 예시값은 저장하지 않는다. */
    private void responseRoot(Type owner,MethodTree method,ReturnTree site,ValueFacts facts,DataOrigin value,SemanticEntry row){
        if(row.apiBoundary==null)return;
        ApiBoundary.Body form=row.apiBoundary.responseBody;
        if(form!=ApiBoundary.Body.SCALAR&&form!=ApiBoundary.Body.ARRAY)return;
        String key=form==ApiBoundary.Body.ARRAY?"[]":"$";
        Unit unit=owner.u;
        String type=method.getReturnType()==null?null:declaredTypes.resolve(unit,method.getReturnType().toString(),memberTypes(owner,method),0);
        ExpressionTree returned=PathValueSemantics.unwrap(site.getExpression());
        if(type!=null&&TypeEnvironment.raw(type).equals("org.springframework.http.ResponseEntity")){
            List<String> arguments=typeArguments(type);
            if(arguments==null||arguments.size()!=1)return;
            type=arguments.get(0);
            if(value!=null)value=value.entityBody;
            returned=PathValueSemantics.unwrap(entityBody(unit,returned,lexicalIndex(owner,method).atOr(site,Collections.emptyMap())));
        }
        if(type==null||facts.reference==ReferenceValue.NULL)return;
        String source=returned instanceof IdentifierTree?((IdentifierTree)returned).getName():"";
        IntegralRange integer=facts.integer;
        boolean constant=returned instanceof LiteralTree&&((LiteralTree)returned).getValue()!=null||returned instanceof NewArrayTree
                ||!source.isEmpty()&&(integer!=null&&integer.lower==integer.upper||facts.floating!=null);
        if(value!=null&&!value.retainsClassification())value=null;
        if(value==null&&!constant)return;
        if(value!=null&&!bodyCompatible(type,value.type)&&!(form==ApiBoundary.Body.ARRAY&&apiBody(value.type,null)==form))return;
        List<PrivacyClassifier.Match> matches=new ArrayList<>();
        if(value!=null)matches.addAll(value.privacy);
        matches.addAll(PrivacyClassifier.classify(key,source,type,row.get("PURPOSE"),apiContext(owner,method,row),settings));
        if(matches.stream().anyMatch(match->match.kind.equals("CREDIT")))responseField(owner,method,site,row,key,type,matches);
    }
    private void responseField(Type owner,MethodTree method,Tree site,SemanticEntry row,String key,String type,List<PrivacyClassifier.Match> matches){
        WireShape shape=parameterShape(owner.u,type,"body");
        String evidence=owner.u.loc(site);
        FieldFact existing=null;
        for(FieldFact field:row.fieldFacts)if(field.direction.equals("RES")&&field.location.equals("body")&&field.path.equals(key)&&field.sourceName.equals(key)){
            existing=field;break;
        }
        if(existing!=null){
            Map<String,PrivacyClassifier.Match> unique=new LinkedHashMap<>();
            for(PrivacyClassifier.Match match:existing.privacy)unique.put(match.kind+"/"+match.rule+"/"+match.status,match);
            int before=unique.size();
            for(PrivacyClassifier.Match match:matches)unique.putIfAbsent(match.kind+"/"+match.rule+"/"+match.status,match);
            if(unique.size()==before)return;
            row.fieldFacts.remove(existing);
            matches=new ArrayList<>(unique.values());
        }else{
            row.add("RESPONSE","응답 본문의 전송 경로 "+key+" / "+evidence);
        }
        FieldFact fact=new FieldFact(row,"RES","body",key,key,type,shape,"U","","",evidence,
                "응답 본문의 전송 경로 "+key,Collections.emptyList(),matches,scope(owner,method),shape,null,"",false);
        row.fieldFacts.add(fact);
        classify(row,fact,key);
    }
    /** Condition routing belongs to the shared expression executor. */
    private List<ConditionPath<FlowPath<DataOrigin>>> conditionPaths(Type t,MethodTree m,FlowPath<DataOrigin> path,ExpressionTree e,FlowState state,int depth,int nesting,String label){
        return expressionFlow(t,m,state,depth).conditions(e,path,nesting,label);
    }
    private List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> convertEvaluatedBranch(Type owner,MethodTree method,
            ExpressionTree expression,String sourceType,String type,BranchValue<FlowPath<DataOrigin>,DataOrigin> selected,FlowState state,int depth){
        state.bind(selected.path);
        OriginDomain adapter=new OriginDomain(owner,method,selected.path.values,selected.path.receivers,state,depth);
        adapter.branching=true;
        return new ValueEvaluator<>(adapter).convertEvaluatedBranch(expression,sourceType,type,selected);
    }
    /** 호출 효과와 공통 패턴 실행에 현재 분석 상태를 연결한다. */
    private List<ConditionPath<FlowPath<DataOrigin>>> evaluateConditionLeaf(Type t,MethodTree m,FlowPath<DataOrigin> path,
            ExpressionTree e,FlowState state,int depth,int nesting,String label,PatternFlow<DataOrigin> patterns){
        String guard=null;
        if(e instanceof MethodInvocationTree){
            MethodInvocationTree call=(MethodInvocationTree)e;
            guard=patterns.stringGuard(call,path);
            if(guard==null)return ConditionCallEngine.evaluate(call,path,state,label,
                    input->selectValue(t,m,e,input,state,depth,nesting+1),
                    value->convertEvaluatedBranch(t,m,e,value.path.evaluatedConditionType,"boolean",value,state,depth),
                    message->state.row.add("DIAGNOSTICS",message+" / "+t.u.loc(e)));
        }
        return patterns.condition(e,path,guard);
    }

    /** 공통 패턴 실행에 선언 타입, Heap 표현 및 보고서 위치를 공급한다. */
    private PatternFlow<DataOrigin> patterns(Type owner,FlowState state){
        return new PatternFlow<>(new PatternFlow.Domain<DataOrigin>(){
            public String lexicalType(String syntax){return invocations.lexicalType(owner,syntax);}
            public String scalarType(String type){return scalarDeclaration(owner,type);}
            public String staticType(ExpressionTree expression,FlowPath<DataOrigin> path){return staticArgumentType(owner,expression,path.receivers);}
            public String valueType(DataOrigin value){return value.type;}
            public boolean compatible(String target,String source){return JavaAnalysisSession.compatible(target,source);}
            public boolean compatibleValue(String target,DataOrigin value){return compatible(target,value.type)&&sameDeclaration(owner.u,target,value);}
            public boolean standardString(String type){return isStandardString(owner,type);}
            public boolean finalScalar(String type){return JavaAnalysisSession.this.finalScalar(owner,type);}
            public ObjectLayoutIndex.Layout recordLayout(DataOrigin value){return value.localFields==null?null:objectLayouts.allocation(value.scope,value.type);}
            public ObjectLayoutIndex.Layout recordLayout(String type){return type==null?null:objectLayouts.allocation(owner.u,type);}
            public boolean mayMatchRecord(String source,String type){
                return source!=null&&type!=null&&runtimeTypes.assignable(owner.u,source,owner.u,type)==RuntimeTypeRelations.Relation.YES;
            }
            public Object identity(DataOrigin value){return value.identity;}
            public boolean directAccessor(DataOrigin value,ObjectLayoutIndex.Slot slot){return slot.key.equals(localGetter(owner,value,slot.name));}
            public Set<Object> nullPointer(){return exceptions.exceptionLineage(owner,"java.lang.NullPointerException");}
            public String location(Tree site){return owner.u.loc(site);}
            public void diagnostic(Tree site,String message){state.row.add("DIAGNOSTICS",message+" / "+location(site));}
        });
    }
    /** 배열 별칭의 선언 타입을 바꿔도 할당 타입과 identity는 유지한다. */
    private boolean allocationUpcast(Type caller,String declared,DataOrigin value){
        return value!=null&&value.localFields!=null&&(value.arrayLength>=0||localClass(value.scope,value.type)!=null)
                &&runtimeTypes.assignable(caller.u,declared,value.scope,value.type)==RuntimeTypeRelations.Relation.YES;
    }
    private boolean recordObjectUpcast(Type caller,String declared,DataOrigin value){
        if(value==null||value.localFields==null||!("java.lang.Object".equals(declared)||"Object".equals(declared)&&"Object".equals(invocations.lexicalType(caller,"Object"))&&scopedTypes(caller.u,"Object").isEmpty()))return false;
        Type owner=localClass(value.scope,value.type);return owner!=null&&owner.c.getKind()==Tree.Kind.RECORD;
    }
    private boolean isStandardString(Type t,String type){return "java.lang.String".equals(type)||"String".equals(type)&&"String".equals(invocations.lexicalType(t,"String"))&&scopedTypes(t.u,"String").isEmpty();}
    private boolean finalScalar(Type t,String type){return isStandardString(t,type)||type!=null&&(type.matches("java[.]lang[.](?:Integer|Long|Boolean|Byte|Short|Character|Float|Double)")||type.matches("Integer|Long|Boolean|Byte|Short|Character|Float|Double")&&type.equals(invocations.lexicalType(t,type))&&scopedTypes(t.u,type).isEmpty());}
    /** 지역 객체 또는 이를 본문으로 가진 응답 래퍼의 별칭을 함께 취급한다. */
    private static boolean localObject(DataOrigin o){return o!=null&&o.localObject();}
    /** 미지원 표현식에 대입·증감·호출이 있으면 해당 원천을 보수적으로 무효화한다. */
    private static void invalidateExpression(ExpressionTree expression,Map<String,DataOrigin> values,FlowState state){
        state.invalidateExpression(expression,values,o->immutable(o.type),JavaAnalysisSession::localObject,
                JavaAnalysisSession::relatedOrigin);
    }
    /** Per-evaluation semantic adapter. The common value engine owns every
     * operand evaluation and the evaluation budget; this domain only interprets
     * already evaluated values and emits evidence. */
    private final class OriginDomain implements ValueEvaluator.Domain<DataOrigin,StandardReceiver.Factory> {
        final Type t;final MethodTree m;Map<String,DataOrigin> values;Map<String,String> receivers;final FlowState state;final int depth;
        boolean branching;
        List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> branches;
        OriginDomain(Type t,MethodTree m,Map<String,DataOrigin> values,Map<String,String> receivers,FlowState state,int depth){this.t=t;this.m=m;this.values=values;this.receivers=receivers;this.state=state;this.depth=depth;}
        public boolean begin(int nesting){if(state.limited||nesting>24||++state.steps>settings.maxPathsPerEntry){limitFlow(state);values.clear();return false;}return true;}
        public boolean limited(){return state.limited;}
        public long unresolvedEffectEpoch(){return state.unresolvedEffects;}
        public RuntimeReceiverGuard.Snapshot captureReceiver(ExpressionTree receiver){return RuntimeReceiverGuard.capture(state.currentPath,receiver);}
        public ArgumentBinding captureArgument(ExpressionTree argument){return ArgumentBinding.capture(state.currentPath,argument);}
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> splitBooleanArgument(ExpressionTree argument,EvaluatedValue<DataOrigin> packet){
            FlowPath<DataOrigin> path=state.currentPath;
            if(!branching||path==null||BooleanSemantics.flagRef(argument)!=null||!BooleanSemantics.pureCondition(argument,0))
                return Collections.emptyList();
            List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> exits=new ArrayList<>(2);
            // 평가가 끝난 순수 조건의 제약만 반영하고 후속 인자는 분기별로 평가한다.
            for(boolean truth:new boolean[]{true,false}){
                FlowPath<DataOrigin> selected=path.fork("ARG "+t.u.loc(argument)+(truth?" TRUE":" FALSE"));
                PathValueSemantics.restrict(selected,argument,truth,path.stableInputs);
                if(selected.guardUnproven)return Collections.emptyList();
                if(selected.feasible())exits.add(new BranchValue<>(selected,packet.origin,BooleanSemantics.result(truth)));
            }
            if(exits.size()>settings.maxPathsPerEntry-state.steps){
                limitFlow(state);path.abort();
                return Collections.singletonList(new BranchValue<>(path,null,ValueFacts.UNKNOWN));
            }
            state.steps+=exits.size();
            return exits;
        }
        public FaultConstraint captureConstraint(FaultConstraint constraint){
            FlowPath<DataOrigin> path=state.currentPath;
            if(constraint==null||path==null)return constraint;
            ExpressionTree operand=constraint.operand();
            DataOrigin receiver=null;ObjectLayoutIndex.Slot slot=null;
            // Only side-effect-free addresses whose packet was actually read by
            // this adapter may contribute a heap refinement. Never replay an operand.
            if(operand instanceof IdentifierTree){
                String name=((IdentifierTree)operand).getName();
                if(path.locals.contains(name))return constraint.capture(path);
                slot=implicitSlot(name);receiver=path.values.get("this");
            }else if(operand instanceof MemberSelectTree){
                MemberSelectTree member=(MemberSelectTree)operand;ExpressionTree base=PathValueSemantics.unwrap(member.getExpression());
                if(base instanceof IdentifierTree&&(path.locals.contains(base.toString())||"super".equals(base.toString()))){
                    receiver=path.values.get("super".equals(base.toString())?"this":base.toString());slot=declaredInstanceField(member);
                }
            }else if(operand instanceof ArrayAccessTree){
                ArrayAccessTree access=(ArrayAccessTree)operand;ExpressionTree base=PathValueSemantics.unwrap(access.getExpression());
                Integer index=IntegralRange.intConstant(access.getIndex());
                if(base instanceof IdentifierTree&&path.locals.contains(base.toString())&&index!=null){
                    DataOrigin array=path.values.get(base.toString());
                    if(array!=null&&array.arrayLength>=0&&index>=0&&index<array.arrayLength&&array.type.endsWith("[]"))
                        return constraint.captureSlot(path,array.identity,Integer.toString(index),scalarDeclaration(t,array.type.substring(0,array.type.length()-2)));
                }
            }
            if(receiver!=null&&receiver.heapFields()!=null&&slot!=null&&objectSlot(receiver,slot.key)!=null)
                return constraint.captureSlot(path,receiver.identity,slot.key,scalarDeclaration(slot.owner,slot.type));
            return constraint.capture(path);
        }
        public boolean terminated(){return state.currentPath!=null&&state.currentPath.terminal();}
        public DataOrigin read(String name){
            if("super".equals(name)&&values.containsKey("this"))return values.get("this");
            if(state.currentPath!=null&&!state.currentPath.locals.contains(name)){ObjectLayoutIndex.Slot slot=implicitSlot(name);if(slot!=null)return implicitPacket(slot).origin;}
            return values.get(name);
        }
        private ObjectLayoutIndex.Slot implicitSlot(String name){
            if(state.currentPath==null||state.currentPath.locals.contains(name)||m.getModifiers().getFlags().contains(Modifier.STATIC))return null;
            ObjectLayoutIndex.Layout layout=objectLayouts.layout(t,receivers.get("this"));
            ObjectLayoutIndex.Slot slot=layout==null?null:layout.slot(name);
            return slot!=null&&ObjectLayoutIndex.accessible(slot.owner,t,slot.declaration.getModifiers().getFlags())?slot:null;
        }
        private EvaluatedValue<DataOrigin> implicitPacket(ObjectLayoutIndex.Slot slot){
            DataOrigin object=values.get("this");if(object==null||state.currentPath==null)return EvaluatedValue.unknown();
            object=state.currentPath.values.current(object);if(object==null)return EvaluatedValue.unknown();
            if(object.heapFields()!=null)return state.currentPath.values.slotPacket(object.identity,slot.key);
            return new EvaluatedValue<>(externalDeclaredField(object,slot),ValueFacts.UNKNOWN);
        }
        public EvaluatedValue<DataOrigin> identifierPacket(IdentifierTree site){
            ObjectLayoutIndex.Slot slot=implicitSlot(site.getName());if(slot!=null)return implicitPacket(slot);
            if(state.currentPath!=null&&!state.currentPath.locals.contains(site.getName())){
                ValueFacts constant=invocations.fieldConstants.of(t).get(site.getName());
                if(constant!=null)return new EvaluatedValue<>(null,constant);
                if(state.closedCallWitnesses!=null&&t.fields.stream().anyMatch(f->f.getName().equals(site.getName())))state.markIncomplete();
            }
            return ValueEvaluator.Domain.super.identifierPacket(site);
        }
        public ValueFacts staticField(MemberSelectTree site){
            Type owner=invocations.constantOwner(t,site.getExpression(),receivers,site.getIdentifier());
            return owner==null?null:invocations.fieldConstants.of(owner).get(site.getIdentifier());
        }
        public DataOrigin literal(LiteralTree site){return null;} // no personal-data origin for a literal
        public ReferenceValue.Nullness arrayNullness(ExpressionTree receiver,DataOrigin array){
            if(array!=null&&array.arrayLength>=0)return ReferenceValue.Nullness.NON_NULL;
            return state.currentPath==null?null:PathValueSemantics.nullness(receiver,state.currentPath);
        }
        public Integer arrayLength(DataOrigin array){return array!=null&&array.arrayLength>=0?array.arrayLength:null;}
        public Integer integerFact(ExpressionTree site,DataOrigin value){ValueFacts facts=facts(site,value);IntegralRange n=facts.integer;return n!=null&&n.lower==n.upper?(int)n.lower:null;}
        public ValueFacts facts(ExpressionTree site,DataOrigin value){
            if(site instanceof IdentifierTree){String name=((IdentifierTree)site).getName();ObjectLayoutIndex.Slot slot=implicitSlot(name);if(slot!=null)return implicitPacket(slot).facts;if("super".equals(name)&&value!=null)return new ValueFacts(false,null,ReferenceValue.NON_NULL,null);}
            return PathValueSemantics.captureFacts(site,state.currentPath,stableBooleanParameters(m),state.selectedArguments);
        }
        public DataOrigin signedLiteral(UnaryTree site,DataOrigin value){return null;}
        public void runtimeFault(ExpressionTree site,ValueEvaluator.RuntimeFault fault){
            if(state.currentPath==null){state.unknownEffect();return;}
            state.currentPath.completion=FlowCompletion.thrown(exceptions.exceptionLineage(t,fault.exceptionType));
        }
        public EvaluatedValue<DataOrigin> arrayAccessPacket(ArrayAccessTree access,DataOrigin array,Integer slot){
            if(state.currentPath!=null)array=state.currentPath.values.current(array);
            if(array!=null&&array.arrayLength>=0&&slot!=null&&slot>=0&&slot<array.arrayLength){
                if(state.currentPath!=null&&state.currentPath.values.owns(array.identity))return state.currentPath.values.slotPacket(array.identity,Integer.toString(slot));
                return new EvaluatedValue<>(array.localFields.get(Integer.toString(slot)),ValueFacts.UNKNOWN);
            }
            state.row.add("DIAGNOSTICS","배열 슬롯 원천 미해결 / "+t.u.loc(access));state.unknownEffect();return EvaluatedValue.unknown();
        }
        public RuntimeTypeRelations.Relation arrayStorePacket(AssignmentTree site,DataOrigin array,EvaluatedValue<DataOrigin> packet){
            DataOrigin value=packet.origin;
            if(array==null||array.arrayLength<0){String declared=assignmentType(site.getVariable());return RuntimeTypeRelations.primitive(declared)?RuntimeTypeRelations.Relation.YES:RuntimeTypeRelations.Relation.UNKNOWN;}
            String element=array.type.substring(0,array.type.length()-2);
            if(RuntimeTypeRelations.primitive(element))return RuntimeTypeRelations.Relation.YES;
            ValueFacts fact=packet.facts;
            if(fact.reference==ReferenceValue.NULL)return RuntimeTypeRelations.Relation.YES;
            String boxed=fact.box!=null?fact.box.type:RuntimeTypeRelations.boxedLiteral(site.getExpression());
            String actual=boxed!=null?boxed:fact.reference==ReferenceValue.STRING?"java.lang.String":value==null?null:value.type;
            Unit actualScope=value==null||value.scope==null?t.u:value.scope;
            boolean exactAllocation=value!=null&&value.localFields!=null&&!localCollection(value);
            RuntimeTypeRelations.Relation relation=runtimeTypes.runtimeAssignable(array.scope,element,actualScope,actual);
            if(relation==RuntimeTypeRelations.Relation.NO&&boxed==null&&!exactAllocation&&!(fact.reference!=null&&fact.reference.nullness==Nullness.NON_NULL&&actual!=null&&(fact.reference==ReferenceValue.STRING||finalScalar(t,actual))))return RuntimeTypeRelations.Relation.UNKNOWN;
            return relation;
        }
        public EvaluatedValue<DataOrigin> arrayAssignPacket(AssignmentTree site,DataOrigin array,Integer slot,EvaluatedValue<DataOrigin> packet,RuntimeTypeRelations.Relation relation){
            if(state.currentPath!=null)array=state.currentPath.values.current(array);
            if(array==null||array.arrayLength<0||slot==null||slot<0||slot>=array.arrayLength){
                if(array!=null)invalidateObjects(values,Collections.singleton(array),state,t.u.loc(site));
                else state.unknownEffect();
                state.markIncomplete();state.row.add("DIAGNOSTICS","배열 슬롯 대입 미해결 / "+t.u.loc(site));return EvaluatedValue.unknown();
            }
            String element=array.type.substring(0,array.type.length()-2);
            EvaluatedValue<DataOrigin> stored=SlotExecution.replace(state,values,array,Integer.toString(slot),scalarDeclaration(t,element),
                    packet,origin->relation==RuntimeTypeRelations.Relation.YES||compatible(element,origin.type)&&sameDeclaration(t.u,element,origin));
            if(stored==null){invalidateObjects(values,Collections.singleton(array),state,t.u.loc(site));state.markIncomplete();return EvaluatedValue.unknown();}
            return stored;
        }
        public ValueEvaluator.ArrayPlan arrayPlan(NewArrayTree array,List<Integer> dimensions){
            String element=array.getType()==null?state.arrayTypes.get(array):pathType(t,array.getType().toString(),state.currentPath);
            if(element==null||(!immutable(element)&&localClass(t.u,element)==null&&!element.endsWith("[]")&&!runtimeTypes.known(t.u,element)))return null;
            List<? extends ExpressionTree> initializers=array.getInitializers();
            ValueEvaluator.ArrayPlan plan=initializers!=null?(initializers.size()<=256?new ValueEvaluator.ArrayPlan(element,initializers.size()):null):ValueEvaluator.ArrayPlan.rectangular(element,dimensions);
            if(plan==null)state.row.add("DIAGNOSTICS","배열 크기 또는 초기화 미해결 / "+t.u.loc(array));
            return plan;
        }
        public void prepareArrayElement(ValueEvaluator.ArrayPlan plan,ExpressionTree initializer){if(initializer instanceof NewArrayTree&&((NewArrayTree)initializer).getType()==null&&plan.element.endsWith("[]"))state.arrayTypes.put((NewArrayTree)initializer,plan.element.substring(0,plan.element.length()-2));}
        public boolean compatibleElement(ValueEvaluator.ArrayPlan plan,DataOrigin value){return runtimeTypes.assignable(t.u,plan.element,value.scope==null?t.u:value.scope,value.type)==RuntimeTypeRelations.Relation.YES||compatible(plan.element,value.type)&&sameDeclaration(t.u,plan.element,value);}
        public EvaluatedValue<DataOrigin> arrayPacket(NewArrayTree site,ValueEvaluator.ArrayPlan plan,Map<String,EvaluatedValue<DataOrigin>> packets){
            return plan.allocate(packets,site.getInitializers()==null,(element,length,slots,defaults)->allocateArray(t,element,length,slots,defaults,state));
        }
        public EvaluatedValue<DataOrigin> memberPacket(MemberSelectTree member,DataOrigin object){
            String name=member.getIdentifier();
            if(object!=null&&object.arrayLength>=0&&"length".equals(name))return new EvaluatedValue<>(null,IntegralSemantics.result(object.arrayLength));
            if(object!=null&&object.heapFields()!=null&&state.currentPath!=null){
                object=state.currentPath.values.current(object);
                if(object==null)return EvaluatedValue.unknown();
                ObjectLayoutIndex.Slot declared=declaredInstanceField(member);
                if(declared!=null&&state.currentPath.values.owns(object.identity)&&objectSlot(object,declared.key)!=null){
                    EvaluatedValue<DataOrigin> result=state.currentPath.values.slotPacket(object.identity,declared.key);
                    if(result.origin!=null)record(state,t,member,result.origin,object.externalObject()?"DTO 선언 필드 직접 참조":"DTO 공개 필드 직접 참조",depth);return result;
                }
                return EvaluatedValue.unknown();
            }
            if(object!=null&&state.currentPath!=null)object=state.currentPath.values.current(object);
            ObjectLayoutIndex.Slot declared=declaredInstanceField(member);
            DataOrigin field=object==null?null:declared!=null?externalDeclaredField(object,declared):requestField(object,name,true);
            if(field!=null)record(state,t,member,field,"DTO 선언 필드 직접 참조",depth);return new EvaluatedValue<>(field,ValueFacts.UNKNOWN);
        }
        public ExpressionTree selected(ConditionalExpressionTree choice){ExpressionTree selected=state.selectedArguments.get(choice);if(selected!=null)return selected;Boolean fixed=pureCondition(choice.getCondition(),0)?(state.currentPath!=null&&state.currentPath.values==values?pathCondition(m,choice.getCondition(),state.currentPath):conditionValue(m,choice.getCondition(),state.booleans,state.domain)):null;return fixed==null?null:fixed?choice.getTrueExpression():choice.getFalseExpression();}
        /** 공통 엔진이 한 번 평가한 본문 값과 원천을 함께 전달한다. */
        private ValueEvaluator.Protocol<DataOrigin> entityProtocol(ExpressionTree site,ExpressionTree argument,Integer code){
            return new ValueEvaluator.Protocol<>(Collections.singletonList(argument),args->{
                EvaluatedValue<DataOrigin> packet=args.get(0);
                if(packet.facts.reference==ReferenceValue.NULL){
                    if(site instanceof MethodInvocationTree&&optionalFactory(t.u,(MethodInvocationTree)site,receivers)!=null)return null;
                    return state.envelope(Presence.ABSENT,code);
                }
                DataOrigin body=packet.origin;
                if(body!=null&&(immutable(body.type)||body.type.equals("byte[]")||body.heapFields()!=null)){
                    record(state,t,site,body,"ResponseEntity 본문 구성 후보",depth);
                    return state.entity(body,code);
                }
                if(packet.facts.reference==ReferenceValue.NON_NULL||packet.facts.integer!=null||packet.facts.flag!=null
                        ||packet.facts.floating!=null||argument instanceof NewClassTree||argument instanceof NewArrayTree)
                    return state.envelope(Presence.PRESENT,code);
                return null;
            });
        }

        public ValueEvaluator.Protocol<DataOrigin> protocol(ExpressionTree e){
            ExpressionTree entity=entityBody(t.u,e,receivers);
            if(entity!=null)return entityProtocol(e,entity,entityStatus(t.u,e,receivers));
            if(e instanceof NewClassTree&&((NewClassTree)e).getClassBody()==null&&((NewClassTree)e).getArguments().size()==1){
                Integer code=entityStatus(t.u,e,receivers);
                if(code!=null)return new ValueEvaluator.Protocol<>(Collections.emptyList(),args->state.envelope(Presence.ABSENT,code));
            }
            if(!(e instanceof MethodInvocationTree))return null;
            MethodInvocationTree call=(MethodInvocationTree)e;
            if(call.getMethodSelect() instanceof MemberSelectTree){
                MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();
                if(select.getIdentifier().contentEquals("build")&&call.getArguments().isEmpty()
                        &&select.getExpression() instanceof MethodInvocationTree){
                    MethodInvocationTree factory=(MethodInvocationTree)select.getExpression();
                    Integer code=entityStatus(t.u,factory,receivers);
                    if(code!=null&&factory.getMethodSelect() instanceof MemberSelectTree
                            &&entityTypeReceiver(t.u,((MemberSelectTree)factory.getMethodSelect()).getExpression(),receivers)
                            &&(factory.getArguments().isEmpty()||safeEntityStatus(t.u,factory.getArguments().get(0),receivers)))
                        return new ValueEvaluator.Protocol<>(Collections.emptyList(),args->state.envelope(Presence.ABSENT,code));
                }
                if(select.getIdentifier().contentEquals("of")&&entityTypeReceiver(t.u,select.getExpression(),receivers)){
                    MethodInvocationTree optional=optionalFactory(t.u,call,receivers);
                    if(optional!=null&&optional.getArguments().isEmpty())
                        return new ValueEvaluator.Protocol<>(Collections.emptyList(),args->state.envelope(Presence.ABSENT,404));
                }
            }
            HttpChain fluent=httpChain(t.u,call,receivers);
            if(fluent!=null)return httpProtocol(fluent,call,true);
            HttpChain requestShape=jdkRequest(t.u,receivers,call);
            if(requestShape!=null)return httpProtocol(requestShape,call,false);
            String handler=jdkHandler(t.u,receivers,call);
            if(handler!=null){
                ExpressionTree request=PathValueSemantics.unwrap(call.getArguments().get(0));
                DataOrigin origin=request instanceof IdentifierTree?values.get(((IdentifierTree)request).getName()):null;
                if(origin!=null&&origin.httpRequest!=null){
                    DataOrigin receiver=httpReceiver(call);
                    return new ValueEvaluator.Protocol<>(Collections.singletonList(request),args->{
                        DataOrigin built=args.get(0).origin;
                        return completeHttp(call,"java.net.http.HttpClient",handler,built==null?null:built.httpRequest,
                                true,receiver,ValueEvaluator.origins(args));
                    });
                }
            }
            return null;
        }
        private ValueEvaluator.Protocol<DataOrigin> httpProtocol(HttpChain chain,MethodInvocationTree call,boolean send){
            DataOrigin receiver=send?httpReceiver(chain.components.isEmpty()?call:chain.components.get(0)):null;
            List<ExpressionTree> sites=chain.body==null?Collections.singletonList(chain.address):Arrays.asList(chain.address,chain.body);
            return new ValueEvaluator.Protocol<>(sites,args->{DataOrigin url=args.get(0).origin,body=chain.body==null?null:args.get(1).origin;
                String address=httpAddress(t,m,chain.address,receivers);
                if(chain.type.equals("java.net.http.HttpClient")&&body!=null&&!body.type.matches("String|java[.]lang[.]String"))body=null;
                HttpRequestFact request=new HttpRequestFact(chain.verb,schemeLabel(address),safeAddress(address),url,body,chain.body!=null);
                if(!send)return new DataOrigin(request);
                return completeHttp(call,chain.type,chain.response,request,false,receiver,ValueEvaluator.origins(args));});
        }
        private DataOrigin httpReceiver(MethodInvocationTree start){
            return values.get(((MemberSelectTree)start.getMethodSelect()).getExpression().toString());
        }
        /** 전송 규칙은 평가된 요청을 읽고, 변경과 종료는 공통 호출 경로에 반영한다. */
        private DataOrigin completeHttp(MethodInvocationTree call,String type,String handler,HttpRequestFact request,
                boolean aliased,DataOrigin receiver,List<DataOrigin> operands){
            if(request!=null){
                sinkRuleCoverage.evaluate(call,state.row,SinkFlowAnalyzer.httpCoverage(request));
                SinkFlowAnalyzer.http(settings,sinkSite(state,t,m,call),type,handler,request,depth,aliased);
            }
            long epoch=state.unresolvedEffects,incomplete=state.incompleteEpoch;
            Set<DataOrigin> escaped=Collections.newSetFromMap(new IdentityHashMap<DataOrigin,Boolean>());
            if(receiver!=null&&!immutable(receiver.type))escaped.add(receiver);
            for(DataOrigin origin:operands)if(origin!=null&&!immutable(origin.type)&&origin.httpRequest==null)escaped.add(origin);
            invalidateObjects(values,escaped,state,t.u.loc(call));
            EvaluatedValue<DataOrigin> result=unknownCallExit(call,EvaluatedValue.unknown());
            observeExecution(call,epoch,incomplete,null,false);
            return result.origin;
        }
        public boolean supportsBinary(BinaryTree site){return site.getKind()==Tree.Kind.PLUS&&(stringLiteralOperand(site.getLeftOperand())||stringLiteralOperand(site.getRightOperand()));}
        private boolean stringLiteralOperand(ExpressionTree e){return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof String;}
        public DataOrigin binary(BinaryTree site,DataOrigin left,DataOrigin right){DataOrigin source=stringLiteralOperand(site.getLeftOperand())?right:left;if(source==null||!immutable(source.type))return null;DataOrigin result=source.transformed("String",source.state);record(state,t,site,result,"문자열 결합 (리터럴 비출력)",depth);return result;}
        private String localType(String name){
            if(state.currentPath!=null&&state.currentPath.locals.contains(name))return receivers.get(name);
            if("super".equals(name)&&values.get("this")!=null){ObjectLayoutIndex.Layout layout=objectLayouts.layout(t,receivers.get("this"));ObjectLayoutIndex.Layout parent=layout==null?null:layout.parent;return parent==null?null:parent.concrete;}
            ObjectLayoutIndex.Slot slot=implicitSlot(name);
            if(slot!=null)return slot.type;
            return FieldConstants.type(invocations.fieldConstants.of(t).get(name));
        }
        public String localScalarType(String name){return localType(name);}
        public String heapScalarType(ExpressionTree target){
            if(target instanceof MethodInvocationTree){
                MethodInvocationTree call=(MethodInvocationTree)target;
                ObjectLayoutIndex.Slot accessor=invocations.recordAccessor(t,call,receivers);
                if(accessor!=null)return scalarDeclaration(accessor.owner,accessor.type);
                Target resolved=contextualTarget(t,m,call,receivers,state.currentPath,null);
                return resolved==null||resolved.method.getReturnType()==null?null:scalarDeclaration(resolved.type,invocations.returnType(resolved));
            }
            if(target instanceof ConditionalExpressionTree)return conditionalDeclaredType(t,m,(ConditionalExpressionTree)target,receivers);
            return scalarDeclaration(t,invocations.expressionType(t,target,receivers,lexicalIndex(t,m)::typeShadowed));
        }
        public ValueEvaluator.InvocationPlan prepareInvocation(MethodInvocationTree site){
            ObjectLayoutIndex.Slot accessor=invocations.recordAccessor(t,site,receivers);
            if(accessor!=null)return new ValueEvaluator.InvocationPlan(accessor,Collections.emptyList(),true);
            Map<String,String> bindings=state.currentPath==null?Collections.emptyMap():state.currentPath.typeBindings;
            CollectionExecution.Operation collection=invocations.collectionOperation(t,site,receivers,bindings,lexicalIndex(t,m));
            if(collection!=null)return new ValueEvaluator.InvocationPlan(collection,null,null);
            Target target=contextualTarget(t,m,site,receivers,state.currentPath,null);
            if(target==null)return new ValueEvaluator.InvocationPlan(null,null,null);
            InvocationApplicability.Binding binding=target.binding;
            List<String> types=null;
            if(binding!=null){
                types=new ArrayList<>();for(String type:binding.operandTypes)types.add(scalarDeclaration(target.type,type));
            }
            return new ValueEvaluator.InvocationPlan(target,types,!target.method.getModifiers().getFlags().contains(Modifier.STATIC));
        }
        public String declaredScalarType(ExpressionTree site){
            site=PathValueSemantics.unwrap(site);if(site==null)return null;
            if(site instanceof SwitchExpressionTree&&state.currentPath!=null)
                return switchDeclaredType(t,m,(SwitchExpressionTree)site,state.currentPath);
            if(site instanceof LiteralTree)return ValueFacts.syntax(site,null).primitiveType;
            if(site instanceof TypeCastTree)return pathType(t,((TypeCastTree)site).getType().toString(),state.currentPath);
            if(site instanceof IdentifierTree)return scalarDeclaration(t,localType(site.toString()));
            if(site instanceof MethodInvocationTree||site instanceof MemberSelectTree||site instanceof ArrayAccessTree||site instanceof ConditionalExpressionTree)return heapScalarType(site);
            return numericType(site);
        }
        public boolean scalarUpdate(ExpressionTree site){return NumericSemantics.scalarUpdate(site,n->scalarDeclaration(t,localType(n)),this::heapScalarType);}
        public DataOrigin integralStorage(ExpressionTree site,String type,DataOrigin value){return value==null?null:value.transformed(type,Protection.UNKNOWN);}
        public boolean arrayScalarWrite(ExpressionTree site,DataOrigin array,Integer index,EvaluatedValue<DataOrigin> packet){
            if(state.currentPath!=null)array=state.currentPath.values.current(array);
            if(array==null||array.arrayLength<0||index==null||index<0||index>=array.arrayLength)return false;
            String element=array.type.substring(0,array.type.length()-2);
            if(!NumericSemantics.scalar(element))return false;
            if(SlotExecution.replace(state,values,array,Integer.toString(index),scalarDeclaration(t,element),packet,
                    origin->compatible(element,origin.type))==null){
                invalidateObjects(values,Collections.singleton(array),state,t.u.loc(site));return false;
            }
            return true;
        }
        public boolean writeScalar(ExpressionTree site,String name,EvaluatedValue<DataOrigin> value){
            FlowPath<DataOrigin> path=state.currentPath;
            String type=localType(name);
            if(path==null||!NumericSemantics.scalar(type))return false;
            ObjectLayoutIndex.Slot slot=implicitSlot(name);if(slot!=null)return writeField(slot,values.get("this"),value,site);
            PathValueSemantics.storeLocal(path,name,type,value,origin->origin);
            return true;
        }
        public boolean instanceCall(MethodInvocationTree site,ExpressionTree receiver){
            if(receiver instanceof IdentifierTree&&localType(receiver.toString())==null)return false;
            Target resolved=contextualTarget(t,m,site,receivers,state.currentPath,null);
            return resolved!=null&&!resolved.method.getModifiers().getFlags().contains(Modifier.STATIC);
        }
        public boolean instanceMember(MemberSelectTree site){
            ExpressionTree receiver=PathValueSemantics.unwrap(site.getExpression());
            if(declaredInstanceField(site)!=null)return true;
            String type=invocations.expressionType(t,receiver,receivers,lexicalIndex(t,m)::typeShadowed);
            return type!=null&&type.endsWith("[]")&&"length".equals(site.getIdentifier());
        }
        private ObjectLayoutIndex.Slot declaredInstanceField(MemberSelectTree site){
            return invocations.instanceField(t,site,receivers,lexicalIndex(t,m)::typeShadowed);
        }
        public boolean fieldAssignmentSupported(MemberSelectTree site){
            ObjectLayoutIndex.Slot slot=declaredInstanceField(site);
            if(slot!=null&&(!slot.declaration.getModifiers().getFlags().contains(Modifier.FINAL)||initializing(slot)&&"this".equals(site.getExpression().toString())))return true;
            if(state.currentPath!=null)state.currentPath.abort();return false;
        }
        public boolean fieldWrite(MemberSelectTree site,DataOrigin receiver,EvaluatedValue<DataOrigin> value){
            DataOrigin live=state.currentPath==null?receiver:state.currentPath.values.current(receiver);
            return writeField(declaredInstanceField(site),live,value,site);
        }
        private boolean initializing(ObjectLayoutIndex.Slot slot){return slot.owner==t&&m.getReturnType()==null&&!m.isCompactConstructor()&&("<init>".equals(m.getName())||"<instance-init>".equals(m.getName()));}
        private boolean writeField(ObjectLayoutIndex.Slot slot,DataOrigin live,EvaluatedValue<DataOrigin> value,Tree site){
            DataOrigin self=values.get("this");
            boolean own=slot!=null&&initializing(slot)&&self!=null&&live!=null&&self.identity==live.identity;
            if(slot==null||!own&&slot.declaration.getModifiers().getFlags().contains(Modifier.FINAL)){
                if(state.currentPath!=null)state.currentPath.abort();return false;
            }
            if(live!=null&&live.heapFields()!=null&&objectSlot(live,slot.key)!=null
                    &&writeObjectSlot(live,slot.key,value.origin,value.facts,values,state,t,site,depth,own))return true;
            // 정상 경로의 대입 지점은 확인됐다. 슬롯 저장만 미확정으로 남긴다.
            if(live!=null)invalidateObjects(values,Collections.singleton(live),state,t.u.loc(site));
            SlotExecution.unknownFieldWrite(state,slot);
            return state.currentPath!=null&&!state.currentPath.terminal();
        }
        public ValueFacts pureBoolean(ExpressionTree site){
            if(!pureCondition(site,0))return null;
            Boolean flag=state.currentPath==null?null:pathCondition(m,site,state.currentPath);
            return flag==null?null:new ValueFacts(false,null,ReferenceValue.NON_NULL,flag);
        }
        public boolean booleanExpression(ExpressionTree site){return BooleanSemantics.expression(site,n->ScalarConversion.numericPrimitive(scalarDeclaration(t,localType(n))),e->ScalarConversion.numericPrimitive(heapScalarType(e)),0);}
        public DataOrigin booleanResult(ExpressionTree site,DataOrigin left,DataOrigin right){
            if(left!=null&&right!=null&&!left.equals(right)){state.markIncomplete();state.unknownEffect();return null;}
            DataOrigin source=left==null?right:left;
            return source==null?null:source.transformed("boolean",Protection.UNKNOWN);
        }
        public String integralType(ExpressionTree site){return IntegralSemantics.expressionType(site,this::localType,this::heapScalarType,0); }
        public String numericType(ExpressionTree site){return NumericSemantics.type(site,n->scalarDeclaration(t,localType(n)),this::heapScalarType,0); }
        public RuntimeTypeRelations.Relation referenceCast(TypeCastTree site,EvaluatedValue<DataOrigin> value){
            String target=pathType(t,site.getType().toString(),state.currentPath);
            if(target==null||RuntimeTypeRelations.primitive(target)||!runtimeTypes.known(t.u,target))return RuntimeTypeRelations.Relation.UNKNOWN;
            if(value.facts.reference==ReferenceValue.NULL)return RuntimeTypeRelations.Relation.YES;
            String source=declaredScalarType(site.getExpression());
            if(source!=null&&!RuntimeTypeRelations.primitive(source)&&runtimeTypes.assignable(t.u,target,t.u,source)==RuntimeTypeRelations.Relation.YES)return RuntimeTypeRelations.Relation.YES;
            String actual=value.facts.box!=null?value.facts.box.type:value.facts.reference==null?null:value.facts.reference.exactType;
            Unit scope=t.u;
            // Heap 할당 타입은 선언 별칭의 타입과 달라도 실제 클래스의 증거이다.
            if(actual==null&&value.origin!=null&&value.origin.localFields!=null&&!localCollection(value.origin)){
                actual=value.origin.type;scope=value.origin.scope==null?t.u:value.origin.scope;
            }
            if(actual!=null)return runtimeTypes.runtimeAssignable(t.u,target,scope,actual);
            // 외부/다형 수신자의 선언 타입만으로 실패를 확정하지 않는다.
            return RuntimeTypeRelations.Relation.UNKNOWN;
        }
        public boolean referenceCastSupported(TypeCastTree site){
            String target=pathType(t,site.getType().toString(),state.currentPath);
            return target!=null&&!RuntimeTypeRelations.primitive(target)&&runtimeTypes.known(t.u,target);
        }
        public Boolean referenceEquality(DataOrigin left,DataOrigin right){
            return state.currentPath==null?null:state.currentPath.values.referenceEquality(left,right);
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> referenceComparison(BinaryTree site,FaultConstraint reference){
            return branching&&state.currentPath!=null?state.compareNull(reference,site.getKind()==Tree.Kind.EQUAL_TO,
                    settings.maxPathsPerEntry,"REFERENCE "+t.u.loc(site),()->limitFlow(state)):null;
        }
        public DataOrigin integralCast(TypeCastTree site,DataOrigin value){DataOrigin origin=integralResult(site,site.getType().toString(),value,null);return origin==null?null:origin.transformed(site.getType().toString(),Protection.UNKNOWN);}
        public DataOrigin integralResult(ExpressionTree site,String type,DataOrigin left,DataOrigin right){
            if(left==null&&right==null)return null;
            DataOrigin source=left==null?right:left;
            if(left!=null&&right!=null&&!left.equals(right)){state.markIncomplete();state.unknownEffect();return null;}
            if(!immutable(source.type)){state.markIncomplete();state.unknownEffect();return null;}
            return source.transformed(type,Protection.UNKNOWN);
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> implicitFault(ExpressionTree site,ValueEvaluator.RuntimeFault reason,EvaluatedValue<DataOrigin> normal){
            if(!branching||state.currentPath==null)return null;
            return implicitFault(site,reason,normal,reason==ValueEvaluator.RuntimeFault.NULL_RECEIVER?FaultConstraint.reference(site):null);
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> implicitFault(ExpressionTree site,ValueEvaluator.RuntimeFault reason,EvaluatedValue<DataOrigin> normal,FaultConstraint constraint){
            if(!branching||state.currentPath==null)return null;
            if(constraint==null&&reason==ValueEvaluator.RuntimeFault.NULL_RECEIVER)constraint=FaultConstraint.reference(site);
            List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> result=state.continueConstrainedFault(normal,exceptions.exceptionLineage(t,reason.exceptionType),settings.maxPathsPerEntry,"IMPLICIT "+t.u.loc(site),()->limitFlow(state),constraint);
            if(result!=null&&result.stream().anyMatch(exit->exit.path.guardUnproven))state.row.add("DIAGNOSTICS","암묵 예외 분기 조건 상관관계 미확정 / "+t.u.loc(site));
            return result;
        }
        public void uncertainArithmetic(ExpressionTree site){state.markIncomplete();state.unknownEffect();state.row.add("DIAGNOSTICS","정수 나눗셈 예외 경로 미확정 / "+t.u.loc(site));}
        public DataOrigin assign(AssignmentTree a,DataOrigin value){return assign(a,new EvaluatedValue<>(value,facts(a.getExpression(),value)));}
        public DataOrigin assign(AssignmentTree a,EvaluatedValue<DataOrigin> packet){
            ExpressionTree target=PathValueSemantics.unwrap(a.getVariable());FlowPath<DataOrigin> path=state.currentPath;
            if(!(target instanceof IdentifierTree)||path==null){invalidateExpression(a,values,state);return null;}
            String name=((IdentifierTree)target).getName();
            ObjectLayoutIndex.Slot slot=implicitSlot(name);if(slot!=null)return writeField(slot,values.get("this"),packet,a)?packet.origin:null;
            return bindLocalValue(t,m,path,name,receivers.get(name),a,a.getExpression(),packet,state,depth);
        }
        public ValueEvaluator.InvocationPlan prepareConstruction(NewClassTree creation){
            ResolvedConstruction construction=resolveConstruction(t,m,creation,state.currentPath);
            if(construction==null)return new ValueEvaluator.InvocationPlan(null,null,null);
            List<String> types=new ArrayList<>();
            for(String type:construction.selection.binding.operandTypes)types.add(scalarDeclaration(construction.layout.owner,type));
            return new ValueEvaluator.InvocationPlan(construction,types.size()==creation.getArguments().size()?types:null,null);
        }
        public EvaluatedValue<DataOrigin> constructPacket(NewClassTree creation,List<EvaluatedValue<DataOrigin>> arguments,ValueEvaluator.InvocationPlan plan){
            long epoch=state.unresolvedEffects,incomplete=state.incompleteEpoch;
            EvaluatedValue<DataOrigin> result=executeConstruction(creation,arguments,plan);
            ResolvedConstruction construction=plan.declaration instanceof ResolvedConstruction?(ResolvedConstruction)plan.declaration:null;
            Object declaration=construction==null?(localCollection(result.origin)?
                    invocations.platformCollection(t,creation,result.origin.type):null):construction.selection.declaration();
            // 입력도 사용자 초기화도 없는 암묵 생성자는 실제 등록된 정상 종료 한 개로 증명할 수 있다.
            boolean closed=construction!=null&&construction.selection.kind==ConstructorResolver.Kind.IMPLICIT
                    &&arguments.isEmpty()&&objectLayouts.closedStaticInitialization(construction.layout.owner)
                    &&!flowCoverage.hasInstanceInitializer(construction.layout.owner.c)
                    &&branches!=null&&branches.size()==1&&!branches.get(0).path.terminal()
                    &&branches.get(0).origin!=null;
            observeExecution(creation,epoch,incomplete,declaration,closed);return result;
        }
        private EvaluatedValue<DataOrigin> executeConstruction(NewClassTree creation,List<EvaluatedValue<DataOrigin>> arguments,ValueEvaluator.InvocationPlan plan){
            ExceptionOutcome packet=exceptions.pureConstruction(t,creation);
            if(packet!=null)return new EvaluatedValue<>(null,new ValueFacts(false,null,ReferenceValue.NON_NULL,null,null,packet));
            if(branching&&plan.declaration instanceof ResolvedConstruction){List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> mapped=localConstruction(t,m,creation,arguments,state,depth,(ResolvedConstruction)plan.declaration);
                if(mapped!=null){branches=mapped;return EvaluatedValue.unknown();}}
            EvaluatedValue<DataOrigin> result=ValueEvaluator.Domain.super.constructPacket(creation,arguments);
            if(result.origin!=null&&localCollection(result.origin))return new EvaluatedValue<>(result.origin,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));
            // The constructor's arguments have already been evaluated. The JVM
            // either produces a non-null reference or completes abruptly.
            EvaluatedValue<DataOrigin> normal=new EvaluatedValue<>(result.origin,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));
            return unknownExecutionExit(creation,normal,"UNKNOWN CONSTRUCTION");
        }
        public DataOrigin construct(NewClassTree creation,List<DataOrigin> arguments){String type=standardType(t.u,creation.getIdentifier().toString());SinkCatalog.Kind kind=SinkCatalog.kind(type,"<init>");
            String collection=state.collectionTypes.get(creation);String raw=rawType(t.u,creation.getIdentifier().toString());
            if(collection!=null&&arguments.isEmpty()&&creation.getClassBody()==null&&creation.getEnclosingExpression()==null&&scopedTypes(t.u,raw).isEmpty()&&((collection.startsWith("java.util.List<")&&raw.equals("java.util.ArrayList"))||(collection.startsWith("java.util.Map<")&&raw.equals("java.util.HashMap")))){
                String syntax=creation.getIdentifier().toString();String explicit=declaredTypes.resolve(t.u,syntax,memberTypes(t,m),0);
                if(syntax.endsWith("<>")||explicit!=null&&Objects.equals(typeArguments(explicit),typeArguments(collection)))return new DataOrigin("LOCAL_COLLECTION",collection,Protection.UNKNOWN,Collections.emptyList(),null,false,null,Collections.emptyMap(),t.u);
            }
            if(kind!=null)evaluateSinkCoverage(creation,creation.getArguments(),arguments,type,"<init>",state);
            Set<DataOrigin> escaped=Collections.newSetFromMap(new IdentityHashMap<DataOrigin,Boolean>());
            for(int i=0;i<arguments.size();i++){
                DataOrigin origin=arguments.get(i);
                if(origin==null)continue;
                if(origin.localFields==null&&kind!=null)
                    SinkFlowAnalyzer.argument(settings,sinkSite(state,t,m,creation),origin,kind,i,type,"<init>",depth);
                if(!immutable(origin.type))escaped.add(origin);
            }
            invalidateObjects(values,escaped,state,t.u.loc(creation));
            return null;
        }
        public StandardReceiver.Factory factory(MethodInvocationTree call,ExpressionTree receiver){StandardReceiver.Factory factory=StandardReceiver.factory(receiver,name->receivers.containsKey(name)||lexicalIndex(t,m).at(call).containsKey(name),name->lexicalStandardType(t,m,lexicalIndex(t,m),name));return factory==StandardReceiver.Factory.NONE?null:factory;}
        public void unknownReceiver(ExpressionTree receiver){invalidateExpression(receiver,values,state);}
        public DataOrigin invoke(MethodInvocationTree call,ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> operands){return invokePacket(call,operands).origin;}
        public EvaluatedValue<DataOrigin> invokePacket(MethodInvocationTree call,ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> operands){
            long epoch=state.unresolvedEffects,incomplete=state.incompleteEpoch;
            Object plan=operands.plan==null?null:operands.plan.declaration;
            if(plan instanceof ObjectLayoutIndex.Slot){
                ObjectLayoutIndex.Slot accessor=(ObjectLayoutIndex.Slot)plan;
                DataOrigin receiver=operands.receiverBefore!=null?operands.receiverBefore:operands.receiverOrigin;
                EvaluatedValue<DataOrigin> result=readRecordComponent(call,accessor,receiver);
                observeExecution(call,epoch,incomplete,accessor.declaration,false);
                return result;
            }
            completedPlatformCall=null;
            EvaluatedValue<DataOrigin> result=invokeEvaluated(t,m,call,values,receivers,state,depth,operands,this);
            Target target=plan instanceof Target?(Target)plan:null;
            MethodTree method=target!=null&&target.binding!=null&&!target.unresolved?target.method:null;
            boolean closed=method!=null&&methodShape(method).closedInputs
                    &&objectLayouts.closedStaticInitialization(target.type)
                    &&(SlotExecution.known(result)||"void".equals(invocations.returnType(target)));
            observeExecution(call,epoch,incomplete,method==null?completedPlatformCall:method,closed);return result;
        }
        private CollectionExecution.Operation completedPlatformCall;
        /** 암묵 접근자는 수신자 검사 뒤에 선택한 선언 슬롯 한 곳을 읽는다. */
        private EvaluatedValue<DataOrigin> readRecordComponent(MethodInvocationTree call,ObjectLayoutIndex.Slot accessor,DataOrigin receiver){
            FlowPath<DataOrigin> path=state.currentPath;
            DataOrigin live=path==null?null:path.values.current(receiver);
            ObjectLayoutIndex.Slot member=live==null?null:objectSlot(live,accessor.key);
            if(member==null||member.declaration!=accessor.declaration||!path.values.owns(live.identity)){
                state.markUncertain();return EvaluatedValue.unknown();
            }
            EvaluatedValue<DataOrigin> result=path.values.slotPacket(live.identity,member.key);
            if(!SlotExecution.known(result))state.markUncertain();
            if(result.origin!=null)record(state,t,call,result.origin,"DTO getter 직접 반환",depth);
            String type=scalarDeclaration(member.owner,member.type);
            state.confirmCall(call,"boolean".equals(type)||"java.lang.Boolean".equals(type)?type:null,result.facts.flag);
            return result;
        }
        private void observeExecution(Tree site,long epoch,long incomplete,Object declaration,boolean closed){
            // Non-branching probes are not complete executions of the instruction.
            if(!branching)return;
            state.row.reachedEffects.add(site);
            if(sinkRuleCoverage.declared(site))state.reachedSinkSites.add(site);
            boolean failed=state.limited||state.unresolvedEffects!=epoch||state.incompleteEpoch!=incomplete;
            List<FlowPath<DataOrigin>> paths=new ArrayList<>();
            if(branches!=null)for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:branches)paths.add(branch.path);
            else if(state.currentPath!=null)paths.add(state.currentPath);
            MethodExecutionEngine.Evidence evidence=MethodExecutionEngine.evidence(paths,failed,state.limited);
            if(evidence==MethodExecutionEngine.Evidence.BOUNDED&&closed)evidence=MethodExecutionEngine.Evidence.PROVEN;
            callSiteCoverage.observeExecution(site,declaration,evidence);
            if(state.closedCallWitnesses!=null&&m==state.closedRoot
                    &&(depth==0||depth==1&&m.getReturnType()==null)&&declaration!=null&&!evidence.unresolved())
                state.closedCallWitnesses.add(site);
        }
        /** Unknown external effects retain both normal and exceptional successors. */
        EvaluatedValue<DataOrigin> unknownCallExit(MethodInvocationTree call,EvaluatedValue<DataOrigin> normal){
            return unknownExecutionExit(call,normal,"UNKNOWN CALL");
        }
        private EvaluatedValue<DataOrigin> unknownExecutionExit(Tree site,EvaluatedValue<DataOrigin> normal,String label){
            if(branching&&state.currentPath!=null&&!state.currentPath.terminal()){
                branches=state.continueUnknownEffect(normal,settings.maxPathsPerEntry,label+" "+t.u.loc(site),()->limitFlow(state));
                state.row.add("DIAGNOSTICS","실행의 정상/예외 종료 및 효과 미확정 / "+t.u.loc(site));
            }else{state.markIncomplete();state.unknownEffect();state.invalidateHeap(values,Collections.emptyList());}
            return normal;
        }
        /** 실제 인자 평가가 끝난 시점의 경로만 분기한다. */
        boolean resumeExits(MethodInvocationTree call,List<CallEffects.Outcome<DataOrigin>> alternatives,String conditionType,boolean dispatch,int directFormals,List<ArgumentBinding> bindings){
            if(!branching)return false;
            ExecutionContext.Continuation<DataOrigin> resumed=state.continueCall(OriginValueAdapter.EFFECTS,call,alternatives,
                    conditionType,settings.maxPathsPerEntry,"CALL EXIT "+t.u.loc(call),()->limitFlow(state),directFormals,bindings);
            if(!resumed.handled)return false;
            if(resumed.exits.isEmpty())return true;
            // Closed candidates have proven local effects, but the receiver's
            // runtime class correlation across multiple calls is not yet exported.
            if(dispatch){state.markIncomplete();state.row.add("DIAGNOSTICS","다형 호출 효과 미해결: 후속 수신자 상관관계 미증명 / "+t.u.loc(call));}
            branches=resumed.exits;return true;
        }
        EvaluatedValue<DataOrigin> completeInvocation(MethodInvocationTree call,CallEffects.Outcome<DataOrigin> outcome,
                List<CallEffects.Outcome<DataOrigin>> alternatives,String returnType,ExecutionContext.CallScope scope,boolean conditionReceiver,
                int directFormals,List<ArgumentBinding> bindings){
            return state.completeInvocation(OriginValueAdapter.EFFECTS,call,values,outcome,alternatives,returnType,scope,conditionReceiver,
                    new ExecutionContext.CallExitTransfer<DataOrigin>(){
                public boolean resume(List<CallEffects.Outcome<DataOrigin>> exits,String conditionType,boolean uncorrelated){
                    return resumeExits(call,exits,conditionType,uncorrelated,directFormals,bindings);
                }
                public void diagnostic(ExecutionContext.CallIssue issue){
                    String reason;
                    switch(issue){
                        case ALTERNATIVE_VALUE:reason=scope==ExecutionContext.CallScope.EXACT?"호출 개별 반환값 미확정":"다형 호출 개별 반환값 미확정";break;
                        case UNRESUMED_ALTERNATIVES:reason="호출 다중 종료의 중첩 표현식 후속 경로 미확정";break;
                        case MERGED_VALUE:reason="다형 호출 반환 원천 미해결";break;
                        case MERGED_EFFECT:reason="다형 호출 효과 미해결";break;
                        default:throw new IllegalArgumentException(issue.name());
                    }
                    state.row.add("DIAGNOSTICS",reason+" / "+t.u.loc(call));
                }
            });
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> branchExpression(ExpressionTree site,int nesting){
            if(!branching||state.currentPath==null)return null;
            return selectValue(t,m,site,state.currentPath,state,depth,nesting);
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> branchCondition(ExpressionTree site,int nesting){
            if(!branching||state.currentPath==null)return null;
            FlowPath<DataOrigin> input=state.currentPath;
            List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> out=new ArrayList<>();
            for(ConditionPath<FlowPath<DataOrigin>> condition:conditionPaths(t,m,input,site,state,depth,nesting,"BOOL VALUE "+t.u.loc(site))){
                PatternScope.retainPatterns(input,condition.path,Collections.emptyMap());
                out.add(new BranchValue<>(condition.path,null,condition.path.terminal()?ValueFacts.UNKNOWN:BooleanSemantics.result(condition.truth)));
            }
            return out;
        }
        public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> takeExits(){List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> result=branches;branches=null;return result==null?Collections.emptyList():result;}
        public void bindExit(FlowPath<DataOrigin> path){state.bind(path);values=path.values;receivers=path.receivers;}
        public void unresolved(ExpressionTree e,ValueEvaluator.Unresolved reason){invalidateExpression(e,values,state);if(reason==ValueEvaluator.Unresolved.CONVERSION){if(state.currentPath!=null)state.currentPath.abort();state.row.add("DIAGNOSTICS","변환 예외 경로 미해결 / "+t.u.loc(e));}if(reason==ValueEvaluator.Unresolved.CONDITIONAL)state.row.add("DIAGNOSTICS","중첩 삼항식 원천 미해결 / "+t.u.loc(e));}
    }
    /** 명시 배열과 가변 인자는 동일한 공통 할당 계약에 원천 기술자만 공급한다. */
    private EvaluatedValue<DataOrigin> allocateArray(Type owner,String element,int length,Map<String,EvaluatedValue<DataOrigin>> packets,boolean defaults,FlowState state){
        return AllocationTransfer.allocateArray(state,scalarDeclaration(owner,element),length,packets,defaults,
                (size,slots)->new DataOrigin("LOCAL_ARRAY",element+"[]",Protection.UNKNOWN,Collections.emptyList(),
                        null,false,null,slots,owner.u,new Object(),size));
    }
    private EvaluatedValue<DataOrigin> packArguments(Type owner,String array,List<EvaluatedValue<DataOrigin>> operands,FlowState state){
        if(!array.endsWith("[]")||operands.size()>256)return null;
        String element=array.substring(0,array.length()-2);
        if(!runtimeTypes.known(owner.u,element))return null;
        Map<String,EvaluatedValue<DataOrigin>> slots=new LinkedHashMap<>();
        for(int i=0;i<operands.size();i++){
            EvaluatedValue<DataOrigin> packet=operands.get(i);
            if(packet.origin!=null&&runtimeTypes.assignment(owner.u,element,packet.origin.scope==null?owner.u:packet.origin.scope,packet.origin.type)!=RuntimeTypeRelations.Relation.YES)return null;
            slots.put(Integer.toString(i),packet);
        }
        return allocateArray(owner,element,operands.size(),slots,false,state);
    }
    /** 공통 표현식 실행기에 보관되는 불변 호출 선언/인자 변환 계획. */
    private static final class ResolvedConstruction {
        final ObjectLayoutIndex.Layout layout;final ConstructorResolver.Selection selection;
        ResolvedConstruction(ObjectLayoutIndex.Layout layout,ConstructorResolver.Selection selection){this.layout=layout;this.selection=selection;}
    }
    /** 분석 진입점에서 유래한 표준 Servlet 객체와 집계 Map의 실제 전송만 기록한다. */
    private EvaluatedValue<DataOrigin> servletBoundary(Type owner,MethodTree method,MethodInvocationTree call,String name,String carrier,DataOrigin source,
                                                        List<DataOrigin> args,List<ValueFacts> facts,FlowState state,OriginDomain adapter,int depth){
        FlowPath<DataOrigin> path=state.currentPath;
        boolean response=carrier.equals("servlet-response"), writer=carrier.equals("response-writer");
        if((response||writer)&&path==null)return adapter.unknownCallExit(call,EvaluatedValue.unknown());
        if(response||writer){
            ServletResponseFlow effect=servletEffect(path);
            if(writer&&!Objects.equals(state.writerGenerations.get(source.identity),effect.generation)){
                path.domainEffect=effect.unresolved();
                return EvaluatedValue.unknown();
            }
            if(response&&name.equals("setStatus")&&(args.size()==1||args.size()==2)){
                IntegralRange code=facts.isEmpty()?null:facts.get(0).integer;
                Integer known=code!=null&&code.lower==code.upper&&code.lower>=100&&code.upper<600
                        ?Integer.valueOf((int)code.lower):statusCode(owner.u,PathValueSemantics.unwrap(call.getArguments().get(0)));
                path.domainEffect=effect.status(known);
                if(known!=null&&!effect.committed())addStatus(state.row,known,"Servlet 상태 지정 후보",owner.u.loc(call));
                return EvaluatedValue.unknown();
            }
            if(response&&name.equals("setBufferSize")&&args.size()==1){
                ExpressionTree expression=PathValueSemantics.unwrap(call.getArguments().get(0));
                Object size=expression instanceof LiteralTree?((LiteralTree)expression).getValue():null;
                if(effect.body!=ApiBoundary.Body.NONE||effect.committed())
                    path.completion=FlowCompletion.thrown(exceptions.exceptionLineage(owner,"java.lang.IllegalStateException"));
                else if(size instanceof Integer&&((Integer)size)>0)path.domainEffect=effect.bufferSize((Integer)size);
                return EvaluatedValue.unknown();
            }
            if(response&&(args.size()==1&&Arrays.asList("setContentType","setCharacterEncoding").contains(name)
                    ||args.size()==2&&Arrays.asList("setHeader","addHeader").contains(name)))return EvaluatedValue.unknown();
            if(response&&name.equals("isCommitted")&&args.isEmpty())
                return new EvaluatedValue<>(null,new ValueFacts(false,null,null,
                        effect.commit==ServletResponseFlow.Commit.POSSIBLE?null:effect.committed()));
            if(response&&name.equals("getWriter")&&args.isEmpty()){
                DataOrigin stream=new DataOrigin("RESPONSE_WRITER","java.io.PrintWriter",Protection.UNKNOWN,Collections.emptyList(),null,false,null,null,owner.u);
                state.boundaryReceivers.put(stream.identity,"response-writer");
                state.writerGenerations.put(stream.identity,effect.generation);
                return new EvaluatedValue<>(stream,new ValueFacts(false,null,ReferenceValue.NON_NULL,null));
            }
            boolean reset=response&&args.isEmpty()&&(name.equals("reset")||name.equals("resetBuffer"));
            boolean error=response&&name.equals("sendError")&&(args.size()==1||args.size()==2);
            boolean redirect=response&&name.equals("sendRedirect")&&args.size()==1;
            if(reset||error||redirect){
                if(effect.committed())
                    path.completion=FlowCompletion.thrown(exceptions.exceptionLineage(owner,"java.lang.IllegalStateException"));
                else path.domainEffect=effect.replaced(name.equals("reset"),error||redirect);
                return EvaluatedValue.unknown();
            }
            if(args.isEmpty()&&(response&&name.equals("flushBuffer")||writer&&Arrays.asList("flush","close").contains(name))){
                path.domainEffect=effect.flushed(name.equals("close"));
                return EvaluatedValue.unknown();
            }
            if(writer&&effect.writer==ServletResponseFlow.Writer.CLOSED&&Arrays.asList("write","print","println").contains(name))
                return EvaluatedValue.unknown();
            if(writer&&args.size()==1&&Arrays.asList("write","print","println").contains(name)){
                DataOrigin value=args.get(0);
                ExpressionTree argument=PathValueSemantics.unwrap(call.getArguments().get(0));
                String fixed=strings(method).get(argument);
                Object literalValue=argument instanceof LiteralTree?((LiteralTree)argument).getValue():null;
                List<ServletResponseFlow.Field> fields=new ArrayList<>();
                ApiBoundary.Body form=ApiBoundary.Body.SCALAR;
                boolean unresolved=false;
                if(fixed!=null&&(fixed.trim().startsWith("{")||fixed.trim().startsWith("["))){
                    form=servletJson(owner,method,call,state.row,fields,fixed);
                    unresolved=form==ApiBoundary.Body.UNKNOWN;
                }else if(value!=null&&value.retainsClassification()&&!value.privacy.isEmpty()){
                    fields.add(new ServletResponseFlow.Field(owner,method,call,"$",value.type,value.privacy));
                }
                boolean creditUnknown=unresolved||fields.stream().flatMap(field->field.matches.stream()).anyMatch(match->match.status.equals("U"))
                        ||value==null&&fixed==null&&!(argument instanceof LiteralTree);
                int length=fixed!=null?fixed.length():literalValue==null?-1:literalValue.toString().length();
                if(length>=0&&name.equals("println"))length+=2;
                path.domainEffect=effect.append(form,fields,value,length,unresolved,creditUnknown);
                if(value!=null)record(state,owner,call,value,"Servlet 응답 본문 쓰기 후보",depth);
                return EvaluatedValue.unknown();
            }
        }
        if(args.size()!=1)return null;
        String verb=state.row.get("METHOD");
        String requestParameter=verb.equals("GET")||verb.equals("HEAD")?"query":"parameter";
        String location=carrier.equals("servlet-request")?name.equals("getParameter")?requestParameter:name.equals("getHeader")?"header":""
                :(carrier.equals("header")||carrier.equals("query"))&&(name.equals("get")||name.equals("getFirst"))?carrier:"";
        String input=literal(PathValueSemantics.unwrap(call.getArguments().get(0)));
        if(location.isEmpty()||input==null||!WireNamePolicy.safe(input))return null;
        String evidence=owner.u.loc(call);
        boundaryInput(owner,method,state.row,location,input,"U",evidence);
        String type="java.lang.String";
        if(!carrier.equals("servlet-request")&&name.equals("get")){
            List<String> parameters=typeArguments(source.type);
            if(TypeEnvironment.raw(source.type).equals("java.util.Map")&&parameters!=null&&parameters.size()==2)type=parameters.get(1);
            else return adapter.unknownCallExit(call,EvaluatedValue.unknown());
        }
        DataOrigin origin=new DataOrigin(input,type,Protection.ORIGINAL,
                PrivacyClassifier.classify(input,input,"java.lang.String","",apiContext(owner,method,state.row),settings),null,false,null,null,owner.u);
        return adapter.unknownCallExit(call,new EvaluatedValue<>(origin,ValueFacts.UNKNOWN));
    }
    /** JSON 리터럴의 값은 보존하지 않고 제한된 깊이에서 확인한 전송 키만 기록한다. */
    private ApiBoundary.Body servletJson(Type owner,MethodTree method,Tree site,SemanticEntry row,
                                         List<ServletResponseFlow.Field> fields,String text){
        if(text.length()<=4096){
            try{
                Object body=JsonReader.parse(text);
                if(body instanceof Map||body instanceof List){
                    if(!servletJsonFields(owner,method,site,row,fields,"",body,0,new int[]{64}))return ApiBoundary.Body.UNKNOWN;
                    return body instanceof Map?ApiBoundary.Body.OBJECT:ApiBoundary.Body.ARRAY;
                }
            }catch(IllegalArgumentException invalid){
                row.add("DIAGNOSTICS","Servlet 응답 JSON 구조 미확정 / "+owner.u.loc(site));
            }
        }
        return ApiBoundary.Body.UNKNOWN;
    }
    private boolean servletJsonFields(Type owner,MethodTree method,Tree site,SemanticEntry row,List<ServletResponseFlow.Field> fields,String path,Object value,int depth,int[] remaining){
        if(depth>6||remaining[0]--<=0)return false;
        boolean resolved=true;
        if(value instanceof Map){
            for(Map.Entry<?,?> entry:((Map<?,?>)value).entrySet()){
                String key=(String)entry.getKey();
                if(!key.matches("[\\p{L}_][\\p{L}\\p{N}_-]{0,99}")||!WireNamePolicy.safe(key)){resolved=false;continue;}
                resolved&=servletJsonFields(owner,method,site,row,fields,path.isEmpty()?key:path+"."+key,entry.getValue(),depth+1,remaining);
            }
            return resolved;
        }
        if(value instanceof List){
            for(Object item:(List<?>)value)resolved&=servletJsonFields(owner,method,site,row,fields,path+"[]",item,depth+1,remaining);
            return resolved;
        }
        String type=value instanceof String?"java.lang.String":value instanceof Boolean?"boolean":value instanceof Number?"java.math.BigDecimal":"unknown";
        List<PrivacyClassifier.Match> matches=PrivacyClassifier.classify(path,path,type,"",apiContext(owner,method,row),settings);
        fields.add(new ServletResponseFlow.Field(owner,method,site,path,type,matches));
        return true;
    }
    private static ServletResponseFlow servletEffect(FlowPath<DataOrigin> path){
        return path.domainEffect instanceof ServletResponseFlow?(ServletResponseFlow)path.domainEffect:ServletResponseFlow.EMPTY;
    }
    private static void invalidateServletResponse(FlowState state){
        if(state.currentPath==null)state.responseExitUnresolved=true;
        else state.currentPath.domainEffect=servletEffect(state.currentPath).unresolved();
    }
    /** 롤백된 쓰기는 흐름 근거에만 남기고 실제 종료에서 살아 있는 응답을 게시한다. */
    private void publishServletResponse(FlowState state,boolean reconciled){
        SemanticEntry row=state.row;
        ApiBoundary.Body body=null;
        boolean incomplete=state.responseExitUnresolved||state.responseExits.isEmpty(),creditUnknown=false;
        for(ServletResponseFlow exit:state.responseExits){
            ServletResponseFlow.Delivery delivery=ServletResponseFlow.delivery(row.get("METHOD"),exit.status);
            if(delivery!=ServletResponseFlow.Delivery.ALLOWED){
                incomplete|=delivery==ServletResponseFlow.Delivery.UNKNOWN;
                if(body==null)body=ApiBoundary.Body.NONE;
                continue;
            }
            if(body==null||body==ApiBoundary.Body.NONE)body=exit.body;
            else if(exit.body!=ApiBoundary.Body.NONE&&body!=exit.body){body=ApiBoundary.Body.UNKNOWN;incomplete=true;}
            incomplete|=exit.incomplete;
            creditUnknown|=exit.creditUnknown;
            for(ServletResponseFlow.Field field:exit.fields)
                responseField(field.owner,field.method,field.site,row,field.path,field.type,field.matches);
            for(DataOrigin origin:exit.origins)row.responseData.objectField(origin);
        }
        incomplete|=!reconciled;
        if(incomplete)row.add("DIAGNOSTICS","Servlet 최종 응답의 버퍼·커밋 또는 종료 효과 일부 미확정");
        ApiBoundary.Body form=body==null||incomplete&&body==ApiBoundary.Body.NONE?ApiBoundary.Body.UNKNOWN:body;
        row.apiBoundary=row.apiBoundary.response(form,!incomplete,!incomplete&&!creditUnknown);
    }
    private static boolean responseCarrier(FlowState state,DataOrigin value){
        if(value==null)return false;
        String carrier=state.boundaryReceivers.get(value.identity);
        return "response-writer".equals(carrier)||"servlet-response".equals(carrier);
    }
    private EvaluatedValue<DataOrigin> invokeEvaluated(Type t,MethodTree m,MethodInvocationTree call,Map<String,DataOrigin> values,Map<String,String> receivers,FlowState state,int depth,ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> operands,OriginDomain adapter){
        List<DataOrigin> args=operands.arguments;DataOrigin receiverBefore=operands.receiverBefore,receiverOrigin=receiverBefore!=null?receiverBefore:operands.receiverOrigin;StandardReceiver.Factory receiverFactory=operands.factory==null?StandardReceiver.Factory.NONE:operands.factory;
        Target resolved=operands.plan!=null&&operands.plan.declaration instanceof Target?(Target)operands.plan.declaration:null;
        boolean opaque=resolved==null||resolved.method.getBody()==null;
        boolean responseArgument=!state.boundaryReceivers.isEmpty()&&args.stream().anyMatch(argument->responseCarrier(state,argument));
        if(opaque&&responseArgument)invalidateServletResponse(state);
        if(call.getMethodSelect() instanceof MemberSelectTree){MemberSelectTree s=(MemberSelectTree)call.getMethodSelect();ExpressionTree direct=s.getExpression();while(direct instanceof ParenthesizedTree)direct=((ParenthesizedTree)direct).getExpression();String receiver=direct instanceof IdentifierTree?direct.toString():s.getExpression().toString(),name=s.getIdentifier().toString(),ty=receivers.get(receiver);DataOrigin source=receiverBefore!=null?receiverBefore:receiverOrigin;
            if(resolved==null&&source!=null){
                String carrier=state.boundaryReceivers.get(source.identity);
                if(carrier!=null){
                    EvaluatedValue<DataOrigin> boundary=servletBoundary(t,m,call,name,carrier,source,args,operands.facts,state,adapter,depth);
                    if(boundary!=null){
                        if(state.trackEffects&&state.currentPath!=null&&responseCarrier(state,source))state.currentPath.verifiedCalls++;
                        return boundary;
                    }
                }
            }
            if(opaque&&responseCarrier(state,source))invalidateServletResponse(state);
            if(source!=null&&source.heapFields()!=null&&state.currentPath!=null){DataOrigin live=state.currentPath.values.current(source);if(live!=null)source=live;else{return adapter.unknownCallExit(call,EvaluatedValue.unknown());}}
            if(localCollection(source)&&receiverBefore!=null&&source.identity==receiverBefore.identity&&direct instanceof IdentifierTree){
                String element=localCollectionElement(source.type);
                Object declaration=operands.plan==null?null:operands.plan.declaration;
                CollectionExecution.Operation selected=declaration instanceof CollectionExecution.Operation?(CollectionExecution.Operation)declaration:null;
                CollectionExecution.Result<DataOrigin> collection=CollectionExecution.invoke(state,source,source.identity,source.type,ty,name,selected,call.getArguments(),args,operands.facts,
                    value->runtimeTypes.assignment(t.u,element,value.scope==null?t.u:value.scope,value.type)==RuntimeTypeRelations.Relation.YES||compatible(element,value.type)&&sameDeclaration(t.u,element,value));
                if(collection!=null){
                    adapter.completedPlatformCall=selected;
                    if(collection.fault!=null&&state.currentPath!=null){state.currentPath.completion=FlowCompletion.thrown(exceptions.exceptionLineage(t,collection.fault));return EvaluatedValue.unknown();}
                    if(state.trackEffects&&state.currentPath!=null)state.currentPath.verifiedCalls++;
                    return collection.value;
                }
                Set<DataOrigin> escaped=new HashSet<>(args);escaped.remove(null);escaped.add(source);invalidateObjects(values,escaped,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());
            }
            String staticOwner=null;
            if(ty==null){
                ty=receiverType(t,m,call,receivers);
                staticOwner=StandardReceiver.staticType(direct,key->receivers.containsKey(key)||lexicalIndex(t,m).at(call).containsKey(key),key->lexicalStandardType(t,m,lexicalIndex(t,m),key));
                if("java.nio.file.Files".equals(staticOwner)||"java.nio.file.Paths".equals(staticOwner))ty=staticOwner;
                if(receiverFactory==StandardReceiver.Factory.RUNTIME)ty="java.lang.Runtime";
            }
            if(resolved==null&&"javax.crypto.Cipher".equals(staticOwner)&&scopedTypes(t.u,staticOwner).isEmpty()
                    &&name.equals("getInstance")&&state.currentPath!=null&&cipherFactoryOperands(call,adapter)){
                DataOrigin cipher=new DataOrigin("LOCAL_CIPHER",staticOwner,Protection.UNKNOWN,Collections.emptyList(),
                        null,false,null,Collections.emptyMap(),t.u);
                if(state.currentPath.values.register(cipher,Collections.emptyMap()))
                    return adapter.unknownCallExit(call,new EvaluatedValue<>(cipher,new ValueFacts(false,null,ReferenceValue.NON_NULL,null)));
            }
            if(resolved==null&&localCipher(source)&&"javax.crypto.Cipher".equals(ty)&&name.equals("init")
                    &&state.currentPath!=null&&cipherInitOperands(call,adapter)){
                Integer mode=cipherMode(t,m,call.getArguments().get(0),operands.facts.get(0),receivers);
                if(mode!=null){
                    EvaluatedValue<DataOrigin> exit=adapter.unknownCallExit(call,EvaluatedValue.unknown());
                    storeOnNormalCall(state,adapter,source,"cipher.mode","int",new EvaluatedValue<>(null,IntegralSemantics.result(mode)));
                    return exit;
                }
            }
            if(resolved==null&&(JdbcApi.CONNECTION.equals(ty)||JdbcApi.PREPARED.equals(ty)||JdbcApi.CALLABLE.equals(ty))&&scopedTypes(t.u,ty).isEmpty()){
                if(JdbcApi.CONNECTION.equals(ty)&&(name.equals("prepareStatement")||name.equals("prepareCall"))&&args.size()==1){
                    EvaluatedValue<DataOrigin> prepared=prepareJdbc(t,m,call,source,args,state,values,adapter,name,depth);
                    if(prepared!=null)return prepared;
                }
                if(source!=null&&source.prepared!=null&&state.currentPath!=null&&(JdbcApi.PREPARED.equals(ty)||JdbcApi.CALLABLE.equals(ty))){
                    EvaluatedValue<DataOrigin> operation=preparedJdbc(t,m,call,source,name,operands,state,adapter,depth);
                    if(operation!=null)return operation;
                }
            }
            if("java.nio.file.Paths".equals(ty)&&name.equals("get")&&args.size()==1&&args.get(0)!=null&&args.get(0).type.matches("String|java\\.lang\\.String")){DataOrigin origin=args.get(0).transformed("java.nio.file.Path",args.get(0).state);record(state,t,call,origin,"Paths.get 경로 생성",depth);return new EvaluatedValue<>(origin,ValueFacts.UNKNOWN);}
            jdbcArguments(t,m,call,ty,name,args,state,depth);
            if(JdbcApi.directExecution(ty,name)&&!args.isEmpty()){
                observeSql(t,m,call,state,sqlCallId(t,m,call),SqlCallFact.Phase.CONSUME,0);
                state.row.put("DB_USED","Y");
            }
            if(jpaRepositoryCall(t,ty,name,args.size())!=null){
                String sqlId=StableId.of("SQL",semanticMethodKey(t,m)+":REPO:"+structuralCallIndex(m,call));
                observeSql(t,m,call,state,sqlId,SqlCallFact.Phase.CONSUME,0);
                if(args.size()==1&&args.get(0)!=null&&(name.equals("findById")||name.equals("existsById")||name.equals("deleteById"))){
                    DataOrigin data=args.get(0);
                    state.row.jdbcArguments.add(new JdbcArgumentFact(sqlId,data.path,data.type,data.protection(),state.condition,t.u.loc(call),
                            1,1,depth,false,state.row.requestFields.getOrDefault(data.identity,"")));
                }
            }
            SinkCatalog.Kind kind=SinkCatalog.kind(ty,name);if(kind!=null)evaluateSinkCoverage(call,call.getArguments(),args,ty,name,state);if(kind!=null&&kind!=SinkCatalog.Kind.LOG)for(int i=0;i<args.size();i++)if(args.get(i)!=null)SinkFlowAnalyzer.argument(settings,sinkSite(state,t,m,call),args.get(i),kind,i,ty,name,depth);
            // 직접 호출 결과가 문자열일 때도 같은 getBytes 변환을 적용한다. 원천 미해결 호출에는 적용하지 않는다.
            DataOrigin bytesSource=source==null?receiverOrigin:source;
            if(resolved==null&&bytesSource!=null&&name.equals("getBytes")){
                MethodLexicalIndex lexical=lexicalIndex(t,m);
                ExpressionTree charset=args.size()==1?call.getArguments().get(0):null;
                String argument=charset==null?null:invocations.expressionType(t,charset,receivers,invocations.declarationVariables(t,m),lexical);
                String stringType=invocations.resolveType(t,bytesSource.type,Collections.emptyMap());
                StandardReceiver.StringBytes overload=StandardReceiver.stringBytes(call,stringType,
                        invocations.resolveType(t,argument,Collections.emptyMap()));
                if(overload!=null&&scopedTypes(t.u,"java.lang.String").isEmpty()){
                    EvaluatedValue<DataOrigin> normal=new EvaluatedValue<>(bytesSource.transformed("byte[]",bytesSource.state),ValueFacts.UNKNOWN);
                    if(overload==StandardReceiver.StringBytes.DEFAULT
                            ||overload==StandardReceiver.StringBytes.CHARSET&&invocations.standardCharset(t,charset,receivers,lexical::typeShadowed)
                            ||overload==StandardReceiver.StringBytes.NAME&&StandardReceiver.standardCharsetName(sourceString(t,m,charset)))
                        return normal;
                    return adapter.unknownCallExit(call,normal);
                }
            }
            // 표준 Base64는 인코딩이며 암호화가 아니다. 정적 선언 타입과 직접 인자를 모두 요구한다.
            if(receiverFactory==StandardReceiver.Factory.BASE64_ENCODER&&StandardReceiver.base64Encoding(call,name)&&args.get(0)!=null&&args.get(0).type.equals("byte[]")){
                DataOrigin transformed=args.get(0).transformed("String",Protection.ENCODED);recordTransform(state,t,call,transformed,"java.util.Base64.Encoder.encodeToString");return new EvaluatedValue<>(transformed,ValueFacts.UNKNOWN);
            }
            if(args.size()==1&&args.get(0)!=null&&"java.security.MessageDigest".equals(ty)&&name.equals("digest")&&args.get(0).type.equals("byte[]")){DataOrigin transformed=args.get(0).transformed("byte[]",Protection.HASHED);recordTransform(state,t,call,transformed,"java.security.MessageDigest.digest (알고리즘·보안 적정성 미확인)");return new EvaluatedValue<>(transformed,ValueFacts.UNKNOWN);}
            if(args.size()==1&&args.get(0)!=null&&"javax.crypto.Cipher".equals(ty)&&name.equals("doFinal")&&args.get(0).type.equals("byte[]")){
                Integer flag=localCipher(source)&&state.currentPath!=null
                        ?IntegralSemantics.exact(state.currentPath.values.slotPacket(source.identity,"cipher.mode").facts):null;
                Protection mode=Integer.valueOf(1).equals(flag)?Protection.ENCRYPTED:Integer.valueOf(2).equals(flag)?Protection.DECRYPTED:Protection.UNKNOWN;
                DataOrigin transformed=args.get(0).transformed("byte[]",mode);
                recordTransform(state,t,call,transformed,"javax.crypto.Cipher.doFinal ("+(mode==Protection.UNKNOWN?"초기화 모드 미확인":"경로별 초기화 모드 근거; 알고리즘·키·실행 결과 미확인")+")");
                EvaluatedValue<DataOrigin> result=adapter.unknownCallExit(call,new EvaluatedValue<>(transformed,ValueFacts.UNKNOWN));
                if(localCipher(source)&&adapter.branches!=null)for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:adapter.branches)
                    if(branch.path.terminal())state.invalidateHeap(branch.path.values,Collections.singleton(source));
                return result;
            }
            // DTO getter의 본문이 해당 필드의 직접 반환일 때만 필드 원천을 이어간다.
            DataOrigin getterSource=source==null?receiverOrigin:source;
            boolean evaluatedReceiver=!(direct instanceof IdentifierTree);
            if(evaluatedReceiver&&getterSource!=null&&getterSource.localFields!=null){
                DataOrigin live=state.currentAllocation(values,getterSource);
                // A known allocation may still be registered before its first local binding.
                // If the reference escaped or was invalidated, do not resurrect the prior snapshot.
                if(live!=null)getterSource=live;else{invalidateObjects(values,Collections.singleton(getterSource),state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
            }
            if(source!=null&&recordObjectUpcast(t,ty,source)){invalidateObjects(values,Collections.singleton(source),state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
            if(getterSource!=null&&getterSource.entityBody!=null&&name.equals("getBody")&&call.getArguments().isEmpty()
                    &&(ty==null||"org.springframework.http.ResponseEntity".equals(rawType(t.u,ty)))){
                DataOrigin body=getterSource.entityBody;
                record(state,t,call,body,"ResponseEntity.getBody 직접 참조",depth);
                return new EvaluatedValue<>(body,ValueFacts.UNKNOWN);
            }
            boolean exactAccessor=source==null||getterSource==null||getterSource.localFields==null||ty==null||sameDeclaration(t.u,ty,getterSource);
            if(exactAccessor&&getterSource!=null&&getterSource.localFields!=null&&args.size()==1&&(source!=null&&direct instanceof IdentifierTree||evaluatedReceiver&&(call.getArguments().get(0) instanceof IdentifierTree||call.getArguments().get(0) instanceof LiteralTree))){
                String field=localSetter(t,getterSource,name,resolved);
                if(field!=null){
                    if(!writeObjectSlot(getterSource,field,args.get(0),operands.facts.get(0),values,state,t,call,depth,false))return adapter.unknownCallExit(call,EvaluatedValue.unknown());
                    if(state.trackEffects&&state.currentPath!=null)state.currentPath.verifiedCalls++;
                    return EvaluatedValue.unknown();
                }
            }
            if(exactAccessor&&getterSource!=null&&call.getArguments().isEmpty()){
                String slot=getterSource.localFields==null?null:localInvocationGetter(t,getterSource,name,resolved);
                if(slot!=null&&state.currentPath!=null&&state.currentPath.values.owns(getterSource.identity)){
                    EvaluatedValue<DataOrigin> result=state.currentPath.values.slotPacket(getterSource.identity,slot);
                    if(!SlotExecution.known(result))return adapter.unknownCallExit(call,result);
                    if(result.origin!=null)record(state,t,call,result.origin,"DTO getter 직접 반환",depth);
                    if(state.trackEffects)state.currentPath.verifiedCalls++;return result;
                }
                ObjectLayoutIndex.Accessor accessor=getterSource.localFields==null?requestAccessor(t,getterSource,name):null;
                if(accessor!=null&&accessor.matches(resolved)&&getterSource.externalObject()&&state.currentPath!=null){
                    EvaluatedValue<DataOrigin> result=state.currentPath.values.slotPacket(getterSource.identity,accessor.slot.key);
                    if(result.origin!=null)record(state,t,call,result.origin,"DTO getter 직접 반환",depth);
                    if(SlotExecution.known(result)){if(state.trackEffects)state.currentPath.verifiedCalls++;return result;}
                    return adapter.unknownCallExit(call,result);
                }
                DataOrigin field=accessor!=null&&accessor.matches(resolved)?readRequestAccessor(getterSource,accessor):null;
                if(field!=null){record(state,t,call,field,"DTO getter 직접 반환",depth);if(state.trackEffects&&state.currentPath!=null)state.currentPath.verifiedCalls++;return new EvaluatedValue<>(field,ValueFacts.UNKNOWN);}
                if(slot!=null)return EvaluatedValue.unknown();
            }
            String address=restOperations(ty)&&!call.getArguments().isEmpty()?httpAddress(t,m,call.getArguments().get(0),receivers):null;
            String httpVerb=restOperations(ty)?httpVerb(t,m,call,name,receivers):"";
            if(SinkFlowAnalyzer.direct(settings,()->sinkSite(state,t,m,call),ty,name,args,depth,httpVerb,schemeLabel(address),safeAddress(address))){invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
        }
        if(resolved==null){
            DataOrigin registered=registeredTransform(t,call,receivers,args,null,state);
            if(call.getMethodSelect() instanceof IdentifierTree&&receiverOrigin==null)receiverOrigin=values.get("this");
            invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,new EvaluatedValue<>(registered,ValueFacts.UNKNOWN));
        }
        InvocationApplicability.Binding binding=resolved.binding;
        boolean variable=resolved.method.getParameters().stream().anyMatch(VariableTree::isVarArgs);
        if(variable&&binding==null){invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
        final boolean expanded=binding!=null&&binding.expanded();
        final List<DataOrigin> formalArgs;final List<ValueFacts> formalFacts;
        if(expanded){
            Type declaration=resolved.type;
            List<EvaluatedValue<DataOrigin>> packets=new ArrayList<>();for(int i=0;i<args.size();i++)packets.add(new EvaluatedValue<>(args.get(i),operands.facts.get(i)));
            List<EvaluatedValue<DataOrigin>> bound=binding.bind(packets,resolved.method.getParameters().size(),(array,tail)->packArguments(declaration,array,tail,state));
            if(bound==null){invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
            formalArgs=new ArrayList<>();formalFacts=new ArrayList<>();for(EvaluatedValue<DataOrigin> packet:bound){formalArgs.add(packet.origin);formalFacts.add(packet.facts);}
        }else{formalArgs=args;formalFacts=operands.facts;}
        if(call.getMethodSelect() instanceof IdentifierTree&&!resolved.method.getModifiers().getFlags().contains(Modifier.STATIC)&&receiverOrigin==null)
            receiverOrigin=values.get("this");
        DataOrigin receiverValue=receiverBefore!=null?receiverBefore:receiverOrigin;
        Type allocated=receiverValue!=null&&receiverValue.localFields!=null?localClass(receiverValue.scope,receiverValue.type):null;
        RuntimeReceiverGuard.Snapshot receiverSnapshot=operands.receiverSnapshot;
        String stableReceiver=receiverSnapshot==null?null:receiverSnapshot.unchanged(state.currentPath);
        if(allocated==null&&receiverSnapshot!=null&&receiverSnapshot.declaration instanceof Type)allocated=(Type)receiverSnapshot.declaration;
        InvocationResolver.Dispatch dispatch=invocations.dispatch(t,call,receivers,resolved,allocated,receiverValue!=null&&receiverValue.localFields!=null?receiverValue.type:allocated==null?null:allocated.fq);
        if(dispatch.exactTarget!=null)resolved=dispatch.exactTarget;
        ExpressionTree selector=call.getMethodSelect();
        boolean conditionReceiver=dispatch.exhaustive||selector instanceof IdentifierTree
                ||selector instanceof MemberSelectTree&&"this".equals(PathValueSemantics.unwrap(((MemberSelectTree)selector).getExpression()).toString());
        String returnType=Objects.toString(scalarDeclaration(resolved.type,invocations.returnType(resolved)),"void");
        boolean bodyAvailable=resolved.method.getBody()!=null;
        if(!bodyAvailable&&!expanded){
            // Explicit framework contracts retain their existing analysis path.
            if(feignInputs(t,call,args,resolved,state,depth)){invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());}
            mapperInputs(t,m,call,args,resolved,state,depth);
        }
        if(dispatch.ambiguous){
            InvocationDispatchEngine.Result<DataOrigin> execution=InvocationDispatchEngine.execute(dispatch,resolved,bodyAvailable,stableReceiver,receiverValue==null,state.currentPath,OriginValueAdapter.EFFECTS,new InvocationDispatchEngine.Transfer<DataOrigin>(){
                public CallEffects.Outcome<DataOrigin> inspect(Target candidate,boolean summarize){return inspectDispatchBody(t,call,candidate,formalArgs,formalFacts,values,state,depth,summarize&&binding!=null,expanded,receiverValue,operands.argumentBindings);}
                public void candidate(Target candidate){state.row.add("CALL_PATH",semanticMethodKey(t,m)+" → "+semanticMethodKey(candidate.type,candidate.method)+" / 오버라이딩 후보 / "+candidate.type.u.loc(candidate.method));}
                public boolean limited(){return state.limited;}
            });
            ExecutionContext.CallScope scope=execution.correlated?ExecutionContext.CallScope.CORRELATED:ExecutionContext.CallScope.UNCORRELATED;
            EvaluatedValue<DataOrigin> result=adapter.completeInvocation(call,execution.joined,execution.alternatives,
                    returnType,scope,conditionReceiver,expanded?formalArgs.size()-1:formalArgs.size(),operands.argumentBindings);
            if(result!=null)return result;
            invalidateMutable(call,values,args,receiverValue,state,t.u.loc(call));return adapter.unknownCallExit(call,EvaluatedValue.unknown());
        }
        if(!bodyAvailable){
            // A bodyless external contract without a conflicting source candidate
            // may still be covered by the explicit user transform policy.
            DataOrigin registered=registeredTransform(t,call,receivers,args,resolved,state);invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));return adapter.unknownCallExit(call,new EvaluatedValue<>(registered,ValueFacts.UNKNOWN));
        }
        Map<String,DataOrigin> supplied=invocationInputs(t,call,resolved,formalArgs,values,state,depth);
        boolean receiverExact=bindInvocationReceiver(resolved.type,resolved.method,receiverValue,values,supplied);
        CallInputFacts facts=invocationFacts(resolved,formalArgs,formalFacts,supplied,
                !expanded&&binding!=null?operands.argumentBindings:Collections.emptyList());
        facts=facts.withRuntimeTypes(resolved.method.getParameters(),call.getArguments(),state.currentPath,expanded?formalArgs.size()-1:formalArgs.size(),operands.argumentBindings);
        // A source body can contain sinks or nested sources even when no
        // incoming origin is available. Inspect it within the shared entry
        // budget; only the common effect proof may publish a summary.
        CallEffects.Outcome<DataOrigin> outcome=propagate(resolved.type,resolved.method,supplied,facts,state,depth+1,facts.complete&&binding!=null&&receiverExact,resolved.types,resolved.ownerTypes);
        if(responseArgument&&!outcome.effects.complete&&outcome.alternatives.isEmpty())invalidateServletResponse(state);
        // 유일 선언의 읽기 전용/정상 종료 경로가 일치하는 쓰기만 반영한다.
        // 불일치 또는 해석 실패는 기존 보수적 무효화를 유지하고 오래된 반환 별칭을 버린다.
        EvaluatedValue<DataOrigin> published=adapter.completeInvocation(call,outcome,outcome.alternatives,returnType,
                ExecutionContext.CallScope.EXACT,conditionReceiver,expanded?formalArgs.size()-1:formalArgs.size(),operands.argumentBindings);
        if(published!=null)return published;
        invalidateMutable(call,values,args,receiverOrigin,state,t.u.loc(call));
        DataOrigin result=outcome.result;
        if(result!=null&&localObject(result)){
            for(DataOrigin arg:args)if(arg!=null&&!immutable(arg.type)&&relatedOrigin(arg,result))return adapter.unknownCallExit(call,EvaluatedValue.unknown());
            if(receiverOrigin!=null&&relatedOrigin(receiverOrigin,result))return adapter.unknownCallExit(call,EvaluatedValue.unknown());
        }
        if(state.currentPath!=null&&result!=null)result=state.currentPath.values.current(result);
        return adapter.unknownCallExit(call,new EvaluatedValue<>(result,ValueFacts.UNKNOWN));
    }
    /** 선택된 본문에 평가된 수신자를 전달한다. 외부 슬롯은 동적 호출 대상의 증명으로 사용하지 않는다. */
    private boolean bindInvocationReceiver(Type owner,MethodTree method,DataOrigin captured,Map<String,DataOrigin> values,Map<String,DataOrigin> supplied){
        if(method.getModifiers().getFlags().contains(Modifier.STATIC))return true;
        // No incoming origin is not itself an unproven effect; the common
        // invocation engine checks whether the method actually needs this.
        if(captured==null)return true;
        if(!(values instanceof IdentityHeap.Roots))return false;
        IdentityHeap<DataOrigin>.Roots heap=(IdentityHeap<DataOrigin>.Roots)values;
        if(heap.failed())return false;
        DataOrigin live=heap.current(captured);if(live==null)return false;
        if(live.heapFields()==null){
            if(live.structured&&live.scope!=null&&runtimeTypes.assignable(owner.u,owner.fq,live.scope,live.type)==RuntimeTypeRelations.Relation.YES)supplied.put("this",live);
            return false;
        }
        if(!heap.owns(live.identity))return false;
        ObjectLayoutIndex.Layout layout=objectStorage(live);
        for(;layout!=null;layout=layout.parent)if(layout.owner==owner){supplied.put("this",live);return true;}
        if(owner.c.getKind()==Tree.Kind.INTERFACE&&runtimeTypes.assignable(owner.u,owner.fq,live.scope,live.type)==RuntimeTypeRelations.Relation.YES){supplied.put("this",live);return true;}
        return false;
    }
    /** A callee receives only its own bound roots, sharing the immutable caller version. */
    private Map<String,DataOrigin> invocationInputs(Type caller,MethodInvocationTree call,Target target,List<DataOrigin> args,Map<String,DataOrigin> values,FlowState state,int depth){
        Map<String,DataOrigin> supplied=values instanceof IdentityHeap.Roots?((IdentityHeap<DataOrigin>.Roots)values).emptyScope():new HashMap<>();
        Map<String,RuntimeTypeRelations.CaptureWitness> witnesses=null;
        for(int i=0;i<Math.min(args.size(),target.method.getParameters().size());i++){
            DataOrigin origin=args.get(i);if(origin==null)continue;
            VariableTree param=target.method.getParameters().get(i);String targetType=target.types.isEmpty()?flowDeclaredType(target.type,target.method,variableType(param)):invocations.resolveType(target.type,variableType(param),target.types);if(targetType==null)continue;
            if(origin.entityBody!=null){
                if(!entityCompatible(target.type.u,variableType(param),origin))continue;
            }else{
                Unit originScope=origin.scope==null?target.type.u:origin.scope;
                boolean accepted=allocationUpcast(target.type,targetType,origin)
                        ||runtimeTypes.assignment(target.type.u,targetType,originScope,origin.type)==RuntimeTypeRelations.Relation.YES
                        ||compatible(origin.type,targetType)&&sameDeclaration(target.type.u,targetType,origin);
                // 실제 할당 타입의 제네릭 인자를 호출에서 고정한 캡처의 가능한 값으로만 연결한다.
                if(!accepted){
                    if(target.binding==null||targetType.indexOf('#')<0)continue;
                    if(witnesses==null)witnesses=new HashMap<>();
                    if(!runtimeTypes.capturedInput(target.type.u,targetType,originScope,origin.type,witnesses))continue;
                }
            }
            supplied.put(param.getName().toString(),origin);
            record(state,caller,call,origin,target.type.c.getSimpleName()+"."+target.method.getName()+"("+param.getName()+") 인자 후보",depth);
        }
        return supplied;
    }
    private CallInputFacts invocationFacts(Target target,List<DataOrigin> args,List<ValueFacts> facts,Map<String,DataOrigin> supplied,
            List<ArgumentBinding> localBindings){
        return CallInputFacts.capture(target.method.getParameters(),args,facts,supplied.keySet(),stableBooleanParameters(target.method),
                name->scalarDeclaration(target.type,TypeEnvironment.substitute(name,target.types)),localBindings);
    }
    /** Candidate bodies share the entry budget and immutable heap, not their
     * mutations. A summary is eligible only with a complete input binding. */
    private CallEffects.Outcome<DataOrigin> inspectDispatchBody(Type caller,MethodInvocationTree call,Target target,List<DataOrigin> args,List<ValueFacts> captured,Map<String,DataOrigin> values,FlowState state,int depth,boolean summarize,boolean expanded,DataOrigin receiver,List<ArgumentBinding> argumentBindings){
        if(state.limited||depth>=settings.maxCallDepth||++state.steps>settings.maxPathsPerEntry){limitFlow(state);return CallEffects.Outcome.unknown();}
        String previous=state.condition;
        String candidate="다형 호출 후보 "+semanticMethodKey(target.type,target.method);
        state.condition=previous.isEmpty()?candidate:previous+" / "+candidate;
        try{
            Map<String,DataOrigin> supplied=invocationInputs(caller,call,target,args,values,state,depth);
            boolean receiverExact=bindInvocationReceiver(target.type,target.method,receiver,values,supplied);
            CallInputFacts facts=invocationFacts(target,args,captured,supplied,
                    !expanded&&target.binding!=null?argumentBindings:Collections.emptyList());
            facts=facts.withRuntimeTypes(target.method.getParameters(),call.getArguments(),state.currentPath,expanded?args.size()-1:args.size(),argumentBindings);
            if(summarize)summarize=facts.complete&&receiverExact;
            return propagate(target.type,target.method,supplied,facts,state,depth+1,summarize,target.types,target.ownerTypes);
        }finally{state.condition=previous;}
    }
    /**
     * 유일한 Feign 직접 선언의 명시적 바인딩과 요청 원천을 연결한다.
     * 실제 주소·인코더·전송 여부는 확인하지 않는다. 미해결 계약은 다른 분석기로 넘기지 않는다.
     * @return Feign 선언 여부
     */
    private boolean feignInputs(Type caller,MethodInvocationTree call,List<DataOrigin> args,Target target,FlowState state,int depth){
        Type owner=target.type;MethodTree method=target.method;
        AnnotationTree client=owner.u.ann(owner.c.getModifiers(),"org.springframework.cloud.openfeign.FeignClient");
        if(client==null||owner.c.getKind()!=Tree.Kind.INTERFACE)return false;
        String loc=caller.u.loc(call),destination=owner.fq+"."+method.getName();
        // 사용자 구성, 상위 계약과 합성 매핑은 기본 계약으로 오인하지 않는다.
        if(arg(client,"configuration")!=null||!owner.c.getImplementsClause().isEmpty()||springRoutes.declaresMapping(owner,owner.c.getModifiers(),true)){
            state.row.add("DIAGNOSTICS","Feign 사용자 구성·상속 또는 복합 계약 미해결 / "+loc);return true;
        }
        List<Mapping> found=springRoutes.mappings(owner,method.getModifiers(),new ArrayList<>(),false);
        if(found.size()!=1||found.get(0).methods.size()!=1||found.get(0).methods.contains("ANY")){
            state.row.add("DIAGNOSTICS","Feign HTTP Method·매핑 미해결 / "+loc);return true;
        }
        Mapping mapping=found.get(0);List<String> local=paths(owner,mapping.annotation);
        String prefix=arg(client,"path")==null?"":literal(arg(client,"path"));
        if(local.size()!=1||prefix==null||!safeFeignPath(prefix)||!safeFeignPath(local.get(0))){state.row.add("DIAGNOSTICS","Feign 경로 미해결 / "+loc);return true;}
        String route=combinePath(prefix,local.get(0));Set<String> variables=new HashSet<>();
        java.util.regex.Matcher placeholders=java.util.regex.Pattern.compile("\\{([A-Za-z_][A-Za-z0-9_]*)\\}").matcher(route);
        while(placeholders.find())if(!variables.add(placeholders.group(1))){state.row.add("DIAGNOSTICS","Feign 경로 변수 중복 / "+loc);return true;}
        String residual=placeholders.replaceAll("");if(residual.indexOf('{')>=0||residual.indexOf('}')>=0){state.row.add("DIAGNOSTICS","Feign 경로 변수 형식 미지원 / "+loc);return true;}
        List<String> roles=new ArrayList<>(),names=new ArrayList<>();Set<String> bound=new HashSet<>(),pathsBound=new HashSet<>();
        for(VariableTree param:method.getParameters()){
            String role=null,name=null;int count=0;
            for(String annotation:Arrays.asList("RequestBody","RequestParam","PathVariable","RequestHeader","CookieValue","RequestPart")){
                AnnotationTree binding=owner.u.ann(param.getModifiers(),SPRING+annotation);if(binding==null)continue;count++;role=annotation;
                ExpressionTree a=arg(binding,"name"),b=arg(binding,"value");String av=literal(a),bv=literal(b);
                if(a!=null&&av==null||b!=null&&bv==null||av!=null&&!av.isEmpty()&&bv!=null&&!bv.isEmpty()&&!av.equals(bv)){count=2;break;}
                name=av!=null&&!av.isEmpty()?av:bv!=null&&!bv.isEmpty()?bv:null;
            }
            // 암시적 Body, 동적 URI, 복합 Part 및 별칭 충돌은 판단하지 않는다.
            if(count!=1||role.equals("RequestPart")||(!role.equals("RequestBody")&&(name==null||!name.matches("[A-Za-z_][A-Za-z0-9_.-]{0,79}")||!WireNamePolicy.safe(name)))){
                state.row.add("DIAGNOSTICS","Feign 명시 바인딩 미해결 / "+loc);return true;
            }
            if(role.equals("RequestBody"))name="body";
            if(!bound.add(role+":"+(role.equals("RequestHeader")?name.toLowerCase(Locale.ROOT):name))){state.row.add("DIAGNOSTICS","Feign 바인딩 중복 / "+loc);return true;}
            if(role.equals("PathVariable"))pathsBound.add(name);roles.add(role);names.add(name);
        }
        if(!variables.equals(pathsBound)){state.row.add("DIAGNOSTICS","Feign 경로 변수와 바인딩 불일치 / "+loc);return true;}
        String url=literal(arg(client,"url")),sanitized=safeAddress(url);
        String endpoint=mapping.methods.get(0)+" "+route+(sanitized.isEmpty()?"":" / 주소 후보 "+sanitized);
        state.row.put("EXT_USED","Y");state.row.add("EXTERNAL",destination+" / "+endpoint+" / Feign 선언 후보; 실제 주소·인코더·송신 미확인 / "+loc);
        if(!schemeLabel(url).isEmpty())state.row.add("TRANSPORT",destination+" / "+schemeLabel(url)+" 주소 선언 / 실제 연결·TLS 미확인 / "+owner.u.loc(client));
        if(method.getReturnType()!=null&&!method.getReturnType().toString().equals("void"))state.row.add("EXT_IN",destination+" / 선언 반환 타입 "+method.getReturnType()+" / 실제 수신 필드·값·직렬화 미확인 / "+owner.u.loc(method));
        for(int i=0;i<args.size();i++){
            DataOrigin o=args.get(i);if(o==null||!compatible(o.type,owner.u.resolve(variableType(method.getParameters().get(i))))||!immutable(o.type)&&!o.type.equals("byte[]"))continue;
            String field=roles.get(i)+"("+names.get(i)+")";
            record(state,caller,call,o,destination+" "+field,depth);
            state.row.add("EXT_OUT",o.path+" / "+o.protection()+" → "+destination+" / "+endpoint+" / "+field+" / 실제 송신 필드·보호 미확인 / "+loc+conditionSuffix(state));
            if(!state.currentPath.uncertainReachability&&o.personal&&o.retainsClassification())state.row.put("EXT_PRIV","Y");
        }
        return true;
    }
    /** 정적 단순 경로만 사용하고 비밀값 형태를 포함한 경로는 제외한다. */
    private static boolean safeFeignPath(String path){return RouteSafety.safe(path,256)&&path.matches("[A-Za-z0-9_./{}-]*")&&!path.contains("..")&&RouteSafety.safeFeignSegments(path);}
    /** JdbcOperations의 명시 String SQL + 스칼라 varargs 호출만 보존한다.
     * 콜백/배열/동적 오버로드는 위치를 추측하지 않는다. SQL은 선언 단계에서 단 한 번 파싱한다.
     */
    private void jdbcArguments(Type t,MethodTree m,MethodInvocationTree call,String type,String name,List<DataOrigin> args,FlowState state,int depth){
        if(!Arrays.asList("org.springframework.jdbc.core.JdbcTemplate","org.springframework.jdbc.core.JdbcOperations").contains(type)||
                !Arrays.asList("update","queryForList","queryForObject").contains(name)||args.size()<2)return;
        if(!(call.getArguments().get(0) instanceof LiteralTree)||!(((LiteralTree)call.getArguments().get(0)).getValue() instanceof String))return;
        int start=1;
        if(!name.equals("update")&&call.getArguments().get(1) instanceof MemberSelectTree&&((MemberSelectTree)call.getArguments().get(1)).getIdentifier().contentEquals("class"))start=2;
        if(name.equals("queryForObject")&&start!=2)return;
        if(args.size()<=start)return;
        // null/배열/콜백 또는 타입 미확정 인자를 만나면 전체 호출의 위치 매핑을 보류한다.
        for(int i=start;i<args.size();i++){
            DataOrigin origin=args.get(i);ExpressionTree expression=call.getArguments().get(i);
            if(origin!=null){if(!immutable(origin.type)&&!origin.type.equals("byte[]"))return;}
            else if(!(expression instanceof LiteralTree)||((LiteralTree)expression).getValue()==null)return;
        }
        String sqlId=sqlCallId(t,m,call);
        for(int i=start;i<args.size();i++){
            DataOrigin origin=args.get(i);if(origin==null)continue;
            JdbcArgumentFact fact=new JdbcArgumentFact(sqlId,origin.path,origin.type,origin.protection(),state.condition,t.u.loc(call),
                    i-start+1,args.size()-start,depth,origin.personalPlaintext()&&state.currentPath!=null&&!state.currentPath.uncertainReachability,
                    state.row.requestFields.getOrDefault(origin.identity,""));
            if(state.row.jdbcArguments.stream().noneMatch(a->a.sqlId.equals(fact.sqlId)&&a.position==fact.position&&a.fieldId.equals(fact.fieldId)&&a.path.equals(fact.path)&&a.protection.equals(fact.protection)&&a.condition.equals(fact.condition)))state.row.jdbcArguments.add(fact);
        }
    }
    private EvaluatedValue<DataOrigin> prepareJdbc(Type owner,MethodTree method,MethodInvocationTree call,DataOrigin receiver,
                                                   List<DataOrigin> args,FlowState state,Map<String,DataOrigin> roots,OriginDomain adapter,
                                                   String factory,int depth){
        if(state.currentPath==null)return null;
        SqlLexicalInput sql=null;
        try{sql=SqlLexicalInput.read(sourceString(owner,method,call.getArguments().get(0)));}
        catch(SqlAnalysisLimit limit){/* 정적 SQL 분석에서 보고하며 준비 핸들의 호출 근거는 보존한다. */}
        int count=sql==null?-1:(int)sql.tokens.stream().filter(SqlLexicalInput::positional).count();
        if(count>128)count=-1;
        evaluateSinkCoverage(call,call.getArguments(),args,JdbcApi.CONNECTION,factory,state);
        if(args.get(0)!=null)SinkFlowAnalyzer.argument(settings,sinkSite(state,owner,method,call),args.get(0),SinkCatalog.Kind.DB,
                0,JdbcApi.CONNECTION,factory,depth);
        String id=sqlCallId(owner,method,call);
        invalidateMutable(call,roots,args,receiver,state,owner.u.loc(call));
        DataOrigin handle=DataOrigin.prepared(new JdbcApi.Prepared(id,count),owner.u,
                factory.equals("prepareCall")?JdbcApi.CALLABLE:JdbcApi.PREPARED);
        if(!state.currentPath.values.register(handle,Collections.emptyMap()))return null;
        observeSql(owner,method,call,state,id,SqlCallFact.Phase.PREPARE,0);
        return adapter.unknownCallExit(call,new EvaluatedValue<>(handle,new ValueFacts(false,null,ReferenceValue.NON_NULL,null)));
    }

    /** 같은 핸들의 정상 바인딩 경로에서만 위치 슬롯을 갱신한다. DB 실행 및 반환은 외부 미확정이다. */
    private EvaluatedValue<DataOrigin> preparedJdbc(Type owner,MethodTree method,MethodInvocationTree call,DataOrigin receiver,String name,
            ValueEvaluator.CallOperands<DataOrigin,StandardReceiver.Factory> operands,FlowState state,OriginDomain adapter,int depth){
        FlowPath<DataOrigin> current=state.currentPath;
        JdbcApi.Prepared plan=receiver.prepared;
        List<DataOrigin> arguments=operands.arguments;
        if(arguments.isEmpty()&&Arrays.asList("execute","executeQuery","executeUpdate","executeLargeUpdate").contains(name)){
            observeSql(owner,method,call,state,plan.sqlId,SqlCallFact.Phase.CONSUME,0);
            state.row.put("DB_USED","Y");
            Set<String> slots=current.values.knownSlots(receiver.identity);
            if(slots!=null&&slots.size()==plan.parameters){
                for(int i=1;i<=plan.parameters;i++){
                    DataOrigin data=current.values.slotPacket(receiver.identity,Integer.toString(i)).origin;
                    if(data!=null)state.row.jdbcArguments.add(new JdbcArgumentFact(plan.sqlId,data.path,data.type,data.protection(),
                            state.condition,owner.u.loc(call),i,plan.parameters,depth,data.personalPlaintext()&&!current.uncertainReachability,
                            state.row.requestFields.getOrDefault(data.identity,"")));
                }
            }
            EvaluatedValue<DataOrigin> exit=adapter.unknownCallExit(call,EvaluatedValue.unknown());
            // 정상 실행은 바인딩을 유지한다. 예외 경로에서만 수신자 슬롯 근거를 폐기한다.
            if(adapter.branches!=null)for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:adapter.branches)
                if(branch.path.terminal())state.invalidateHeap(branch.path.values,Collections.singleton(receiver));
            return exit;
        }
        if(arguments.isEmpty()&&name.equals("clearParameters")){
            EvaluatedValue<DataOrigin> exit=adapter.unknownCallExit(call,EvaluatedValue.unknown());
            if(adapter.branches!=null)for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:adapter.branches){
                state.bind(branch.path);
                if(branch.path.terminal())state.invalidateHeap(branch.path.values,Collections.singleton(receiver));
                else for(int i=1;i<=plan.parameters;i++)
                    state.writeSlot(branch.path.values,receiver,Integer.toString(i),null,ValueFacts.UNKNOWN);
            }
            state.bind(current);
            return exit;
        }
        String type=JdbcApi.bindingType(name);
        if(type==null||arguments.size()!=2)return null;
        Integer position=IntegralSemantics.exact(operands.facts.get(0));
        if(position==null||position<1||position>plan.parameters)return null;
        DataOrigin source=arguments.get(1);
        EvaluatedValue<DataOrigin> value=new EvaluatedValue<>(source,operands.facts.get(1));
        if(!SlotExecution.known(value)||source!=null&&runtimeTypes.assignment(owner.u,type,source.scope==null?owner.u:source.scope,source.type)
                !=RuntimeTypeRelations.Relation.YES)return null;
        observeSql(owner,method,call,state,plan.sqlId,SqlCallFact.Phase.BIND,position);
        EvaluatedValue<DataOrigin> output=adapter.unknownCallExit(call,EvaluatedValue.unknown());
        storeOnNormalCall(state,adapter,receiver,Integer.toString(position),type,value);
        return output;
    }
    private String sqlCallId(Type owner,MethodTree method,MethodInvocationTree call){
        return StableId.of("SQL",semanticMethodKey(owner,method)+":SQL:"+structuralCallIndex(method,call));
    }
    private void observeSql(Type owner,MethodTree method,MethodInvocationTree call,FlowState state,String sqlId,
                            SqlCallFact.Phase phase,int position){
        if(state.currentPath==null||state.currentPath.terminal()||!state.currentPath.feasible())return;
        String site=semanticMethodKey(owner,method)+":"+structuralCallIndex(method,call);
        state.row.observeSql(new SqlCallFact(sqlId,phase,site,owner.u.loc(call),state.condition,position));
    }
    /** 외부 호출의 정상 경로에만 저장을 반영하고 실패 경로의 이전 슬롯 근거는 폐기한다. */
    private static void storeOnNormalCall(FlowState state,OriginDomain adapter,DataOrigin receiver,String slot,
                                          String type,EvaluatedValue<DataOrigin> value){
        FlowPath<DataOrigin> current=state.currentPath;
        if(adapter.branches!=null)for(BranchValue<FlowPath<DataOrigin>,DataOrigin> branch:adapter.branches){
            state.bind(branch.path);
            if(branch.path.terminal())state.invalidateHeap(branch.path.values,Collections.singleton(receiver));
            else if(SlotExecution.write(state,branch.path.values,receiver,slot,type,value,input->true)==null)
                state.invalidateHeap(branch.path.values,Collections.singleton(receiver));
        }
        state.bind(current);
    }
    /** 실제 인자 원천과 명시 @Param을 연결한다. Java Bean 경로와 JSON 이름을 혼동하지 않는다. */
    private void mapperInputs(Type caller,MethodTree callerMethod,MethodInvocationTree call,List<DataOrigin> args,Target target,FlowState state,int depth){
        if(target.type.c.getKind()!=Tree.Kind.INTERFACE||target.method.getBody()!=null)return;
        String namespace=target.type.fq+"."+target.method.getName();
        state.row.reachedContracts.add(methodKey(target.type,target.method));
        state.row.reachedContracts.add(StableId.of("SQL_CONTRACT",target.type.u.module,target.type.u.file.scope.name(),namespace));
        String callId=StableId.of("CALL",StableId.of("SYMBOL",semanticMethodKey(caller,callerMethod)),StableId.of("SYMBOL",semanticMethodKey(target.type,target.method)),Integer.toString(structuralCallIndex(callerMethod,call)));
        MapperCallAssessment assessment=state.row.mapperCallSites.get(callId);Set<String> known=new HashSet<>();
        if(assessment==null)state.row.mapperTraceIncomplete=true;
        AnnotationTree query=target.type.u.ann(target.method.getModifiers(),"org.springframework.data.jpa.repository.Query");
        ExpressionTree nativeQuery=arg(query,"nativeQuery");
        String jpaSqlId=query==null?"":StableId.of("SQL",semanticMethodKey(target.type,target.method)
                +(nativeQuery instanceof LiteralTree&&Boolean.TRUE.equals(((LiteralTree)nativeQuery).getValue())?":JPA":":JPQL"));
        List<String> aliases=new ArrayList<>();Set<String> seen=new HashSet<>();
        for(VariableTree param:target.method.getParameters()){
            boolean jpa=query!=null;
            AnnotationTree ann=target.type.u.ann(param.getModifiers(),jpa?"org.springframework.data.repository.query.Param":"org.apache.ibatis.annotations.Param");
            String alias=literal(arg(ann,"value"));
            if(alias!=null&&(!alias.matches("[A-Za-z_][A-Za-z0-9_]{0,63}")||!WireNamePolicy.safe(alias)||!seen.add(alias))){if(assessment!=null)assessment.observe(Collections.emptySet());return;}
            aliases.add(alias);
        }
        for(int i=0;i<args.size();i++){
            DataOrigin origin=args.get(i);String alias=aliases.get(i);VariableTree param=target.method.getParameters().get(i);
            if(origin==null){
                String literalType=literalArgumentType(call.getArguments().get(i));
                if(alias!=null&&literalType!=null&&compatible(literalType,target.type.u.resolve(variableType(param))))known.add(alias);
                continue;
            }
            if(!compatible(origin.type,target.type.u.resolve(variableType(param)))||!sameDeclaration(target.type.u,target.type.u.resolve(variableType(param)),origin))continue;
            if(query!=null&&immutable(origin.type)){
                    state.row.jdbcArguments.add(new JdbcArgumentFact(jpaSqlId,
                            origin.path,origin.type,origin.protection(),state.condition,caller.u.loc(call),i+1,args.size(),depth,
                            origin.personalPlaintext()&&state.currentPath!=null&&!state.currentPath.uncertainReachability,
                            state.row.requestFields.getOrDefault(origin.identity,"")));
            }
            if(alias==null)continue;
            Map<String,DataOrigin> bindings=new LinkedHashMap<>();
            if(immutable(origin.type)||origin.type.equals("byte[]"))bindings.put(alias,origin);
            else if(origin.structured||origin.localFields!=null){
                // 호출에 전달된 참조는 그대로 유지하고, 다른 인자 평가가 반영된 Heap에서 그 슬롯을 읽는다.
                DataOrigin current=state.currentPath==null?null:origin.localFields==null
                        ?state.currentPath.values.current(origin):state.currentPath.values.currentAllocation(origin);
                if(current!=null)beanOrigins(current,alias,bindings,new HashSet<>(),state,0);
                else state.row.add("DIAGNOSTICS","Mapper 복합 인자의 현재 객체 상태 미해결 / "+caller.u.loc(call));
            }
            for(Map.Entry<String,DataOrigin> binding:bindings.entrySet()){
                known.add(binding.getKey());
                String location=caller.u.loc(call);
                MapperInput input=new MapperInput(namespace,methodKey(target.type,target.method),target.type.u.module,target.type.u.file.scope,
                        binding.getKey(),binding.getValue(),location,state.condition,depth,
                        state.currentPath!=null&&!state.currentPath.uncertainReachability,
                        state.row.requestFields.getOrDefault(binding.getValue().identity,""));
                if(state.row.mapperInputs.stream().noneMatch(x->x.namespace.equals(input.namespace)&&x.methodKey.equals(input.methodKey)&&x.parameter.equals(input.parameter)&&x.path.equals(input.path)&&x.protection.equals(input.protection)&&x.evidence.equals(input.evidence)&&x.condition.equals(input.condition))){
                    state.row.mapperInputs.add(input);record(state,caller,call,binding.getValue(),namespace+" @Param("+binding.getKey()+")",depth);
                }
            }
        }
        if(assessment!=null)assessment.observe(known);
    }
    /** 단순 Bean의 공개 필드 또는 직접 getter로 확인된 실제 Java 속성 경로만 수집한다. */
    private void beanOrigins(DataOrigin object,String alias,Map<String,DataOrigin> output,Set<String> active,FlowState state,int depth){
        if(depth>=6||output.size()>=128||state.steps>=settings.maxPathsPerEntry){limitFlow(state);return;}
        if(!active.add(object.type))return;
        try{
            List<Type> choices=scopedTypes(object.scope,object.type);if(choices==null||choices.size()!=1)return;Type owner=choices.get(0);
            if(owner.c.getMembers().size()>256){limitFlow(state);return;}
            for(Tree node:owner.c.getMembers()){
                if(!(node instanceof VariableTree))continue;
                if(++state.steps>settings.maxPathsPerEntry||output.size()>=128){limitFlow(state);return;}
                VariableTree field=(VariableTree)node;String name=field.getName().toString();
                if(!name.matches("[a-z][a-z0-9_]*(?:[A-Z][A-Za-z0-9_]*)?")||name.length()>64||!WireNamePolicy.safe(name))continue;
                String suffix=Character.toUpperCase(name.charAt(0))+name.substring(1),get="get"+suffix,is="is"+suffix;
                boolean hasGet=false,hasIs=false;
                for(Tree member:owner.c.getMembers())if(member instanceof MethodTree&&((MethodTree)member).getParameters().isEmpty()){
                    String method=((MethodTree)member).getName().toString();if(method.equals(get))hasGet=true;if(method.equals(is))hasIs=true;
                }
                if(hasGet&&hasIs)continue;
                DataOrigin declared=requestField(object,name,false);
                ObjectLayoutIndex.Accessor accessor=hasGet||hasIs?requestAccessor(owner,object,hasGet?get:is):null;
                DataOrigin actual=hasGet||hasIs?readRequestAccessor(object,accessor):requestField(object,name,true);
                if(declared==null||actual==null||!DataOrigin.same(declared,actual)||hasIs&&!compatible(actual.type,"boolean")&&!compatible(actual.type,"Boolean"))continue;
                String path=alias+"."+name;
                if(immutable(actual.type)||actual.type.equals("byte[]"))output.put(path,actual);
                else beanOrigins(actual,path,output,active,state,depth+1);
            }
        }finally{active.remove(object.type);}
    }
    /** 등록된 외부 보호 함수의 직접 단일 인자 호출만 모델링한다. 실제 소스 구현과 모호한 타입은 우선한다. */
    private DataOrigin registeredTransform(Type t,MethodInvocationTree call,Map<String,String> receivers,List<DataOrigin> args,Target declared,FlowState state){
        if(settings.transforms.isEmpty()||args.size()!=1||args.get(0)==null||localObject(args.get(0))||!(call.getMethodSelect() instanceof MemberSelectTree))return null;
        MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();String receiver=select.getExpression().toString(),owner=receivers.get(receiver),invocation="instance";
        if(owner==null){
            // 복합 수신자와 추정 패키지에는 사용자 정책을 적용하지 않는다.
            if(!(select.getExpression() instanceof IdentifierTree)&&!(select.getExpression() instanceof MemberSelectTree))return null;
            // 지역 변수/필드로 시작하는 멤버 체인은 패키지명으로 간주하지 않는다.
            String first=receiver.split("\\.",2)[0];if(receivers.containsKey(first))return null;
            String resolved=t.u.resolve(receiver);if(!t.u.imports.containsValue(resolved)&&!receiver.equals(resolved))return null;
            owner=resolved;invocation="static";
        }
        if(owner.indexOf('.')<0||!scopedTypes(t.u,owner).isEmpty()&&declared==null)return null;
        for(Settings.TransformRule rule:settings.transforms)if(rule.matches(owner,select.getIdentifier().toString(),args.get(0).type,invocation)){
            if(declared!=null&&(!compatible(rule.inputType,declared.type.u.resolve(variableType(declared.method.getParameters().get(0))))||declared.method.getReturnType()==null||!compatible(rule.returnType,declared.type.u.resolve(declared.method.getReturnType().toString()))))return null;
            DataOrigin out=args.get(0).registered(rule);recordTransform(state,t,call,out,owner+"."+rule.method);return out;
        }
        return null;
    }
    private static boolean localCipher(DataOrigin source){
        return source!=null&&source.localFields!=null&&"LOCAL_CIPHER".equals(source.path)&&"javax.crypto.Cipher".equals(source.type);
    }
    private static boolean cipherFactoryOperands(MethodInvocationTree site,OriginDomain adapter){
        List<? extends ExpressionTree> arguments=site.getArguments();
        if(!site.getTypeArguments().isEmpty()||arguments.isEmpty()||arguments.size()>2)return false;
        ExpressionTree transformation=arguments.get(0);
        String type=adapter.declaredScalarType(transformation);
        if(literal(transformation)==null&&!Arrays.asList("String","java.lang.String").contains(type))return false;
        if(arguments.size()==1)return true;
        ExpressionTree provider=arguments.get(1);
        return literal(provider)!=null||Arrays.asList("String","java.lang.String","java.security.Provider")
                .contains(adapter.declaredScalarType(provider));
    }
    private static boolean cipherInitOperands(MethodInvocationTree site,OriginDomain adapter){
        List<? extends ExpressionTree> arguments=site.getArguments();
        if(!site.getTypeArguments().isEmpty()||arguments.size()<2||arguments.size()>4)return false;
        String key=adapter.declaredScalarType(arguments.get(1));
        if(!Arrays.asList("java.security.Key","javax.crypto.SecretKey","javax.crypto.spec.SecretKeySpec",
                "java.security.PrivateKey","java.security.PublicKey","java.security.cert.Certificate","java.security.cert.X509Certificate")
                .contains(key))return false;
        if(arguments.size()==2)return true;
        String third=adapter.declaredScalarType(arguments.get(2));
        if(arguments.size()==3&&"java.security.SecureRandom".equals(third))return true;
        if(!Arrays.asList("java.security.AlgorithmParameters","java.security.spec.AlgorithmParameterSpec",
                "javax.crypto.spec.IvParameterSpec","javax.crypto.spec.GCMParameterSpec").contains(third))return false;
        return arguments.size()==3||"java.security.SecureRandom".equals(adapter.declaredScalarType(arguments.get(3)));
    }
    /** 표준 상수 또는 실행 경로에서 이미 확정된 초기화 인자만 사용한다. */
    private Integer cipherMode(Type owner,MethodTree method,ExpressionTree expression,ValueFacts facts,Map<String,String> receivers){
        expression=PathValueSemantics.unwrap(expression);
        if(expression instanceof MemberSelectTree){
            MemberSelectTree member=(MemberSelectTree)expression;
            MethodLexicalIndex lexical=lexicalIndex(owner,method);
            String type=StandardReceiver.staticType(member.getExpression(),name->receivers.containsKey(name)||lexical.typeShadowed(name),
                    name->lexicalStandardType(owner,method,lexical,name));
            if("javax.crypto.Cipher".equals(type)&&scopedTypes(owner.u,type).isEmpty()){
                if(member.getIdentifier().equals("ENCRYPT_MODE"))return 1;
                if(member.getIdentifier().equals("DECRYPT_MODE"))return 2;
            }
        }
        Integer constant=IntegralSemantics.exact(facts);
        return Integer.valueOf(1).equals(constant)||Integer.valueOf(2).equals(constant)?constant:null;
    }
    /** 실제 입력 원천과 알려진 위험 목적지를 연결한다. 검증 누락 자체를 확정 결함으로 승격하지 않는다. */
    private void evaluateSinkCoverage(Tree call,List<? extends ExpressionTree> expressions,List<DataOrigin> origins,String type,String method,FlowState state){
        if(state.currentPath!=null&&state.currentPath.terminal())return;
        List<SinkFlowAnalyzer.ArgumentEvidence> args=new ArrayList<>();
        for(int i=0;i<origins.size();i++){
            args.add(new SinkFlowAnalyzer.ArgumentEvidence(origins.get(i),literalArgumentType(expressions.get(i))));
        }
        Map<String,Boolean> coverage=SinkFlowAnalyzer.coverage(type,method,args);
        if(state.currentPath!=null&&state.currentPath.uncertainReachability)coverage.replaceAll((rule,evaluated)->false);
        sinkRuleCoverage.evaluate(call,state.row,coverage);
    }
    private static String literalArgumentType(ExpressionTree expression){
        while(expression instanceof ParenthesizedTree)expression=((ParenthesizedTree)expression).getExpression();
        if(!(expression instanceof LiteralTree))return null;Object value=((LiteralTree)expression).getValue();
        if(value instanceof String)return "String";if(value instanceof Boolean)return "boolean";if(value instanceof Character)return "char";if(value instanceof Integer)return "int";if(value instanceof Long)return "long";if(value instanceof Float)return "float";if(value instanceof Double)return "double";return null;
    }
    private SinkFlowAnalyzer.Site sinkSite(FlowState state,Type t,MethodTree m,Tree call){
        MethodInvocationTree invocation=call instanceof MethodInvocationTree?(MethodInvocationTree)call:null;
        return new SinkFlowAnalyzer.Site(state.row,t.u.loc(call),semanticMethodKey(t,m),call.getKind().toString(),structuralNodeIndex(m,call),invocation==null?-1:structuralCallIndex(m,invocation),invocation==null?0:invocation.getArguments().size(),scope(t,m),state.condition,state.currentPath==null||!state.currentPath.uncertainReachability,(origin,destination,depth)->record(state,t,call,origin,destination,depth));
    }
    /** Resolve a supported allocation layout, without re-scanning its declaration. */
    private Type localClass(Unit unit,String type){ObjectLayoutIndex.Layout layout=objectLayouts.allocation(unit,type);return layout==null?null:layout.owner;}
    private ObjectLayoutIndex.Slot localSlot(DataOrigin object,String name){ObjectLayoutIndex.Layout layout=objectLayouts.allocation(object.scope,object.type);return layout==null?null:layout.slot(name);}
    private VariableTree localField(DataOrigin object,String name){ObjectLayoutIndex.Slot slot=localSlot(object,name);return slot==null?null:slot.declaration;}
    /** 생성 선언을 고정한 뒤 현재 프레임의 타입 인자를 Heap 레이아웃과 변환에 적용한다. */
    private ResolvedConstruction resolveConstruction(Type caller,MethodTree method,NewClassTree creation,FlowPath<DataOrigin> path){
        MethodLexicalIndex lexical=lexicalIndex(caller,method);
        Map<String,String> receivers=path==null?lexical.at(creation):path.receivers;
        Map<String,String> variables=invocations.declarationVariables(caller,method);
        Map<String,String> declared=variables.isEmpty()?receivers:lexical.declarationTypesAt(creation,receivers);
        InvocationResolver.Creation chosen=invocations.construction(caller,method,methodShape(method),creation,declared,variables,lexical);
        if(chosen==null)return null;
        Map<String,String> replacements=path==null?Collections.emptyMap():invocations.runtimeArguments(caller,method,receivers,path.typeBindings);
        String concrete=InvocationResolver.substitute(chosen.type,replacements);
        ObjectLayoutIndex.Layout layout=objectLayouts.allocation(caller.u,concrete);
        return layout==null||layout.owner!=chosen.selection.owner?null:new ResolvedConstruction(layout,chosen.selection.instantiate(replacements));
    }
    private Map<String,String> delegationOwner(Type source,Type target){
        Map<String,String> scope=invocations.declarationOwnerVariables(source);
        if(source==target)return scope;
        Tree parent=source.c.getExtendsClause();
        return parent==null?null:TypeEnvironment.owner(target,invocations.resolveType(source,parent.toString(),scope));
    }
    private final Map<Type,MethodTree> initializationPlans=new IdentityHashMap<>();
    private MethodTree initializationPlan(Type owner){return initializationPlans.computeIfAbsent(owner,InitializationPlan::of);}
    private void executeBodyScope(Type owner,MethodTree method,FlowState state){
        Map<String,String> outer=invocations.declarationOwnerVariables(owner);
        Map<String,String> bindings=invocations.declarationVariables(owner,method);
        Map<String,DataOrigin> inputs=Collections.emptyMap();
        if(!method.getModifiers().getFlags().contains(Modifier.STATIC)
                &&(owner.c.getKind()==Tree.Kind.CLASS||owner.c.getKind()==Tree.Kind.RECORD)){
            String type=outer.isEmpty()?owner.fq:owner.fq+"<"+String.join(",",outer.values())+">";
            ObjectLayoutIndex.Layout layout=objectLayouts.allocation(owner.u,type);
            if(layout!=null&&layout.storage.values().stream().allMatch(slot->RuntimeTypeRelations.primitive(slot.type))){
                DataOrigin receiver=new DataOrigin("RECEIVER",type,Protection.UNKNOWN,Collections.emptyList(),null,false,null,Collections.emptyMap(),owner.u);
                Map<String,ValueFacts> values=new LinkedHashMap<>();
                for(ObjectLayoutIndex.Slot slot:layout.storage.values())
                    values.put(slot.key,new ValueFacts(false,IntegralRange.bounds(slot.type),null,null).typed(slot.type));
                IdentityHeap<DataOrigin>.Roots heap=OriginValueAdapter.DOMAIN.heap().roots(Collections.emptyMap());
                if(!heap.register(receiver,values)){state.markIncomplete();return;}
                heap.put("this",receiver);
                inputs=heap;
            }
        }
        propagate(owner,method,inputs,CallInputFacts.EMPTY,state,0,false,bindings,outer);
    }
    private void executeImplicitInitializerScope(Type owner){
        ObjectLayoutIndex.Layout layout=objectLayouts.allocation(owner.u,owner.fq);
        if(layout==null||layout.unknownStaticInitializer||!layout.components.isEmpty())return;
        MethodTree method=initializationPlan(owner);
        FlowState state=new FlowState(new SemanticEntry(owner.fq,"UNLINKED","초기화 종료 대조"));
        state.bind(new FlowPath<>(OriginValueAdapter.DOMAIN,Collections.emptyMap(),Collections.emptyMap(),""));
        ConstructorResolver.Selection constructor=ConstructorResolver.implicit(owner,
                new InvocationApplicability.Binding(Collections.emptyList(),null),Collections.emptyMap());
        try{
            localConstruction(owner,method,method,Collections.emptyList(),Collections.emptyList(),state,0,
                    new ResolvedConstruction(layout,constructor));
        }catch(java.util.concurrent.CancellationException cancelled){
            throw cancelled;
        }catch(MethodLexicalIndex.Limit limit){
            flowCoverage.unavailableInitializer(owner.c,MethodExecutionEngine.Evidence.LIMIT);
        }catch(RuntimeException|StackOverflowError failure){
            flowCoverage.unavailableInitializer(owner.c,MethodExecutionEngine.Evidence.ERROR);
        }
    }
    private List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> localConstruction(Type caller,MethodTree method,NewClassTree creation,List<EvaluatedValue<DataOrigin>> args,FlowState state,int depth,ResolvedConstruction selected){
        return localConstruction(caller,method,creation,creation.getArguments(),args,state,depth,selected);
    }
    /** 생성자 루트는 독립적으로 수집된 선언의 모든 입력으로 실제 할당 경로를 실행한다. */
    private void executeConstructorScope(Type owner,MethodTree method,FlowState state){
        Map<String,String> outer=invocations.declarationOwnerVariables(owner);
        Map<String,String> bindings=invocations.declarationVariables(owner,method);
        String concrete=outer.isEmpty()?owner.fq:owner.fq+"<"+String.join(",",outer.values())+">";
        ObjectLayoutIndex.Layout layout=objectLayouts.allocation(owner.u,concrete);
        if(layout==null||layout.owner!=owner||layout.unknownStaticInitializer)return;
        List<String> types=new ArrayList<>();
        List<EvaluatedValue<DataOrigin>> args=new ArrayList<>();
        for(VariableTree parameter:method.getParameters()){
            String type=invocations.resolveType(owner,variableType(parameter),bindings);
            if(type==null)return;
            types.add(type);
            String primitive=RuntimeTypeRelations.primitive(type)?type:null;
            args.add(new EvaluatedValue<>(null,new ValueFacts(false,IntegralRange.bounds(type),null,null).typed(primitive)));
        }
        ConstructorResolver.Selection selection=ConstructorResolver.explicit(new Target(owner,method,bindings)
                .selected(0,new InvocationApplicability.Binding(types,null)));
        state.bind(new FlowPath<>(OriginValueAdapter.DOMAIN,Collections.emptyMap(),Collections.emptyMap(),""));
        localConstruction(owner,method,method,Collections.emptyList(),args,state,0,new ResolvedConstruction(layout,selection));
    }
    private List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> localConstruction(Type caller,MethodTree method,Tree creation,
            List<? extends ExpressionTree> operandSites,List<EvaluatedValue<DataOrigin>> args,FlowState state,int depth,ResolvedConstruction selected){
        ObjectLayoutIndex.Layout layout=selected.layout;if(state.currentPath==null)return null;
        Type owner=layout.owner;FlowPath<DataOrigin> input=state.currentPath;
        ConstructorResolver.Selection selection=selected.selection;
        if(selection.kind==ConstructorResolver.Kind.UNRESOLVED||layout.unknownStaticInitializer)return null;
        if(depth>=settings.maxCallDepth){limitFlow(state);input.abort();return Collections.singletonList(new BranchValue<>(input,null,ValueFacts.UNKNOWN));}
        ExecutionContext<DataOrigin>.Frame saved=state.enter("ALLOCATION "+methodKey(caller,method)+":"+creation.offset());
        if(saved==null){input.abort();state.unknownEffect();return Collections.singletonList(new BranchValue<>(input,null,ValueFacts.UNKNOWN));}
        try{
            DataOrigin object=new DataOrigin("LOCAL-"+state.steps,layout.concrete,Protection.UNKNOWN,Collections.emptyList(),null,false,null,Collections.emptyMap(),owner.u);
            AllocationExecution<DataOrigin> execution=new AllocationExecution<>(invocations,new AllocationExecution.Domain<DataOrigin>(){
                public Map<String,String> declaredTypes(Type target,MethodTree ctor){return JavaAnalysisSession.this.declaredTypes(target,ctor);}
                public MethodShape shape(MethodTree ctor){return methodShape(ctor);}
                public List<FlowPath<DataOrigin>> body(ObjectLayoutIndex.Layout target,MethodTree ctor,List<? extends StatementTree> statements,FlowPath<DataOrigin> path){
                    state.bind(path);state.execution=executionEngine(target.owner,ctor,state,depth+1);
                    return state.execution.run(statements,Collections.singletonList(path),0);
                }
                public long effectEpoch(){return state.unresolvedEffects;}
                public boolean incomplete(){return state.limited||state.flowIncomplete;}
                public void observeConstructor(MethodTree ctor,List<FlowPath<DataOrigin>> exits,boolean incomplete){
                    MethodExecutionEngine.Evidence evidence=MethodExecutionEngine.evidence(exits,incomplete,state.limited);
                    flowCoverage.observe(ctor,evidence);
                    if(creation==method&&ctor==method)state.entryExit=evidence;
                }
                public void observeInitializer(ObjectLayoutIndex.Layout layout,List<FlowPath<DataOrigin>> exits,boolean incomplete){flowCoverage.observeInitializer(layout.owner.c,MethodExecutionEngine.evidence(exits,incomplete,state.limited));}
                public void observeDelegation(MethodInvocationTree site,Tree declaration,List<FlowPath<DataOrigin>> exits,boolean incomplete){
                    MethodExecutionEngine.Evidence evidence=MethodExecutionEngine.evidence(exits,incomplete,state.limited);
                    callSiteCoverage.observeExecution(site,declaration,evidence);
                    if(creation==method&&state.closedCallWitnesses!=null&&declaration!=null
                            &&site==AllocationExecution.delegation(method)&&!evidence.unresolved())state.closedCallWitnesses.add(site);
                }
                public ConstructorResolver.Selection select(ObjectLayoutIndex.Layout target,ObjectLayoutIndex.Layout from,MethodTree ctor,List<? extends ExpressionTree> operands,List<Tree> typeArguments,FlowPath<DataOrigin> path){
                    MethodLexicalIndex lexical=lexicalIndex(from.owner,ctor);
                    Map<String,String> variables=invocations.declarationVariables(from.owner,ctor);
                    MethodInvocationTree site=AllocationExecution.delegation(ctor);
                    Map<String,String> inputs=variables.isEmpty()||site==null?path.receivers:lexical.declarationTypesAt(site,path.receivers);
                    Map<String,String> owner=variables.isEmpty()?target.typeBindings:delegationOwner(from.owner,target.owner);
                    return ConstructorResolver.select(target.owner,from.owner,operands,inputs,invocations,target!=from,owner,
                            ConstructorResolver.explicitTypes(invocations,from.owner,typeArguments,variables),variables,lexical)
                            .instantiate(invocations.runtimeArguments(from.owner,ctor,path.receivers,path.typeBindings));
                }
                public List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> operand(ObjectLayoutIndex.Layout target,MethodTree ctor,ExpressionTree site,String type,FlowPath<DataOrigin> path){
                    state.bind(path);state.execution=executionEngine(target.owner,ctor,state,depth+1);OriginDomain adapter=new OriginDomain(target.owner,ctor,path.values,path.receivers,state,depth+1);adapter.branching=true;
                    return new ValueEvaluator<>(adapter).evaluateConvertedBranches(site,path,scalarDeclaration(target.owner,type));
                }
                public EvaluatedValue<DataOrigin> pack(ObjectLayoutIndex.Layout target,String array,List<EvaluatedValue<DataOrigin>> tail,FlowPath<DataOrigin> path){state.bind(path);return packArguments(target.owner,array,tail,state);}
                public MethodTree initializer(ObjectLayoutIndex.Layout target){return initializationPlan(target.owner);}
                public boolean component(ObjectLayoutIndex.Layout target,MethodTree ctor,ObjectLayoutIndex.Slot slot,EvaluatedValue<DataOrigin> value,DataOrigin receiver,FlowPath<DataOrigin> path){state.bind(path);return writeObjectSlot(receiver,slot.key,value.origin,value.facts,path.values,state,target.owner,slot.declaration,depth+1,true);}
                public boolean allow(int nesting,FlowPath<DataOrigin> path){if(nesting>=32||state.limited||++state.steps>settings.maxPathsPerEntry){limitFlow(state);return false;}return !path.values.failed();}
                public void unresolved(FlowPath<DataOrigin> path){state.bind(path);state.unknownEffect();state.markIncomplete();state.row.add("DIAGNOSTICS","객체 초기화 실행 미해결 / "+caller.u.loc(creation));}
            });
            List<BranchValue<FlowPath<DataOrigin>,DataOrigin>> exits=new ArrayList<>();
            for(FlowPath<DataOrigin> exit:execution.execute(layout,selection,operandSites,args,object,input)){
                DataOrigin result=exit.terminal()?null:exit.values.current(object);
                if(!exit.terminal()&&result==null){exit.abort();state.markIncomplete();}
                if(result!=null){state.bind(exit);for(Map.Entry<String,DataOrigin> entry:result.localFields.entrySet())record(state,caller,creation,entry.getValue(),"지역 객체 생성자 필드 "+entry.getKey(),depth);}
                exits.add(new BranchValue<>(exit,result,result==null?ValueFacts.UNKNOWN:new ValueFacts(false,null,ReferenceValue.NON_NULL,null)));
            }
            return exits;
        }finally{saved.close();}
    }
    /** 같은 객체의 지역 별칭을 한꺼번에 갱신한다. 이미 추출한 불변 스칼라는 보존한다. */
    private ObjectLayoutIndex.Layout objectStorage(DataOrigin object){return object.externalObject()?objectLayouts.resolve(object.scope,object.type):objectLayouts.allocation(object.scope,object.type);}
    private ObjectLayoutIndex.Slot objectSlot(DataOrigin object,String key){ObjectLayoutIndex.Layout layout=objectStorage(object);return layout==null?null:layout.stored(key);}
    private boolean writeObjectSlot(DataOrigin object,String name,DataOrigin value,ValueFacts facts,Map<String,DataOrigin> values,FlowState state,Type caller,Tree at,int depth,boolean initializing){
        ObjectLayoutIndex.Slot field=objectSlot(object,name);
        EvaluatedValue<DataOrigin> stored=SlotExecution.field(state,values,object,field,initializing,
                field==null?null:scalarDeclaration(field.owner,field.type),new EvaluatedValue<>(value,facts),
                origin->runtimeTypes.assignment(field.owner.u,field.type,origin.scope==null?caller.u:origin.scope,origin.type)==RuntimeTypeRelations.Relation.YES||compatible(field.type,origin.type)&&sameDeclaration(field.owner.u,field.type,origin));
        if(stored==null){invalidateObjects(values,Collections.singleton(object),state,caller.u.loc(at));return false;}
        if(value!=null)record(state,caller,at,value,(object.externalObject()?"요청 객체":"지역 객체")+" 필드 대입 "+name,depth);
        return true;
    }
    /** Direct accessors use compiled declaration slots, not a repeated syntax scan. */
    private String localGetter(Type caller,DataOrigin object,String name){
        ObjectLayoutIndex.Accessor access=readableLocalAccessor(caller,object,name);
        return access==null?null:access.slot.key;
    }
    private ObjectLayoutIndex.Accessor readableLocalAccessor(Type caller,DataOrigin object,String name){
        ObjectLayoutIndex.Layout layout=objectLayouts.allocation(object.scope,object.type);
        ObjectLayoutIndex.Accessor access=layout==null?null:layout.getter(name);
        if(access==null||!compatible(access.slot.type,access.type)||access.method!=null&&!ObjectLayoutIndex.accessible(access.owner,caller,access.method.getModifiers().getFlags()))return null;
        return access;
    }
    private String localInvocationGetter(Type caller,DataOrigin object,String name,Target target){
        ObjectLayoutIndex.Accessor access=readableLocalAccessor(caller,object,name);
        return access==null||!access.matches(target)?null:access.slot.key;
    }
    private String localSetter(Type caller,DataOrigin object,String name,Target target){
        ObjectLayoutIndex.Layout layout=objectLayouts.allocation(object.scope,object.type);
        ObjectLayoutIndex.Accessor access=layout==null?null:layout.setter(name);
        if(access==null||!access.matches(target)||!compatible(access.slot.type,access.type)||!ObjectLayoutIndex.accessible(access.owner,caller,access.method.getModifiers().getFlags()))return null;
        return access.slot.key;
    }
    /** 미확인 호출이 가변 객체를 변경할 수 있으므로 이후 원천 추론에서 해당 별칭을 제거한다. */
    private static void invalidateMutable(MethodInvocationTree call,Map<String,DataOrigin> values,List<DataOrigin> args,DataOrigin receiverOrigin,FlowState state,String location){
        state.unknownEffect();Set<DataOrigin> invalid=new HashSet<>();
        if(receiverOrigin!=null&&!immutable(receiverOrigin.type))invalid.add(receiverOrigin);
        for(DataOrigin origin:args)if(origin!=null&&!immutable(origin.type))invalid.add(origin);
        invalidateObjects(values,invalid,state,location);
    }
    /** 변경 가능성이 있는 가변 객체를 제거하고 분석 중단의 원인을 사용자에게 알려준다. */
    private static void invalidateObjects(Map<String,DataOrigin> values,Set<DataOrigin> invalid,FlowState state,String location){
        if(invalid.isEmpty())return;
        state.unknownEffect();
        boolean structured=values.values().stream().anyMatch(o->o!=null&&(o.structured||o.localFields!=null)&&!immutable(o.type)&&invalid.stream().anyMatch(other->relatedOrigin(other,o)));
        state.invalidateEscaped(values,invalid,o->immutable(o.type),JavaAnalysisSession::relatedOrigin);
        String note="복합 객체 변경 가능성으로 후속 원천 미확인 / "+location+conditionSuffix(state);
        if(structured&&!state.row.items("DIAGNOSTICS").contains(note))state.row.add("DIAGNOSTICS",note);
    }
    /** 점 경계로 상위·하위 가변 객체의 별칭을 함께 무효화한다. */
    private static boolean relatedOrigin(DataOrigin a,DataOrigin b){return OriginValueAdapter.related(a,b);}
    /** 알려진 불변 스칼라만 미확인 호출 뒤에도 직접 원천으로 유지한다. */
    private static boolean immutable(String type){return DataOrigin.scalarType(type);}
    /** 기본 타입의 동일 선언만 연결하며 자동 형변환·오버로드·상속의 추론을 피한다. */
    private static boolean compatible(String a,String b){return a.equals(b)||a.replace("java.lang.","").equals(b.replace("java.lang.",""));}
    /** 복합 객체는 FQN 문자열뿐 아니라 실제 모듈의 유일 선언도 일치해야 한다. 스칼라는 기존 타입 검사를 유지한다. */
    private boolean sameDeclaration(Unit receiver,String type,DataOrigin origin){
        if(origin==null)return true;
        if(origin.prepared!=null)return origin.type.equals(type)&&scopedTypes(receiver,type).isEmpty();
        if(localCipher(origin))return "javax.crypto.Cipher".equals(type)&&scopedTypes(receiver,type).isEmpty();
        if(type.contains("<")||origin.type.contains("<")){if(!compatible(type,origin.type))return false;}
        String element=flowElementType(origin.type);
        if(element!=null){if(!compatible(type,origin.type))return false;while(collectionElementType(element)!=null)element=collectionElementType(element);if(immutable(element))return true;return scopedTypes(origin.scope,element).size()==1&&scopedTypes(receiver,element).size()==1&&scopedTypes(origin.scope,element).get(0)==scopedTypes(receiver,element).get(0);}
        if(!origin.structured&&origin.localFields==null||immutable(origin.type)||origin.type.equals("byte[]"))return true;
        List<Type> from=scopedTypes(origin.scope,origin.type),to=scopedTypes(receiver,type);
        return from.size()==1&&to.size()==1&&from.get(0)==to.get(0);
    }
    /** Resolve the declaring field, not just its name, before using external
     * DTO provenance. Hidden inherited fields must not inherit another wire path. */
    private DataOrigin externalDeclaredField(DataOrigin object,ObjectLayoutIndex.Slot slot){
        if(object==null||object.scope==null||slot==null||object.localFields!=null)return null;
        List<Type> choices=scopedTypes(object.scope,object.type);
        if(choices.size()!=1||choices.get(0)!=slot.owner)return null;
        return requestField(object,slot.name,false);
    }
    private DataOrigin requestField(DataOrigin object,String fieldName,boolean publicOnly){
        if(object.localFields!=null){VariableTree field=localField(object,fieldName);ObjectLayoutIndex.Slot slot=localSlot(object,fieldName);return field!=null&&slot!=null&&(!publicOnly||field.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC))?object.localFields.get(slot.key):null;}
        if(object.externalObject()){
            ObjectLayoutIndex.Layout layout=objectStorage(object);
            ObjectLayoutIndex.Slot slot=layout==null?null:layout.slot(fieldName);
            return slot!=null&&(!publicOnly||slot.declaration.getModifiers().getFlags().contains(Modifier.PUBLIC))?object.heapFields().get(slot.key):null;
        }
        if(!object.structured||object.state!=Protection.ORIGINAL||object.hasPolicy())return null;
        List<Type> choices=scopedTypes(object.scope,object.type);if(choices==null||choices.size()!=1)return null;Type owner=choices.get(0);
        if(owner.c.getKind()!=Tree.Kind.CLASS&&!owner.c.getKind().name().equals("RECORD")||owner.c.getExtendsClause()!=null||!owner.c.getTypeParameters().isEmpty())return null;
        DtoShapeAnalyzer.Shape shape=dtoShapes.analyze(new DtoUse(owner,Collections.emptyMap()),Direction.REQUEST);
        if(!shape.complete||!shape.duplicateWires.isEmpty())return null;List<DtoField> fields=shape.fields;
        DataOrigin result=null;
        for(DtoField candidate:fields){VariableTree field=candidate.field;String wire=candidate.wire;
            if(wire.indexOf('.')>=0||wire.indexOf('[')>=0||wire.indexOf(']')>=0)return null;
            if(!field.getName().contentEquals(fieldName))continue;
            if(publicOnly&&!field.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC))return null;
            String ty=declaredTypes.resolve(owner.u,variableType(field),candidate.use.arguments,0);
            result=requestSlotOrigin(object,candidate,ty==null?owner.u.resolve(variableType(field)):ty,object.identity);
        }
        return result;
    }
    /** 요청 바인딩의 원천 사실을 최초 Heap 버전에 공급한다. 읽기 때 초기 원천을 다시 생성하지 않는다. */
    private DataOrigin seedRequestHeap(DataOrigin object,Set<Type> active,int depth,int[] remaining,SemanticEntry row,String root){
        if(object.scope==null||immutable(object.type)||depth>=6||remaining[0]<=0)return object;
        DtoUse use=dtoShapes.use(object.scope,object.type);
        if(use==null||!active.add(use.owner))return object;
        try{
            ObjectLayoutIndex.Layout layout=objectLayouts.resolve(object.scope,object.type);
            DtoShapeAnalyzer.Shape shape=dtoShapes.analyze(use,Direction.REQUEST);
            if(layout==null||!shape.complete||!shape.duplicateWires.isEmpty()
                    ||shape.fields.stream().anyMatch(f->f.wire.matches(".*[.\\[\\]].*")))return object;
            if(shape.fields.size()>remaining[0])return object;
            remaining[0]-=shape.fields.size();
            Map<String,DataOrigin> slots=new LinkedHashMap<>();
            for(DtoField field:shape.fields){
                ObjectLayoutIndex.Slot slot=layout.stored(field.use.owner.fq+"#"+field.field.getName());
                if(slot==null||slot.declaration!=field.field)continue;
                DataOrigin initial=requestSlotOrigin(object,field,slot.type,new Object());
                if(initial!=null){
                    String path=initial.path.substring(root.length()+1);
                    for(FieldFact fact:row.fieldFacts)if(fact.direction.equals("REQ")&&fact.location.equals("body")
                            &&fact.path.equals(path)&&fact.evidence.equals(field.use.owner.u.loc(field.field)))
                        row.requestFields.put(initial.identity,fact.id);
                    slots.put(slot.key,seedRequestHeap(initial,active,depth+1,remaining,row,root));
                }
            }
            return object.externalObject(slots);
        }finally{active.remove(use.owner);}
    }
    private DataOrigin requestSlotOrigin(DataOrigin object,DtoField field,String type,Object identity){
        Type owner=field.use.owner;
        if(!immutable(type)&&scopedTypes(owner.u,type).isEmpty()&&!"byte[]".equals(type)&&collectionElementType(type)==null)return null;
        String path=object.path+"."+field.wire;
        String spelling=owner.u.resolve(variableType(field.field));
        return new DataOrigin(path,compatible(type,spelling)?spelling:type,object.state,privacy(path,field.field,owner.u,owner.c.getSimpleName().toString()),object.policy,true,null,null,owner.u,identity);
    }
    /** Both heap and request DTOs use the same direct-accessor declaration proof.
     * Request DTO wire names and serialization policy remain in the DTO analyzer. */
    private ObjectLayoutIndex.Accessor requestAccessor(Type caller,DataOrigin object,String name){
        if(object.localFields!=null)return readableLocalAccessor(caller,object,name);
        if(!object.structured)return null;
        ObjectLayoutIndex.Layout layout=objectLayouts.resolve(object.scope,object.type);
        ObjectLayoutIndex.Accessor access=layout==null?null:layout.getter(name);
        if(access==null||access.method!=null&&!ObjectLayoutIndex.accessible(access.owner,caller,access.method.getModifiers().getFlags()))return null;
        return access;
    }
    /** 선언 접근자의 결과를 요청 DTO의 필드 원천에 연결한다. */
    private DataOrigin readRequestAccessor(DataOrigin object,ObjectLayoutIndex.Accessor access){
        if(access==null)return null;
        if(object.externalObject())return object.heapFields().get(access.slot.key);
        if(object.localFields!=null)return object.localFields.get(access.slot.key);
        DataOrigin field=requestField(object,access.slot.name,false);
        if(access.method==null)return field;
        String returnType=access.owner.u.resolve(access.method.getReturnType().toString());
        if(field!=null&&collectionElementType(field.type)!=null)returnType=declaredTypes.resolve(access.owner.u,access.method.getReturnType().toString(),Collections.emptyMap(),0);
        return field!=null&&returnType!=null&&compatible(returnType,field.type)?field:null;
    }
    /** 원천·변환·목적지별 근거를 보존하며 동일 실행의 중복 경로는 제거한다. */
    private static void record(FlowState state,Type t,Tree at,DataOrigin origin,String destination,int depth){
        if(origin.httpRequest!=null||origin.localObject())return;
        String location=t.u.loc(at),entry=state.row.get("ENTRY_ID"),protection=origin.protection();
        String id=state.condition.isEmpty()?StableId.of("FLOW",entry,location,origin.path,protection,destination,Integer.toString(depth))
                :StableId.of("FLOW",entry,location,origin.path,protection,destination,Integer.toString(depth),state.condition);
        if(state.emitted.add(id))
            state.row.recordJavaFlow(new FlowFact(id,origin.path,destination,origin.type,protection,state.condition,location,depth));
    }
    /** 분기 위치와 방향을 별도 근거로 표시한다. */
    private static String conditionSuffix(FlowState state){return state.condition.isEmpty()?"":" / 조건 "+state.condition;}
    /** 암호화와 인코딩을 혼동하지 않고 표준 변환의 실제 호출 근거를 기록한다. */
    private static void recordTransform(FlowState state,Type t,Tree at,DataOrigin o,String method){record(state,t,at,o,method,0);state.row.add("TRANSFORMS",o.path+" / "+o.protection()+" / "+method+" / "+t.u.loc(at)+conditionSuffix(state));}
    /** 이전 직접 참조 ID는 기존 지원 표현식에만 유지한다. 모든 의미 근거는 동일한 경로 상태에서 얻는다. */
    private static boolean legacyDirectStatement(StatementTree stmt){
        if(stmt instanceof VariableTree)return legacySafeValue(((VariableTree)stmt).getInitializer());
        if(stmt instanceof ReturnTree)return true;
        if(stmt instanceof ExpressionStatementTree){ExpressionTree e=((ExpressionStatementTree)stmt).getExpression();
            if(e instanceof AssignmentTree)return ((AssignmentTree)e).getVariable() instanceof IdentifierTree&&legacySafeValue(((AssignmentTree)e).getExpression());
            return e instanceof MethodInvocationTree&&legacySafeValue(e);
        }
        return false;
    }
    private static void recordAssignment(FlowState state,Type t,Tree stmt,ExpressionTree expression,FlowPath<DataOrigin> path,DataOrigin origin,String name,int depth){
        if(depth==0&&path.legacyDirect&&state.legacyOrigins.contains(origin)&&expression instanceof IdentifierTree)recordDirect(state,t,stmt,path,origin,name);
        else record(state,t,stmt,origin,name,depth);
    }
    /** 과거 직접 참조 표시를 유지하되 동일 ID의 타입화된 FlowFact도 생성한다. */
    private static void recordDirect(FlowState state,Type t,Tree at,FlowPath<DataOrigin> path,DataOrigin origin,String dest){
        String loc=t.u.loc(at),id=StableId.of("FLOW",state.row.get("ENTRY_ID"),loc,Integer.toString(++path.directStep),origin.path,dest);
        if(state.emitted.add(id)){
            state.row.recordJavaFlow(new FlowFact(id,origin.path,dest,origin.type,origin.protection(),path.condition,loc,0,true));
        }
    }
    private static boolean secretName(String raw){return raw.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]","").matches(".*(password|passwd|apikey|secret|accesstoken|refreshtoken|privatekey).*");}
    private static boolean secretTarget(VariableTree declaration){return declaration.getInitializer()!=null&&secretName(declaration.getName().toString());}
    private static final class SecretValue {
        final boolean risk,known;
        SecretValue(boolean risk,boolean known){this.risk=risk;this.known=known;}
    }
    /** Secret values are never included in the emitted proof. Expressions and
     * placeholders do not establish a negative hardcoding result. */
    private static SecretValue secretValue(VariableTree declaration){
        ExpressionTree initializer=declaration.getInitializer();String value=literal(initializer);
        if(value!=null){if(value.startsWith("${")||value.startsWith("{{"))return new SecretValue(false,false);return new SecretValue(!value.trim().isEmpty(),true);}
        return new SecretValue(false,initializer!=null&&initializer.getKind()==Tree.Kind.NULL_LITERAL);
    }
    /** 소스 위치를 포함하여 동명 타입과 메서드가 서로 연결되지 않도록 한다. */
    /** 실제 선언 클래스 및 소스 시그니처를 보존한다. */
    private static FindingScope scope(Type t,MethodTree m){return DeclarationScope.of(t.u.file.relativePath,t.fq,m);}
    private static String methodKey(Type t,MethodTree m){return t.u.loc(m)+" / "+t.u.pkg+"."+t.localName+"."+m.getName()+"("+paramTypes(m)+")";}
    /** 이슈 ID의 의미 키는 라인 이동과 분리한다. 상대 파일·타입·메서드 시그니처를 사용한다. */
    private static String semanticMethodKey(Type t,MethodTree m){return DeclarationIdentity.method(t.u.file.relativePath,t.u.pkg,t.localName,m);}
    /** 동일한 메서드의 복수 호출을 구조적 순서로 구별한다. 줄 번호는 식별에 사용하지 않는다. */
    /** 소스 줄 번호가 이동해도 유지되는 호출 및 생성자 구조 순번이다. */
    private int reusedCallSummaries,reusedWriteSummaries;
    int reusedWriteSummaries(){return reusedWriteSummaries;}
    int reusedCallSummaries(){return reusedCallSummaries;}
    private final Map<MethodTree,MethodShape> methodShapes=new IdentityHashMap<>();
    private Target contextualTarget(Type owner,MethodTree method,MethodInvocationTree site,Map<String,String> receivers,FlowPath<DataOrigin> path,java.util.function.Consumer<String> diagnostic){
        MethodLexicalIndex lexical=lexicalIndex(owner,method);
        Map<String,String> generic=invocations.declarationVariables(owner,method);
        if(generic.isEmpty())return invocations.contextualTarget(owner,method,methodShape(method),site,receivers,
                path==null?Collections.emptyMap():path.typeBindings,lexical,diagnostic);
        Map<String,String> declaration=lexical.declarationTypesAt(site,receivers);
        Target target=invocations.contextualTarget(owner,method,methodShape(method),site,declaration,generic,lexical,diagnostic);
        return path==null?target:invocations.instantiate(target,owner,method,receivers,path.typeBindings);
    }
    private MethodShape methodShape(MethodTree m){
        return methodShapes.computeIfAbsent(m,method->{
            Type owner=declarations.owner(method);
            if(owner==null)return new MethodShape(method);
            Map<String,String> declarations=declaredTypeCache.computeIfAbsent(method,k->buildDeclaredTypes(owner,method));
            return new MethodShape(method,invocations.fieldConstants.of(owner),(site,locals)->{
                if(site instanceof MemberSelectTree){
                    MemberSelectTree member=(MemberSelectTree)site;
                    Type source=invocations.constantOwner(owner,member.getExpression(),
                            name->locals.containsKey(name)||declarations.containsKey(name),member.getIdentifier());
                    return source==null?null:FieldConstants.type(invocations.fieldConstants.of(source).get(member.getIdentifier()));
                }
                if(site instanceof MethodInvocationTree){
                    MethodLexicalIndex lexical=lexicalIndex(owner,method);
                    String type=invocations.expressionType(owner,site,lexical.atOr(site,locals),
                            invocations.declarationVariables(owner,method),lexical);
                    return scalarDeclaration(owner,type);
                }
                return null;
            });
        });
    }
    private int structuralNodeIndex(MethodTree m,Tree target){return methodShape(m).nodeOrdinal(target);}
    private int structuralCallIndex(MethodTree m,MethodInvocationTree call){return methodShape(m).callOrdinal(call);}
    /** A declaration target exists independently of its body, rule enablement or finding. */
    private static String tlsRule(Type t,MethodTree m){
        if(m.getReturnType()==null||!m.getModifiers().getFlags().contains(Modifier.PUBLIC)||m.getModifiers().getFlags().contains(Modifier.STATIC))return null;
        Set<String> implemented=new HashSet<>();for(Tree i:t.c.getImplementsClause())implemented.add(t.u.resolve(i.toString()));
        List<? extends VariableTree> params=m.getParameters();
        if(implemented.contains("javax.net.ssl.HostnameVerifier")&&m.getName().contentEquals("verify")&&m.getReturnType().toString().equals("boolean")&&params.size()==2&&Arrays.asList("String","java.lang.String").contains(t.u.resolve(params.get(0).getType().toString()))&&t.u.resolve(params.get(1).getType().toString()).equals("javax.net.ssl.SSLSession"))return "TLS_HOSTNAME_ACCEPT_ALL";
        if(implemented.contains("javax.net.ssl.X509TrustManager")&&Arrays.asList("checkServerTrusted","checkClientTrusted").contains(m.getName().toString())&&m.getReturnType().toString().equals("void")&&params.size()==2&&params.get(0).getType().toString().endsWith("[]")&&t.u.resolve(params.get(0).getType().toString().replaceFirst("\\[\\]$","")).equals("java.security.cert.X509Certificate")&&Arrays.asList("String","java.lang.String").contains(t.u.resolve(params.get(1).getType().toString())))return "TLS_TRUST_EMPTY";
        return null;
    }
    /** Evaluate only direct, supported TLS bodies; an arbitrary implementation is unknown. */
    private void tlsControl(Type t,MethodTree m){
        StandardRuleTargets.Target target=standardRuleTargets.get(m);if(target==null)return;
        boolean risk=false,known=false;
        if(m.getBody()!=null){
            List<? extends StatementTree> statements=m.getBody().getStatements();
            if(target.rule.equals("TLS_HOSTNAME_ACCEPT_ALL")&&statements.size()==1&&statements.get(0) instanceof ReturnTree){
                ExpressionTree result=((ReturnTree)statements.get(0)).getExpression();
                if(result instanceof LiteralTree&&((LiteralTree)result).getValue() instanceof Boolean){known=true;risk=Boolean.TRUE.equals(((LiteralTree)result).getValue());}
            }else if(target.rule.equals("TLS_TRUST_EMPTY")&&statements.isEmpty()){risk=true;known=true;}
        }
        recordStandardSite(t,m,target,known);
        if(risk&&settings.enabled(target.rule))methodIssues.computeIfAbsent(methodKey(t,m),k->new ArrayList<>()).add(SecurityRules.confirmed(target.rule,t.u.loc(m),semanticMethodKey(t,m),scope(t,m)));
    }
    /** Findings are route-linked; independently enumerated annotations retain unknown coverage even without a route. */
    private void corsFinding(Type t,MethodTree m,AnnotationTree annotation,WebDeclarationRules.Decision decision,List<SemanticEntry> routes){
        if(annotation==null||routes.isEmpty()||!settings.enabled("CORS_OPEN")||decision!=WebDeclarationRules.Decision.RISK)return;
        SemanticEntry issue=SecurityRules.candidateEntry("CORS_OPEN",t.u.loc(annotation),m==null?t.fq:semanticMethodKey(t,m),scope(t,m));
        for(SemanticEntry row:routes)SecurityRules.link(row,issue);
    }
    private void corsRisk(Type t,MethodTree m,ModifiersTree modifiers,List<SemanticEntry> routes){
        AnnotationTree annotation=t.u.ann(modifiers,WebDeclarationRules.CORS);if(annotation==null)return;
        StandardRuleTargets.Target target=standardRuleTargets.get(annotation);
        WebDeclarationRules.Decision decision=WebDeclarationRules.cors(annotation);
        if(target!=null)recordStandardSite(t,m,target,!routes.isEmpty()&&decision!=WebDeclarationRules.Decision.UNRESOLVED);
        corsFinding(t,m,annotation,decision,routes);
    }
    /** 직접 생성한 파일 자원이 단순 직선 흐름에서 닫히거나 외부에 전달되지 않은 경우만 의심으로 수집한다.
     * 분기·예외·별칭·반환·미해결 호출이 있는 경로는 수명 분석을 확정하지 않는다.
     */
    private void localResourceRisks(Type t,MethodTree m){
        if(m.getBody()==null)return;
        List<? extends StatementTree> statements=m.getBody().getStatements();
        Set<String> evaluated=new HashSet<>();
        for(int i=0;i<statements.size();i++){
            if(!(statements.get(i) instanceof VariableTree))continue;VariableTree resource=(VariableTree)statements.get(i);
            if(!(resource.getInitializer() instanceof NewClassTree))continue;NewClassTree creation=(NewClassTree)resource.getInitializer();
            StandardRuleTargets.Target target=standardRuleTargets.get(creation);
            if(target==null||!target.rule.equals("RESOURCE_LEAK")||creation.getClassBody()!=null||!target.owner.equals(standardType(t.u,variableType(resource))))continue;
            String name=resource.getName().toString();boolean unresolved=false,closed=false;
            for(int j=i+1;j<statements.size();j++){
                StatementTree statement=statements.get(j);
                if(!(statement instanceof ExpressionStatementTree)){unresolved=true;break;}
                ExpressionTree e=((ExpressionStatementTree)statement).getExpression();
                if(!(e instanceof MethodInvocationTree)){unresolved=true;break;}
                MethodInvocationTree call=(MethodInvocationTree)e;
                if(!(call.getMethodSelect() instanceof MemberSelectTree)){unresolved=true;break;}
                MemberSelectTree member=(MemberSelectTree)call.getMethodSelect();
                if(!member.getExpression().toString().equals(name)){unresolved=true;break;}
                String method=member.getIdentifier().toString();
                if(method.equals("close")&&call.getArguments().isEmpty()){closed=true;break;}
                if(!Arrays.asList("read","write","skip","available","flush","seek","length","getFilePointer").contains(method)||!call.getArguments().stream().allMatch(x->x instanceof LiteralTree)){unresolved=true;break;}
            }
            recordStandardSite(t,m,target,!unresolved);evaluated.add(target.id());
            if(!closed&&!unresolved&&settings.enabled("RESOURCE_LEAK"))methodIssues.computeIfAbsent(methodKey(t,m),k->new ArrayList<>()).add(SecurityRules.candidateEntry("RESOURCE_LEAK",t.u.loc(resource),semanticMethodKey(t,m)+":"+i,scope(t,m)));
        }
        // Every independently found constructor gets an actual unresolved visit if
        // the lifetime evaluator cannot establish its lexical scope.
        for(StandardRuleTargets.Target target:standardRuleTargets.targets(StableId.of("SYMBOL",semanticMethodKey(t,m)),"RESOURCE_LEAK"))
            if(!evaluated.contains(target.id()))recordStandardSite(t,m,target,false);
    }
    /** 실제 리터럴 기반 바이트 배열 또는 명시적 문자열 변환만 고정 데이터 후보로 인식한다. */
    private static boolean fixedBytes(ExpressionTree value){
        if(value instanceof ParenthesizedTree)return fixedBytes(((ParenthesizedTree)value).getExpression());
        if(value instanceof NewArrayTree){NewArrayTree array=(NewArrayTree)value;
            if(array.getType()==null||!array.getType().toString().equals("byte"))return false;
            if(array.getInitializers()!=null)return !array.getInitializers().isEmpty()&&array.getInitializers().stream().allMatch(JavaAnalysisSession::byteLiteral);
            return array.getDimensions().size()==1&&array.getDimensions().get(0) instanceof LiteralTree&&((LiteralTree)array.getDimensions().get(0)).getValue() instanceof Integer&&(Integer)((LiteralTree)array.getDimensions().get(0)).getValue()>0;
        }
        if(value instanceof MethodInvocationTree){MethodInvocationTree call=(MethodInvocationTree)value;
            if(call.getMethodSelect() instanceof MemberSelectTree){MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();String text=literal(select.getExpression());return select.getIdentifier().contentEquals("getBytes")&&call.getArguments().isEmpty()&&text!=null&&!text.isEmpty();}
        }
        return false;
    }
    /** byte 초기값의 리터럴·부호·명시 형변환을 인식하며 숫자 자체는 보고하지 않는다. */
    private static boolean byteLiteral(ExpressionTree value){
        if(value instanceof LiteralTree)return ((LiteralTree)value).getValue() instanceof Number;
        if(value instanceof ParenthesizedTree)return byteLiteral(((ParenthesizedTree)value).getExpression());
        if(value instanceof TypeCastTree)return ((TypeCastTree)value).getType().toString().equals("byte")&&byteLiteral(((TypeCastTree)value).getExpression());
        return (value.getKind()==Tree.Kind.UNARY_MINUS||value.getKind()==Tree.Kind.UNARY_PLUS)&&byteLiteral(((UnaryTree)value).getExpression());
    }
    /** 명시적 타입과 구문 근거의 위험 패턴만 수집한다. 흐름 취약점 확정은 하지 않는다. */
    /** The target pass is independent of literal values and policy enablement. */
    private void enumerateStandardRuleTargets(Type t,MethodTree m){
        String symbol=StableId.of("SYMBOL",semanticMethodKey(t,m));
        String tls=tlsRule(t,m);
        if(tls!=null)standardRuleTargets.register(m,new StandardRuleTargets.Target(tls,symbol,"DECLARATION",t.u.loc(m),t.fq,false));
        AnnotationTree cors=t.u.ann(m.getModifiers(),WebDeclarationRules.CORS);
        if(cors!=null)standardRuleTargets.register(cors,new StandardRuleTargets.Target("CORS_OPEN",symbol,"DECLARATION",t.u.loc(cors),t.fq,false));
        declareRateLimit(t,m.getModifiers(),symbol);
        AnnotationTree handler=t.u.ann(m.getModifiers(),WebDeclarationRules.HANDLER);
        if(handler!=null){if(m.getBody()==null)standardRuleTargets.incomplete("ERROR_LEAK");else standardRuleTargets.coverHandler(handler);}
        if(m.getBody()==null)return;
        MethodLexicalIndex lexical=lexicalIndex(t,m);
        new TreeScanner<Void,Void>(){
            int lambdaDepth;
            @Override public Void visitClass(ClassTree c,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){lambdaDepth++;try{return super.visitLambdaExpression(node,n);}finally{lambdaDepth--;}}
            @Override public Void visitReturn(ReturnTree node,Void n){if(handler!=null&&lambdaDepth==0)register(node,"ERROR_LEAK",t.fq,false);return super.visitReturn(node,n);}
            private void register(Tree node,String rule,String owner,boolean algorithm){
                if(rule==null)return;
                String ordinal=algorithm?Integer.toString(structuralCallIndex(m,(MethodInvocationTree)node)):methodShape(m).siteOrdinal(node);
                standardRuleTargets.register(node,new StandardRuleTargets.Target(rule,symbol,ordinal,t.u.loc(node),owner,algorithm));
            }
            @Override public Void visitVariable(VariableTree node,Void n){
                if(secretTarget(node))register(node,"SECRET_HARDCODE",t.fq,false);
                return super.visitVariable(node,n);
            }
            @Override public Void visitNewClass(NewClassTree node,Void n){
                String owner=lexicalStandardType(t,m,lexical,node.getIdentifier().toString());
                register(node,StandardRuleTargets.constructor(owner),owner,false);
                if(SinkCatalog.kind(owner,"<init>")!=null)sinkRuleCoverage.declare(node,methodKey(t,m),symbol,methodShape(m).siteOrdinal(node),t.u.loc(node),SinkCatalog.flowRules(owner,"<init>"));
                return super.visitNewClass(node,n);
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree node,Void n){
                if(node.getMethodSelect() instanceof MemberSelectTree){
                    MemberSelectTree select=(MemberSelectTree)node.getMethodSelect();
                    String owner=t.u.name(select.getExpression()),name=select.getIdentifier().toString();
                    Map<String,String> receivers=lexical.at(node);Set<String> shadowed=receivers.keySet();
                    String receiverType=receiverType(t,m,node,receivers);
                    String sinkType=receiverType;
                    String staticOwner=StandardReceiver.staticType(select.getExpression(),shadowed::contains,key->lexicalStandardType(t,m,lexical,key));
                    StandardReceiver.Factory factory=StandardReceiver.factory(select.getExpression(),shadowed::contains,key->lexicalStandardType(t,m,lexical,key));
                    if(sinkType==null&&"java.nio.file.Files".equals(staticOwner))sinkType=staticOwner;
                    if(sinkType==null&&name.equals("exec")&&factory==StandardReceiver.Factory.RUNTIME)sinkType="java.lang.Runtime";
                    HttpChain sinkChain=httpChain(t.u,node,receivers);
                    if(sinkChain!=null){sinkRuleCoverage.declare(node,methodKey(t,m),symbol,methodShape(m).siteOrdinal(node),t.u.loc(node),Arrays.asList("SSRF_DESTINATION","PRIVACY_TRANSFER"));sinkRuleCoverage.classify(sinkChain.components);}
                    else if(SinkCatalog.kind(sinkType,name)!=null)sinkRuleCoverage.declare(node,methodKey(t,m),symbol,methodShape(m).siteOrdinal(node),t.u.loc(node),SinkCatalog.flowRules(sinkType,name));
                    else if(invocations.collectionOperation(t,node,receivers,invocations.declarationVariables(t,m),lexical)!=null){
                        sinkRuleCoverage.classify(node);
                        standardRuleTargets.coverHttpSyntax(Collections.singletonList(node));
                    }
                    String standardRule=DeclarationSecurity.target(receiverType,name,node.getArguments().size());
                    if(standardRule!=null&&scopedTypes(t.u,receiverType).isEmpty())register(node,standardRule,receiverType,false);
                    else if(receiverType==null&&name.equals("parse"))standardRuleTargets.incomplete("XML_EXTERNAL");
                    else if(receiverType==null&&Arrays.asList("readObject","readUnshared").contains(name))standardRuleTargets.incomplete("DESERIALIZATION");
                    if(HttpRequestSyntax.candidate(t.u,node,receivers)||SinkCatalog.urlArgument(receiverType,name)){
                        register(node,"HTTP_CLEAR",receiverType,false);
                        HttpChain chain=httpChain(t.u,node,receivers);if(chain!=null)standardRuleTargets.coverHttpSyntax(chain.components);
                    }
                    if(name.equals("getInstance")&&!shadowed.contains(select.getExpression().toString())&&lexicalStandardType(t,m,lexical,select.getExpression().toString()).equals(owner))
                        register(node,StandardRuleTargets.factory(owner),owner,true);
                    if(name.equals("exec")&&factory==StandardReceiver.Factory.RUNTIME)
                        register(node,"COMMAND_EXEC",owner,false);
                }
                return super.visitMethodInvocation(node,n);
            }
        }.scan(m.getBody(),null);
    }
    private void declareRateLimit(Type type,ModifiersTree modifiers,String symbol){
        AnnotationTree annotation=type.u.ann(modifiers,WebDeclarationRules.RATE_LIMIT_ANNOTATION);
        if(annotation!=null)standardRuleTargets.register(annotation,new StandardRuleTargets.Target(
                WebDeclarationRules.RATE_LIMIT_RULE,symbol,"DECLARATION",type.u.loc(annotation),type.fq,false));
    }

    /** 선언 자체만 관찰한다. 이름, 외부 설정, 프록시 활성 및 업무 임계값을 해결하지 못한 정책은 U로 남긴다. */
    private void assessRateLimit(Type type,MethodTree method,StandardRuleTargets.Target inherited){
        if(method.getReturnType()==null)return;
        AnnotationTree annotation=type.u.ann(method.getModifiers(),WebDeclarationRules.RATE_LIMIT_ANNOTATION);
        StandardRuleTargets.Target target=annotation==null?inherited:standardRuleTargets.get(annotation);
        if(target==null)return;
        recordStandardSite(type,method,target,false);
        if(settings.enabled(target.rule)){
            RuleObservationFact observation=new RuleObservationFact(target.rule,target.symbol,target.ordinal,target.evidence,RuleEvaluationFact.Outcome.CONTROL_UNCONFIRMED);
            methodObservations.computeIfAbsent(methodKey(type,method),key->new ArrayList<>()).add(observation);
        }
    }
    /** Check even source contexts excluded by the method evaluator: unknown receivers,
     * static imports, initializers and nested classes cannot prove a zero denominator. */
    private void auditStandardRuleTargets(List<Type> types){
        Set<Unit> visited=Collections.newSetFromMap(new IdentityHashMap<Unit,Boolean>());
        Set<Tree> supportedTls=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
        for(Type type:types){
            if(type.c.getKind()==Tree.Kind.CLASS||type.c.getKind()==Tree.Kind.RECORD){
                for(Tree contract:type.c.getImplementsClause()){
                    supportedTls.add(contract);String name=type.u.resolve(contract.toString());
                    if(name.equals("javax.net.ssl.HostnameVerifier")&&type.methods.stream().noneMatch(m->"TLS_HOSTNAME_ACCEPT_ALL".equals(tlsRule(type,m))))standardRuleTargets.incomplete("TLS_HOSTNAME_ACCEPT_ALL");
                    if(name.equals("javax.net.ssl.X509TrustManager")&&type.methods.stream().filter(m->"TLS_TRUST_EMPTY".equals(tlsRule(type,m))).count()!=2)standardRuleTargets.incomplete("TLS_TRUST_EMPTY");
                }
            }
            if(type.c.getExtendsClause()!=null)for(MethodTree method:type.methods)if(standardRuleTargets.get(method)==null){
                if(method.getName().contentEquals("verify"))standardRuleTargets.incomplete("TLS_HOSTNAME_ACCEPT_ALL");
                if(Arrays.asList("checkServerTrusted","checkClientTrusted").contains(method.getName().toString()))standardRuleTargets.incomplete("TLS_TRUST_EMPTY");
            }
        }
        for(Type type:types)if(visited.add(type.u)){
            Deque<Tree> pending=new ArrayDeque<>();pending.add(type.u.tree);
            Set<Tree> seen=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
            while(!pending.isEmpty()){
                if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
                Tree node=pending.removeFirst();if(!seen.add(node))continue;
                if(node instanceof ImportTree)continue;
                if(!supportedTls.contains(node)&&(node instanceof IdentifierTree||node instanceof MemberSelectTree)){
                    String name=type.u.resolve(node.toString());
                    if(name.equals("javax.net.ssl.HostnameVerifier"))standardRuleTargets.incomplete("TLS_HOSTNAME_ACCEPT_ALL");
                    if(name.equals("javax.net.ssl.X509TrustManager"))standardRuleTargets.incomplete("TLS_TRUST_EMPTY");
                }
                if(node instanceof AnnotationTree){
                    String name=((AnnotationTree)node).getAnnotationType().toString();
                    if((name.equals("CrossOrigin")||name.endsWith(".CrossOrigin"))&&standardRuleTargets.get(node)==null)standardRuleTargets.incomplete("CORS_OPEN");
                    if((name.equals("ExceptionHandler")||name.endsWith(".ExceptionHandler"))&&!standardRuleTargets.coveredHandler(node))standardRuleTargets.incomplete("ERROR_LEAK");
                }
                if(standardRuleTargets.get(node)==null){
                    if(node instanceof MethodInvocationTree){
                        ExpressionTree select=((MethodInvocationTree)node).getMethodSelect();
                        String name=select instanceof MemberSelectTree?((MemberSelectTree)select).getIdentifier().toString():select.toString();
                        if(name.equals("getInstance"))standardRuleTargets.unclassifiedFactory();
                        if(name.equals("exec"))standardRuleTargets.unclassifiedCommand();
                        String direct=DeclarationSecurity.possibleRule(name);if(direct!=null)standardRuleTargets.incomplete(direct);
                        if(!standardRuleTargets.coveredHttpSyntax(node)&&(SinkCatalog.possibleHttpCall(name)||name.equals("retrieve")))standardRuleTargets.incomplete("HTTP_CLEAR");
                    }else if(node instanceof VariableTree&&secretTarget((VariableTree)node)){
                        standardRuleTargets.incomplete("SECRET_HARDCODE");
                    }else if(node instanceof NewClassTree){
                        standardRuleTargets.unclassifiedConstructor(((NewClassTree)node).getIdentifier().toString());
                    }else if(node.getKind().name().contains("REFERENCE"))standardRuleTargets.unclassifiedReference();
                }
                if(node instanceof AssignmentTree){
                    Tree variable=((AssignmentTree)node).getVariable();
                    String name=variable instanceof MemberSelectTree?((MemberSelectTree)variable).getIdentifier().toString():variable.toString();
                    if(secretName(name))standardRuleTargets.incomplete("SECRET_HARDCODE");
                }
                pending.addAll(node.children());
            }
        }
    }
    private void recordStandardSite(Type t,MethodTree m,StandardRuleTargets.Target target,boolean known){
        recordTargetSite(methodKey(t,m),target,known);
    }
    private void recordTargetSite(String owner,StandardRuleTargets.Target target,boolean known){
        RuleSiteFact site=target.site(!settings.enabled(target.rule)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
        methodRuleSites.computeIfAbsent(owner,key->new ArrayList<>()).add(site);
    }
    private final Map<MethodTree,StaticStrings> staticStrings=new LinkedHashMap<MethodTree,StaticStrings>(64,0.75f,true){
        @Override protected boolean removeEldestEntry(Map.Entry<MethodTree,StaticStrings> entry){return size()>64;}
    };
    private StaticStrings strings(MethodTree method){
        return staticStrings.computeIfAbsent(method,m->{
            Set<Tree> direct=new HashSet<>(m.getBody().getStatements());
            Set<String> locals=new HashSet<>(),ambiguous=new HashSet<>();
            for(VariableTree p:m.getParameters())locals.add(p.getName());
            new TreeScanner<Void,Void>(){
                @Override public Void visitClass(ClassTree node,Void n){return null;}
                @Override public Void visitVariable(VariableTree v,Void n){
                    if(!direct.contains(v)||!locals.add(v.getName()))ambiguous.add(v.getName());
                    return super.visitVariable(v,n);
                }
            }.scan(m.getBody(),null);
            return new StaticStrings(m,ambiguous);
        });
    }
    private String httpAddress(Type owner,MethodTree method,ExpressionTree expression,Map<String,String> scope){
        if(expression==null)return null;
        return sourceString(owner,method,uriValue(owner.u,scope,expression));
    }
    private static String schemeLabel(String address){
        Scheme protocol=scheme(address);
        return protocol==Scheme.UNKNOWN?"":protocol.name();
    }
    private String httpVerb(Type owner,MethodTree method,MethodInvocationTree call,String name,Map<String,String> scope){
        String fixed=restVerb(name);
        if(!fixed.isEmpty()||!(name.equals("exchange")||name.equals("execute"))||call.getArguments().size()<2)return fixed;
        ExpressionTree value=PathValueSemantics.unwrap(call.getArguments().get(1));
        if(!(value instanceof MemberSelectTree))return "";
        MemberSelectTree member=(MemberSelectTree)value;
        String type=StandardReceiver.staticType(member.getExpression(),scope::containsKey,
                key->lexicalStandardType(owner,method,lexicalIndex(owner,method),key));
        return "org.springframework.http.HttpMethod".equals(type)&&member.getIdentifier().matches("GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|TRACE")?member.getIdentifier():"";
    }
    private void scanSecuritySites(Type t,MethodTree m){if(m.getBody()==null)return;List<SemanticEntry> findings=methodIssues.computeIfAbsent(methodKey(t,m),k->new ArrayList<>());
        MethodLexicalIndex lexical=lexicalIndex(t,m);
        final StaticStrings strings=strings(m);
        new TreeScanner<Void,Void>(){
        private int sequence;
        @Override public Void visitReturn(ReturnTree ret,Void n){
            StandardRuleTargets.Target target=standardRuleTargets.get(ret);
            if(target!=null&&target.rule.equals("ERROR_LEAK")){
                WebDeclarationRules.Decision decision=WebDeclarationRules.errorReturn(t.u,ret,lexical.at(ret));
                recordStandardSite(t,m,target,decision!=WebDeclarationRules.Decision.UNRESOLVED);
                if(decision==WebDeclarationRules.Decision.RISK)issue(target.rule,ret);
            }
            return super.visitReturn(ret,n);
        }
        private void issue(String id,Tree at){if(!settings.enabled(id))return;findings.add(SecurityRules.candidateEntry(id,t.u.loc(at),semanticMethodKey(t,m)+":"+(++sequence),scope(t,m)));}
        @Override public Void visitClass(ClassTree c,Void n){return null;}
        @Override public Void visitVariable(VariableTree v,Void n){StandardRuleTargets.Target target=standardRuleTargets.get(v);if(target!=null&&target.rule.equals("SECRET_HARDCODE")){SecretValue value=secretValue(v);recordStandardSite(t,m,target,value.known);if(value.risk)issue(target.rule,v);}return super.visitVariable(v,n);}
        @Override public Void visitNewClass(NewClassTree call,Void n){
            String type=lexicalStandardType(t,m,lexical,call.getIdentifier().toString());
            List<? extends ExpressionTree> args=call.getArguments();
            StandardRuleTargets.Target target=standardRuleTargets.get(call);
            if(target!=null&&target.rule.equals("HTTP_CLEAR")){
                Scheme protocol=urlConstructor(args,strings);recordStandardSite(t,m,target,protocol!=Scheme.UNKNOWN);if(protocol==Scheme.HTTP)issue(target.rule,call);
            }else if(target!=null&&!target.rule.equals("RESOURCE_LEAK")){
                boolean risk=true;
                if(type.equals("javax.crypto.spec.SecretKeySpec"))risk=(args.size()==2||args.size()==4)&&fixedBytes(args.get(0));
                else if(type.equals("javax.crypto.spec.IvParameterSpec"))risk=(args.size()==1||args.size()==3)&&fixedBytes(args.get(0));
                else if(type.equals("javax.crypto.spec.GCMParameterSpec"))risk=(args.size()==2||args.size()==4)&&fixedBytes(args.get(1));
                if(risk&&target.rule.equals("CRYPTO_FIXED_IV")){
                    DeclarationSecurity.IvUse use=DeclarationSecurity.ivUse(m,call,key->lexicalStandardType(t,m,lexical,key),strings);
                    recordStandardSite(t,m,target,use!=DeclarationSecurity.IvUse.UNKNOWN);
                    if(settings.enabled(target.rule)&&use!=DeclarationSecurity.IvUse.DECRYPT_ONLY){
                        String standard=use==DeclarationSecurity.IvUse.CBC_ENCRYPT?"CWE-329":use==DeclarationSecurity.IvUse.GCM_REUSE?"CWE-323":"";
                        String reason=use==DeclarationSecurity.IvUse.CBC_ENCRYPT?"CBC 암호화의 고정 IV 사용 후보"
                                :use==DeclarationSecurity.IvUse.GCM_REUSE?"같은 키의 GCM 암호화 초기화에서 같은 nonce 사용 후보"
                                :type.equals("javax.crypto.spec.GCMParameterSpec")?"고정 GCM nonce 선언 후보 / 암호화 및 동일 키 재사용 확인 필요"
                                :"고정 IV 선언 후보 / 실제 암호 모드 및 사용 확인 필요";
                        findings.add(SecurityRules.candidateEntry(target.rule,t.u.loc(call),semanticMethodKey(t,m)+":"+(++sequence),scope(t,m),standard,reason));
                    }
                }else{
                    recordStandardSite(t,m,target,risk);
                    if(risk)issue(target.rule,call);
                }
            }
            return super.visitNewClass(call,n);
        }
        @Override public Void visitMethodInvocation(MethodInvocationTree call,Void unused){
            Map<String,String> receivers=lexical.at(call);Set<String> shadowed=receivers.keySet();
            if(call.getMethodSelect() instanceof MemberSelectTree){MemberSelectTree sel=(MemberSelectTree)call.getMethodSelect();String owner=t.u.name(sel.getExpression()), method=sel.getIdentifier().toString();String first=call.getArguments().isEmpty()?null:strings.get(call.getArguments().get(0));
                StandardRuleTargets.Target standard=standardRuleTargets.get(call);
                if(standard!=null){
                    if(standard.algorithm){String weak=observeAlgorithm(t,m,call,standard,first);if(weak!=null)issue(weak,call);}
                    else if(standard.rule.equals("HTTP_CLEAR")){
                        HttpChain chain=httpChain(t.u,call,receivers);
                        ExpressionTree address=chain!=null?chain.address:
                                call.getArguments().isEmpty()||!SinkCatalog.urlArgument(standard.owner,method)?null:call.getArguments().get(0);
                        Scheme protocol=scheme(httpAddress(t,m,address,receivers));
                        recordStandardSite(t,m,standard,protocol!=Scheme.UNKNOWN);if(protocol==Scheme.HTTP)issue(standard.rule,call);
                    }else if(standard.rule.equals("XML_EXTERNAL")){
                        if(DeclarationSecurity.xmlParse(standard.owner,method,call.getArguments().size())){
                            // 파싱이 적용 대상임은 확인했다. 생성 설정과 실제 파서 제어가 모두 적용됐다는 증거는 별도로 필요하다.
                            recordStandardSite(t,m,standard,false);
                        }else{
                            DeclarationSecurity.Decision decision=DeclarationSecurity.xml(t.u,standard.owner,method,call.getArguments(),shadowed,strings);
                            recordStandardSite(t,m,standard,decision!=DeclarationSecurity.Decision.UNRESOLVED);
                            if(decision==DeclarationSecurity.Decision.RISK)issue(standard.rule,call);
                        }
                    }else if(standard.rule.equals("DESERIALIZATION")){
                        recordStandardSite(t,m,standard,false);
                        issue(standard.rule,call);
                    }else{recordStandardSite(t,m,standard,true);issue(standard.rule,call);}
                }
                String receiverType=receivers.get(sel.getExpression().toString());
                for(Settings.SecurityRule rule:settings.securityRules.values())if(settings.enabled(rule.id)&&rule.kind.equals("method")&&rule.method.equals(method)&&rule.arity==call.getArguments().size()){
                    boolean matched=rule.invocation.equals("STATIC")?!shadowed.contains(sel.getExpression().toString())&&rule.owner.equals(owner):rule.owner.equals(receiverType);
                    if(matched){recordRuleSite(t,m,call,rule.id,true);findings.add(SecurityRules.customCandidate(rule,t.u.loc(call),semanticMethodKey(t,m)+":"+structuralCallIndex(m,call),scope(t,m)));}
                }

            }return super.visitMethodInvocation(call,unused);
        }
    }.scan(m.getBody(),null);}
    /** Record actual visits; a negative or unknown site is not a global negative finding. */
    private void recordRuleSite(Type t,MethodTree m,Tree at,String rule,boolean known){
        String symbol=StableId.of("SYMBOL",semanticMethodKey(t,m));String ordinal=at==m?"DECLARATION":methodShape(m).siteOrdinal(at);
        RuleSiteFact site=new RuleSiteFact(rule,symbol,ordinal,t.u.loc(at),!settings.enabled(rule)?RuleSiteFact.State.DISABLED:known?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
        methodRuleSites.computeIfAbsent(methodKey(t,m),key->new ArrayList<>()).add(site);
    }
    /** Known algorithm declarations are observed independently of findings. The source
     * may not run, the provider may differ and the effective security configuration is unknown.
     * Only enumerated standard controls are recorded as observed; never emit raw input. */
    private String observeAlgorithm(Type t,MethodTree m,MethodInvocationTree call,StandardRuleTargets.Target target,String first){
        StandardRuleTargets.AlgorithmEvaluation value=StandardRuleTargets.algorithm(target,first,call.getArguments().size());
        recordStandardSite(t,m,target,value.resolved());
        if(!settings.enabled(target.rule))return null;
        if(value.weak)return target.rule;
        if(value.supportedArity){
            RuleObservationFact fact=new RuleObservationFact(target.rule,target.symbol,target.ordinal,target.evidence,value.observed?RuleEvaluationFact.Outcome.CONTROL_OBSERVED:RuleEvaluationFact.Outcome.CONTROL_UNCONFIRMED);
            methodObservations.computeIfAbsent(methodKey(t,m),key->new ArrayList<>()).add(fact);
        }
        return null;
    }
    private final Map<Type,SpringDispatchEvidence.Candidate> springDispatch=new IdentityHashMap<>();

    /** 수신자 바인딩은 공통 스코프와 필드 해석기로 확인한다. 업무 규칙은 선언 근거만 추출한다. */
    private SpringDispatchEvidence.Injection injectionQualifier(Type owner,MethodTree method,MethodInvocationTree call){
        if(!(call.getMethodSelect() instanceof MemberSelectTree)||method.getModifiers().getFlags().contains(Modifier.STATIC))return null;
        ExpressionTree receiver=PathValueSemantics.unwrap(((MemberSelectTree)call.getMethodSelect()).getExpression());
        MethodLexicalIndex lexical=lexicalIndex(owner,method);
        ObjectLayoutIndex.Slot field=null;
        if(receiver instanceof IdentifierTree&&!lexical.localCallReceiver(call)){
            String name=((IdentifierTree)receiver).getName();
            Map<String,String> bindings=lexical.at(call);
            if(bindings.containsKey("this."+name))field=invocations.declaredField(owner,owner.u,bindings.getOrDefault("this",owner.fq),name);
        }else if(receiver instanceof MemberSelectTree){
            MemberSelectTree selection=(MemberSelectTree)receiver;
            if("this".equals(SpringDispatchEvidence.identifier(selection.getExpression())))
                field=invocations.instanceField(owner,selection,lexical.at(call),lexical::typeShadowed);
        }
        return field==null||field.declaration.getModifiers().getFlags().contains(Modifier.STATIC)
                ?null:SpringDispatchEvidence.injectionQualifier(field);
    }

    /** 매개변수의 실제 선언 타입이 정확히 일치하는 구현 후보를 기록한다. 상속 조회와 동일한 경계를 사용한다. */
    private void dispatchCandidates(Type caller,MethodTree method,MethodInvocationTree call,Target target,SemanticEntry row){
        Type declared=target.type;MethodTree contract=target.method;
        if(declared.c.getKind()!=Tree.Kind.INTERFACE||contract.getBody()!=null||!contract.getTypeParameters().isEmpty())return;
        List<String> signature=invocations.exactSignature(declared,contract);if(signature==null)return;
        int remaining=Math.max(0,settings.maxPathsPerEntry-row.dispatchFacts.size());
        SpringDispatchEvidence.Injection injection=injectionQualifier(caller,method,call);
        for(Type impl:implementations.getOrDefault(declared,Collections.emptyList())){
            // 호출 모듈에서 보이지 않는 동명 타입 및 구현은 연결하지 않는다.
            if(!declarations.visible(caller.u,impl.u))continue;
            List<Target> methods=invocations.methodChoices(impl,caller,contract.getName().toString(),contract.getParameters().size(),false,new HashSet<Type>(),0,new int[]{0},impl);
            if(methods==null)continue;
            List<Target> matching=new ArrayList<>();
            for(Target choice:methods){MethodTree candidate=choice.method;Type declaration=choice.type;
                Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=candidate.getModifiers().getFlags();
                if(!candidate.getName().contentEquals(contract.getName())||candidate.getBody()==null||flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)||!flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.PUBLIC)||!candidate.getTypeParameters().isEmpty()||!signature.equals(invocations.exactSignature(declaration,candidate)))continue;
                // 반환 타입의 공변성은 추정하지 않는다. 정확히 일치하는 선언만 후보로 보존한다.
                String a=declaredTypes.resolve(declared.u,contract.getReturnType().toString(),Collections.emptyMap(),0),b=declaredTypes.resolve(declaration.u,candidate.getReturnType().toString(),Collections.emptyMap(),0);
                if(a==null||!a.equals(b)||!invocations.sameDispatchType(declared.u,declaration.u,a))continue;
                if(signature.stream().anyMatch(name->!invocations.sameDispatchType(declared.u,declaration.u,name)))continue;
                matching.add(choice);
            }
            if(matching.size()==1){Target selected=matching.get(0);Type declaration=selected.type;MethodTree candidate=selected.method;
                if(remaining--<=0){row.add("DIAGNOSTICS","인터페이스 구현 후보 탐색 상한 도달 / "+caller.u.loc(call));return;}
                String origin=semanticMethodKey(caller,method),contractKey=semanticMethodKey(declared,contract),implKey=semanticMethodKey(declaration,candidate);
                String proof=caller.u.loc(call)+" / 구현 선언 "+declaration.u.loc(candidate)+(declaration==impl?"":" / 상속 구현 타입 "+impl.fq);
                String id=StableId.of("DISPATCH",caller.u.module,origin,Integer.toString(structuralCallIndex(method,call)),declared.u.module,contractKey,impl.u.module,implKey);
                if(declaration!=impl)id=StableId.of("DISPATCH",id,impl.fq);
                SpringDispatchEvidence.Candidate spring=springDispatch.computeIfAbsent(impl,SpringDispatchEvidence.Candidate::new);
                String bean=spring.describe(spring.match(injection));
                if(injection!=null)proof+=" / 주입 한정자 "+injection.evidence;
                row.dispatchFacts.add(new DispatchFact(id,origin,contractKey,implKey,proof,bean));
                row.add("CALL_PATH",id+" / "+contractKey+" → "+implKey+" / 구현 후보 / "+bean+" / "+proof);
            }
        }
    }
    /** 경로별 값 흐름과 달리 선언 기반 호출 후보는 메서드 자체의 정적 요약이다. */
    private static final class StaticCall {
        final Tree site;
        final Target target;
        final CallFact fact;
        final boolean bindingConfirmed;
        final String unresolvedSelector;
        final List<String> diagnostics;
        StaticCall(Tree site,Target target,CallFact fact,boolean bindingConfirmed,String unresolvedSelector,List<String> diagnostics){
            this.site=site;this.target=target;this.fact=fact;this.bindingConfirmed=bindingConfirmed;this.unresolvedSelector=unresolvedSelector;
            this.diagnostics=Collections.unmodifiableList(new ArrayList<>(diagnostics));
        }
    }
    private final Map<MethodTree,List<StaticCall>> staticCalls=new IdentityHashMap<>();
    private final Map<MethodTree,MethodReference> reachableMethods=new IdentityHashMap<>();
    private final CallSiteCoverage callSiteCoverage=new CallSiteCoverage();
    /** 생성 표현식의 선언 후보. 실제 생성과 초기화 효과는 공통 생성자 실행기가 평가한다. */
    private ConstructorResolver.Selection staticConstructorDeclaration(Type caller,MethodTree method,NewClassTree creation,MethodLexicalIndex lexical){
        Map<String,String> variables=invocations.declarationVariables(caller,method);
        InvocationResolver.Creation chosen=invocations.construction(caller,method,methodShape(method),creation,lexical.at(creation),variables,lexical);
        return chosen==null?ConstructorResolver.UNKNOWN:chosen.selection;
    }
    /** this/super 생성자 위임은 일반 상속 메서드 후보와 섞지 않는다. */
    private ConstructorResolver.Selection delegatedConstructorDeclaration(Type caller,MethodTree method,MethodInvocationTree call,Map<String,String> receivers,MethodLexicalIndex lexical){
        if(!(call.getMethodSelect() instanceof IdentifierTree))return ConstructorResolver.UNKNOWN;
        String name=((IdentifierTree)call.getMethodSelect()).getName();Type owner=caller;
        if(name.equals("super")){
            Tree parent=caller.c.getExtendsClause();if(parent==null)return ConstructorResolver.UNKNOWN;
            String use=invocations.resolveType(caller,parent.toString(),invocations.declarationOwnerVariables(caller));
            owner=invocations.uniqueType(caller,use);if(owner==null)return ConstructorResolver.UNKNOWN;
        }else if(!name.equals("this"))return ConstructorResolver.UNKNOWN;
        Map<String,String> variables=invocations.declarationVariables(caller,method);
        return ConstructorResolver.select(owner,caller,call.getArguments(),receivers,invocations,owner!=caller,delegationOwner(caller,owner),
                ConstructorResolver.explicitTypes(invocations,caller,call.getTypeArguments(),variables),variables,lexical);
    }
    /** 진입점마다 같은 메서드를 다시 순회하지 않는다. 지역 변수의 선언 순서 및 복합 블록 경계를 유지한다. */
    private List<StaticCall> staticCallSummary(Type t,MethodTree m){
        return staticCalls.computeIfAbsent(m,ignored->scanStaticCalls(t,m,true));
    }
    private boolean closedCallScope(Type owner,MethodTree method){
        MethodLexicalIndex lexical=lexicalIndex(owner,method);
        for(StaticCall call:staticCallSummary(owner,method)){
            if(!(call.site instanceof MethodInvocationTree)||call.target==null||!call.bindingConfirmed)continue;
            MethodInvocationTree site=(MethodInvocationTree)call.site;
            if(site==AllocationExecution.delegation(method))continue;
            if(call.target.method.getModifiers().getFlags().contains(Modifier.STATIC)
                    &&objectLayouts.layout(call.target.type).unknownStaticInitializer)return false;
            InvocationResolver.Dispatch dispatch=invocations.dispatch(owner,site,lexical.at(site),call.target,null);
            // 오버라이드 가능성이 남은 호출은 지역 실행만으로 폐쇄 범위의 증명이 되지 않는다.
            if(!dispatch.exhaustive||dispatch.ambiguous)return false;
        }
        return true;
    }
    /** 초기화 계획은 원본 호출을 유지한다. 합성 메서드에 공개 심볼 ID를 부여하지 않는다. */
    private List<StaticCall> scanStaticCalls(Type t,MethodTree m,boolean reportEdges){
        List<StaticCall> calls=new ArrayList<>();MethodLexicalIndex lexical=lexicalIndex(t,m);
        MethodInvocationTree delegation=m.getReturnType()==null?AllocationExecution.delegation(m):null;
        new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitNewClass(NewClassTree creation,Void n){
                Tree context=methodShape(m).assignmentContext(creation);
                if(context instanceof VariableTree&&((VariableTree)context).getType()!=null){
                    String declared=invocations.resolveType(t,((VariableTree)context).getType().toString(),invocations.declarationVariables(t,m));
                    CollectionExecution.Operation platform=invocations.platformCollection(t,creation,declared);
                    if(platform!=null){
                        callSiteCoverage.observeDeclaration(creation,platform);
                        return super.visitNewClass(creation,n);
                    }
                }
                addConstructor(creation,staticConstructorDeclaration(t,m,creation,lexical),
                        reportEdges?"NEW:"+structuralNodeIndex(m,creation):null);
                return super.visitNewClass(creation,n);
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree call,Void n){
                Map<String,String> receivers=lexical.at(call);
                String ordinal=reportEdges?Integer.toString(structuralCallIndex(m,call)):null;
                if(call==delegation){
                    addConstructor(call,delegatedConstructorDeclaration(t,m,call,receivers,lexical),"DELEGATE:"+ordinal);
                }else{
                    CollectionExecution.Operation platform=invocations.collectionOperation(t,call,receivers,
                            invocations.declarationVariables(t,m),lexical);
                    if(platform!=null){
                        callSiteCoverage.observeDeclaration(call,platform);
                        return super.visitMethodInvocation(call,n);
                    }
                    List<String> diagnostics=new ArrayList<>();
                    ObjectLayoutIndex.Slot accessor=invocations.recordAccessor(t,call,receivers);
                    Target target=accessor==null?contextualTarget(t,m,call,receivers,null,diagnostics::add):null;
                    Tree declaration=accessor!=null?accessor.declaration:
                            target!=null&&target.binding!=null&&!target.unresolved?target.method:null;
                    add(call,target,declaration,ordinal,diagnostics);
                }
                return super.visitMethodInvocation(call,n);
            }
            private void addConstructor(Tree site,ConstructorResolver.Selection selection,String ordinal){
                Target target=reportEdges&&selection.method!=null?new Target(selection.owner,selection.method,selection.types):null;
                add(site,target,selection.declaration(),ordinal,Collections.emptyList());
            }
            private void add(Tree site,Target target,Tree declaration,String ordinal,List<String> diagnostics){
                if(declaration!=null)callSiteCoverage.observeDeclaration(site,declaration);
                else callSiteCoverage.observe(site,false);
                if(!reportEdges)return;
                CallFact fact=null;
                if(target!=null){
                    String caller=semanticMethodKey(t,m),callee=semanticMethodKey(target.type,target.method);
                    String callerId=StableId.of("SYMBOL",caller),calleeId=StableId.of("SYMBOL",callee);
                    fact=new CallFact(StableId.of("CALL",callerId,calleeId,ordinal),callerId,calleeId,caller,callee,t.u.loc(site));
                }
                String selector=null;
                if(declaration==null&&target==null&&site instanceof MethodInvocationTree){
                    String syntax=((MethodInvocationTree)site).getMethodSelect().toString();
                    // 호출 인자나 리터럴을 포함하는 복합 표현식은 출력하지 않는다.
                    if(syntax.matches("[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*"))selector=syntax;
                }
                if(fact!=null||selector!=null||!diagnostics.isEmpty())
                    calls.add(new StaticCall(site,target,fact,declaration!=null,selector,diagnostics));
            }
        }.scan(m.getBody(),null);
        return Collections.unmodifiableList(calls);
    }
    /** 정적 요약을 재사용하되 방문/깊이/DI 후보 상한은 진입점별로 적용한다. */
    private void trace(Type t,MethodTree m,SemanticEntry row,Set<String> visited,int depth){
        if(depth>settings.maxCallDepth||visited.size()>=settings.maxPathsPerEntry){row.mapperTraceIncomplete=true;row.add("DIAGNOSTICS","호출 후보 탐색 상한 도달");return;}
        String key=methodKey(t,m);
        MethodReference declaration=recordReachability(t,m,row,key);
        if(depth==0)row.entryMethodId=declaration.id;
        if(t.u.ann(m.getModifiers(),"org.springframework.transaction.annotation.Transactional")!=null||t.u.ann(t.c.getModifiers(),"org.springframework.transaction.annotation.Transactional")!=null)row.add("CONTEXT","@Transactional 선언 / 실제 트랜잭션 적용 미확인 / "+t.u.loc(m));
        if(!visited.add(key)||m.getBody()==null)return;
        for(StaticCall call:staticCallSummary(t,m)){
            for(String diagnostic:call.diagnostics)row.add("DIAGNOSTICS",diagnostic);
            if(call.target==null){
                if(call.unresolvedSelector!=null)row.add("CALL_PATH",key+" → "+call.unresolvedSelector+" / 대상 미귀속 / "+t.u.loc(call.site));
                if(!call.diagnostics.isEmpty())row.mapperTraceIncomplete=true;
                continue;
            }
            Type owner=call.target.type;MethodTree next=call.target.method;String fq=owner.fq+"."+next.getName();
            String basis=call.bindingConfirmed?"타입·인자 변환 기반 후보":"선언 후보 / 인자 변환 미확정";
            if(!call.bindingConfirmed)row.mapperTraceIncomplete=true;
            row.add("CALL_PATH",key+" → "+fq+" / "+basis+" / "+call.fact.evidence);row.callFacts.add(call.fact);
            if(next.getBody()==null&&owner.c.getKind()==Tree.Kind.INTERFACE&&call.site instanceof MethodInvocationTree){
                String method=methodKey(owner,next);
                row.mapperCallSites.putIfAbsent(call.fact.id,new MapperCallAssessment(fq,method,owner.u.module,owner.u.file.scope));
                dispatchCandidates(t,m,(MethodInvocationTree)call.site,call.target,row);
                row.mapperCandidates.add(fq);
                row.mapperScopes.computeIfAbsent(fq,k->new TreeSet<>()).add(owner.u.module);
                recordReachability(owner,next,row,method);
            }else trace(owner,next,row,visited,depth+1);
        }
    }
    private MethodReference recordReachability(Type owner,MethodTree method,SemanticEntry row,String key){
        MethodReference declaration=reachableMethods.computeIfAbsent(method,
                ignored->new MethodReference(owner.u.file.relativePath,semanticMethodKey(owner,method),key));
        row.methodCandidates.add(key);
        row.reachableMethods.putIfAbsent(declaration.id,declaration);
        return declaration;
    }
    /** 수신자의 원시 타입만 확인한다. 제네릭 타입 인자는 호출의 데이터 의미로 임의 추정하지 않는다. */
    private static String rawType(Unit unit,String type){if(type.equals("<unresolved-local-type>"))return type;int generic=type.indexOf('<');return unit.resolve(generic<0?type:type.substring(0,generic));}
    /** 명시적인 타입·호출 근거로 HTTP/파일/메시지/캐시/메일/DB 선언 후보를 수집한다. */
    private void collectEffects(Type t,MethodTree method){if(method.getBody()==null)return;
        List<CallEffect> effects=methodEffects.computeIfAbsent(methodKey(t,method),k->new ArrayList<>());MethodLexicalIndex lexical=lexicalIndex(t,method);
        new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitNewClass(NewClassTree node,Void n){String type=rawType(t.u,node.getIdentifier().toString());if(SinkCatalog.kind(type,"<init>")==SinkCatalog.Kind.FILE)effect(type,"<init>",node,SinkCatalog.Kind.FILE);return super.visitNewClass(node,n);}
            @Override public Void visitMethodInvocation(MethodInvocationTree call,Void n){Map<String,String> receivers=lexical.at(call);HttpChain fluent=httpChain(t.u,call,receivers);if(fluent!=null)effect(fluent.type,fluent.verb+(fluent.type.equals("java.net.http.HttpClient")?"."+callName(call):".retrieve"),call,SinkCatalog.Kind.HTTP);else if(call.getMethodSelect() instanceof MemberSelectTree){MemberSelectTree select=(MemberSelectTree)call.getMethodSelect();String receiver=select.getExpression().toString(),name=select.getIdentifier().toString(),type=receiverType(t,method,call,receivers);if(type==null&&t.u.resolve(receiver).equals("java.nio.file.Files"))type="java.nio.file.Files";if(type!=null){type=rawType(t.u,type);SinkCatalog.Kind kind=SinkCatalog.kind(type,name);if(kind!=null&&kind!=SinkCatalog.Kind.LOG&&kind!=SinkCatalog.Kind.COMMAND&&(!(JdbcApi.PREPARED.equals(type)||JdbcApi.CALLABLE.equals(type))||JdbcApi.preparedExecution(type,name,call.getArguments().size())))effect(type,name,call,kind);List<Type> definitions=scopedTypes(t.u,type);if(definitions.size()==1&&definitions.get(0).c.getKind()==Tree.Kind.INTERFACE&&definitions.get(0).u.ann(definitions.get(0).c.getModifiers(),"org.springframework.cloud.openfeign.FeignClient")!=null)effect(type,name,call,SinkCatalog.Kind.HTTP);}}
                return super.visitMethodInvocation(call,n);}
            private void effect(String type,String method,Tree at,SinkCatalog.Kind kind){String location=t.u.loc(at);String id=StableId.of("INTERFACE",semanticMethodKey(t,methodTree()),Integer.toString(structuralNodeIndex(methodTree(),at)),type,method);String key=kind==SinkCatalog.Kind.HTTP||kind==SinkCatalog.Kind.MAIL?"EXTERNAL":kind==SinkCatalog.Kind.DB?"CONTEXT":"OTHER_SINKS";effects.add(new CallEffect(key,id+" / "+kind+" / "+type+"."+method+" 선언 호출 / 실제 목적지·동작 미확인 / "+location,t.u.file.relativePath,location,at));}
            private MethodTree methodTree(){return method;}
        }.scan(method.getBody(),null);
    }
    /** javax/jakarta의 동일 JPA 선언만 해석한다. 사용자 동명 어노테이션은 포함하지 않는다. */
    private static AnnotationTree jpa(Unit u,ModifiersTree mods,String name){AnnotationTree first=u.ann(mods,"javax.persistence."+name);return first!=null?first:u.ann(mods,"jakarta.persistence."+name);}
    /** 명시 Entity/Table/Column과 ID 매핑을 수집한다. 암묵 명명 및 생성 SQL을 확정하지 않는다. */
    private void collectEntity(Type t,SemanticResult result){
        AnnotationTree entity=jpa(t.u,t.c.getModifiers(),"Entity");if(entity==null)return;
        String fq=t.fq;String name=literal(arg(entity,"name"));if(name==null)name=t.c.getSimpleName().toString();if(!JpaMapping.identifier(name))return;
        AnnotationTree tableAnn=jpa(t.u,t.c.getModifiers(),"Table");String table=literal(arg(tableAnn,"name")),schema=literal(arg(tableAnn,"schema")),catalog=literal(arg(tableAnn,"catalog"));
        if(!JpaMapping.identifier(table)||arg(tableAnn,"schema")!=null&&schema==null||arg(tableAnn,"catalog")!=null&&catalog==null||schema!=null&&!schema.isEmpty()&&!JpaMapping.identifier(schema)||catalog!=null&&!catalog.isEmpty())table="";
        else if(schema!=null&&!schema.isEmpty())table=schema+"."+table;
        JpaMapping mapping=new JpaMapping(fq,name,table,t.u.loc(t.c),!table.isEmpty()&&t.c.getExtendsClause()==null&&jpa(t.u,t.c.getModifiers(),"Access")==null);
        // JPA 접근 방식은 ID 필드 선언에서만 추론한다. 메서드 ID·Access 재정의는 안전하게 제외한다.
        boolean fieldId=false,methodId=false;
        for(Tree member:t.c.getMembers())if(member instanceof VariableTree){VariableTree v=(VariableTree)member;fieldId|=jpa(t.u,v.getModifiers(),"Id")!=null;}else if(member instanceof MethodTree){MethodTree m=(MethodTree)member;methodId|=jpa(t.u,m.getModifiers(),"Id")!=null||jpa(t.u,m.getModifiers(),"EmbeddedId")!=null;}
        if(fieldId&&!methodId&&jpa(t.u,t.c.getModifiers(),"Access")==null&&!table.isEmpty())for(Tree member:t.c.getMembers())if(member instanceof VariableTree){VariableTree v=(VariableTree)member;
            if(v.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)||v.getModifiers().getFlags().contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.TRANSIENT)||jpa(t.u,v.getModifiers(),"Transient")!=null)continue;
            AnnotationTree column=jpa(t.u,v.getModifiers(),"Column");String col=literal(arg(column,"name"));boolean complex=false;for(String n:Arrays.asList("Embedded","EmbeddedId","Access","OneToMany","OneToOne","ManyToOne","ManyToMany"))complex|=jpa(t.u,v.getModifiers(),n)!=null;
            if(!JpaMapping.identifier(col)||complex||arg(column,"table")!=null){mapping.complete=false;continue;}
            mapping.columns.put(v.getName().toString(),col);if(jpa(t.u,v.getModifiers(),"Id")!=null)mapping.ids.add(v.getName().toString());
        }else mapping.complete=false;
        if(mapping.ids.size()!=1)mapping.complete=false;
        entities.put(t,mapping);
        SemanticEntry row=new SemanticEntry(StableId.of("ENTITY",t.u.file.relativePath,fq),"UNLINKED","DB·SQL");row.evidence(t.u.file.relativePath,mapping.evidence);row.confidence(Confidence.PARTIAL);row.add("CONTEXT","JPA Entity 선언: "+fq);mapping.describe(row);result.rows.add(row);
    }
    /** Spring Data 저장소의 직접 상속 제네릭에서 Entity를 확인한다. 복합 상속/모호한 타입은 미해결이다. */
    private JpaMapping repositoryEntity(Type repository){
        if(repository.c.getKind()!=Tree.Kind.INTERFACE)return null;JpaMapping found=null;
        for(Tree parent:repository.c.getImplementsClause())if(parent instanceof ParameterizedTypeTree){ParameterizedTypeTree p=(ParameterizedTypeTree)parent;String name=repository.u.resolve(p.getType().toString());if(!Arrays.asList("org.springframework.data.jpa.repository.JpaRepository","org.springframework.data.repository.CrudRepository","org.springframework.data.repository.ListCrudRepository").contains(name)||p.getTypeArguments().size()!=2)continue;
            List<Type> matches=scopedTypes(repository.u,repository.u.resolve(p.getTypeArguments().get(0).toString()));JpaMapping candidate=matches.size()==1?entities.get(matches.get(0)):null;if(candidate==null||found!=null&&found!=candidate)return null;found=candidate;
        }return found;
    }
    private JpaMapping jpaRepositoryCall(Type owner,String receiverType,String method,int count){
        boolean basic=count==0&&Arrays.asList("findAll","count","deleteAll").contains(method)
                ||count==1&&Arrays.asList("findById","existsById","deleteById","save").contains(method);
        if(!basic||receiverType==null)return null;
        List<Type> receivers=scopedTypes(owner.u,receiverType);
        if(receivers.size()!=1||!receivers.get(0).namedMethods(method).isEmpty())return null;
        return repositoryEntity(receivers.get(0));
    }
    /** 명시 @Query를 분석하고 직접 상속된 Repository 기본 메서드 호출의 후보를 수집한다. */
    private void collectJpaQueries(Type t,MethodTree m,SemanticResult r){
        AnnotationTree query=t.u.ann(m.getModifiers(),"org.springframework.data.jpa.repository.Query");
        if(query!=null){String name=t.fq+"."+m.getName();ExpressionTree nativeExpr=arg(query,"nativeQuery");boolean nativeQuery=nativeExpr instanceof LiteralTree&&Boolean.TRUE.equals(((LiteralTree)nativeExpr).getValue());
            SqlRuleCoverage.Target target=sqlRuleCoverage.declare(query,StableId.of("SQL",semanticMethodKey(t,m)+(nativeQuery?":JPA":":JPQL")),t.u.loc(query),false);
            String text=routeConstant(t,arg(query,"value"),new HashSet<>(),0);
            if(nativeQuery){SemanticEntry row=SqlSourceAnalyzer.statementEntry(settings,name,methodKey(t,m),semanticMethodKey(t,m)+":JPA",t.u.loc(query),"JPA nativeQuery 선언 (바인딩 표기 정규화)",text,false,scope(t,m),SqlLexicalInput.BindStyle.JPA_NATIVE,target,t.u.module,ddl);r.sqlRows.add(row);}
            else {SemanticEntry row=jpaRow(t,m,query,"JPA @Query 선언",semanticMethodKey(t,m)+":JPQL");JpaMapping model=repositoryEntity(t);boolean complete=(nativeExpr==null||nativeExpr instanceof LiteralTree&&Boolean.FALSE.equals(((LiteralTree)nativeExpr).getValue()))&&model!=null&&model.jpql(row,text);if(!complete)row.add("DIAGNOSTICS","JPQL/Entity 또는 nativeQuery 조건 미해결; 원문 미출력");target.evaluate(row,settings,false,complete);r.sqlRows.add(row);}
        }
        if(m.getBody()==null)return;MethodLexicalIndex lexical=lexicalIndex(t,m);
        new TreeScanner<Void,Void>(){
            @Override public Void visitClass(ClassTree node,Void n){return null;}
            @Override public Void visitLambdaExpression(LambdaExpressionTree node,Void n){return null;}
            @Override public Void visitMethodInvocation(MethodInvocationTree call,Void n){
                Map<String,String> receiverTypes=lexical.at(call);
                if(call.getMethodSelect() instanceof MemberSelectTree){
                    MemberSelectTree s=(MemberSelectTree)call.getMethodSelect();String method=s.getIdentifier().toString();
                    String type=receiverTypes.get(s.getExpression().toString());
                    JpaMapping model=jpaRepositoryCall(t,type,method,call.getArguments().size());
                    if(model!=null){
                        SemanticEntry row=jpaRow(t,m,call,"Repository "+type+"."+method+" 기본 연산 후보",semanticMethodKey(t,m)+":REPO:"+structuralCallIndex(m,call));
                        row.sqlCallSite=true;
                        model.repository(row,method);
                        r.sqlRows.add(row);
                    }
                }return super.visitMethodInvocation(call,n);
            }
        }.scan(m.getBody(),null);
    }
    /** JPA 선언 ID와 실제 호출 메서드 후보를 공통 SQL 결과와 연결한다. */
    private static SemanticEntry jpaRow(Type t,MethodTree m,Tree at,String origin,String key){SemanticEntry row=new SemanticEntry(StableId.of("SQL",key),"UNLINKED","DB·SQL");row.sourceModule=t.u.module;row.sourceScope=t.u.file.scope;row.sqlMethodKey=methodKey(t,m);row.sqlDeclaration=FindingScope.file(t.u.file.relativePath);row.put("SQL",origin);row.evidence(t.u.file.relativePath,t.u.loc(at)+" / "+origin);row.confidence(Confidence.PARTIAL);return row;}
    /** 명시적 MyBatis 어노테이션과 타입이 확인되는 JDBC 호출만 SQL 선언 후보로 수집한다. */
    private void collectSql(Type t,MethodTree m,SemanticResult r){
        r.sqlRows.addAll(new SqlDeclarationAnalyzer(settings,sqlRuleCoverage,ddl).analyze(t,m,methodKey(t,m),semanticMethodKey(t,m),
                call->receiverType(t,m,call,lexicalIndex(t,m).at(call)),call->structuralCallIndex(m,call),(site,expression)->{
                    return site instanceof MethodInvocationTree?sourceString(t,m,expression):routeConstant(t,expression,new HashSet<>(),0);
                }));
    }
    /** 수신 표현식의 선언 타입을 호출 분석, 규칙 및 SQL 수집에서 공유한다. */
    private String receiverType(Type owner,MethodTree method,MethodInvocationTree call,Map<String,String> scope){
        if(!(call.getMethodSelect() instanceof MemberSelectTree))return null;
        ExpressionTree receiver=((MemberSelectTree)call.getMethodSelect()).getExpression();
        String type=invocations.expressionType(owner,receiver,scope,invocations.declarationVariables(owner,method),lexicalIndex(owner,method));
        return type==null||type.isEmpty()?null:rawType(owner.u,type);
    }
    /** 메서드 오버로드 구분용 선언 파라미터 타입 목록. */
    private static String paramTypes(MethodTree m){List<String> p=new ArrayList<>();for(VariableTree v:m.getParameters())p.add(variableType(v));return String.join(",",p);}
    /** 명시적 업무 설명 후보를 우선하고 과도한 원문 복사를 방지한다. */
    /** 메타데이터를 투영하기 전에, 명시 요청 기본값과 설명에서 동일 인증값을 대조할 근거를 수집한다. */
    private void observeRequestMetadata(Type owner,MethodTree method,RequestCredentials credentials){
        for(VariableTree parameter:method.getParameters()){
            for(String binding:Arrays.asList("RequestParam","RequestHeader","CookieValue","PathVariable")){
                AnnotationTree declaration=binding(owner,parameter,binding);
                String location=binding.equals("RequestParam")?"query":binding.equals("RequestHeader")?"header":
                        binding.equals("CookieValue")?"cookie":"path";
                if(declaration==null)continue;
                String name=requestWireName(declaration,parameter.getName().toString());
                ExpressionTree value=arg(declaration,"defaultValue");
                if(name!=null&&credentials.protects(location,name))
                    credentials.remember(routeConstant(owner,value,new HashSet<>(),0));
            }
            fieldDescription(owner.u,parameter,credentials::description);
        }
        AnnotationTree operation=owner.u.ann(method.getModifiers(),"io.swagger.v3.oas.annotations.Operation");
        AnnotationTree swagger=owner.u.ann(method.getModifiers(),"io.swagger.annotations.ApiOperation");
        AnnotationTree tag=owner.u.ann(owner.c.getModifiers(),"io.swagger.v3.oas.annotations.tags.Tag");
        for(AnnotationTree annotation:Arrays.asList(operation,swagger,tag))
            for(String key:Arrays.asList("summary","description","value","notes","tags","name"))
                for(ExpressionTree item:values(arg(annotation,key)))
                    credentials.observeMetadata(routeConstant(owner,item,new HashSet<>(),0));
    }

    private void routeNames(Type owner,MethodTree method,String path,SemanticEntry row){
        AnnotationTree operation=owner.u.ann(method.getModifiers(),"io.swagger.v3.oas.annotations.Operation");
        AnnotationTree swagger=owner.u.ann(method.getModifiers(),"io.swagger.annotations.ApiOperation");
        String name=SourceNames.evidence(declarations,owner.u,method.getModifiers(),method,row.credentials::description,row,"API 이름",
                "io.swagger.v3.oas.annotations.Operation#summary","io.swagger.annotations.ApiOperation#value");
        Map<String,String> purposes=new LinkedHashMap<>();
        String modern=row.credentials.description(Objects.toString(literal(arg(operation,"description")),""));
        String legacy=row.credentials.description(Objects.toString(literal(arg(swagger,"notes")),""));
        String doc=SourceNames.comment(method,row.credentials::description);
        if(!modern.isEmpty())purposes.put("Operation#description / "+owner.u.loc(operation),modern);
        if(!legacy.isEmpty())purposes.put("ApiOperation#notes / "+owner.u.loc(swagger),legacy);
        if(!doc.isEmpty())purposes.put("Javadoc / "+owner.u.loc(method),doc);
        String purpose=purposes.isEmpty()?"":purposes.values().iterator().next();
        SourceNames.publish(row,"API 설명",purposes,purpose);
        if(name.isEmpty()&&SourceNames.korean(purpose))name=purpose;
        row.put("NAME_KO",name.isEmpty()?methodLabel(method.getName()):name);
        row.put("PURPOSE",purpose.isEmpty()?(name.isEmpty()?"미확인":name):purpose);
        Set<String> tags=new LinkedHashSet<>();
        Map<String,String> categories=new LinkedHashMap<>();
        for(AnnotationTree annotation:Arrays.asList(operation,swagger)){
            int index=0;
            for(ExpressionTree item:values(arg(annotation,"tags"))){
                String tag=row.credentials.description(Objects.toString(routeConstant(owner,item,new HashSet<>(),0),""));
                if(!tag.isEmpty()){
                    tags.add(tag);
                    categories.put(annotation.getAnnotationType()+"#tags["+index+"] / "+owner.u.loc(item),tag);
                }
                index++;
            }
        }
        // 메서드가 표시 분류를 정해도 클래스 선언은 독립적인 출처로 남긴다.
        AnnotationTree tag=owner.u.ann(owner.c.getModifiers(),"io.swagger.v3.oas.annotations.tags.Tag");
        if(tag!=null){
            String category=row.credentials.description(Objects.toString(routeConstant(owner,arg(tag,"name"),new HashSet<>(),0),""));
            if(!category.isEmpty()){
                categories.put("Tag#name / "+owner.u.loc(tag),category);
                if(tags.isEmpty())tags.add(category);
            }
        }
        for(Map.Entry<String,String> candidate:categories.entrySet()){
            String detail="업무 분류 / "+candidate.getKey()+" / "+candidate.getValue()
                    +(tags.contains(candidate.getValue())?" / 소스 선택":" / 후보");
            row.add("ENTRY_SOURCE",detail);
            if(!tags.contains(candidate.getValue()))row.add("SPEC_DIFF",detail);
        }
        if(tags.isEmpty()){
            String category=SourceNames.infer(owner.c.getSimpleName().replaceFirst("(Controller|Resource|Api)$",""),settings.dictionary);
            if(category.isEmpty()&&path.matches("/[A-Za-z0-9_-]+/?"))category=SourceNames.infer(path,settings.dictionary);
            if(!category.isEmpty())tags.add("[추론] "+category);
        }
        if(!tags.isEmpty())row.put("CATEGORY",String.join(", ",tags));
        if(!name.isEmpty()||!purpose.isEmpty())row.add("ENTRY_SOURCE","소스 명시 설명 / "+owner.u.loc(method));
    }
    /** 비밀값일 가능성이 있는 설명은 원문 대신 미확인 상태로 남긴다. */
    static String safeDescription(String v){String s=v.replaceAll("[\\p{Cntrl}]"," ").trim();if(s.length()>200||RequestCredentials.describedValue(s)||s.matches(".*[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}.*")||s.matches(".*[0-9]{2,4}[- ][0-9]{3,4}[- ][0-9]{4}.*")||s.matches("(?is).*(password|secret|token|api.?key|https?://|[0-9]{6,}|[A-Za-z0-9+/=_-]{25,}).*"))return "";return s;}
    /** 직접 선언한 단순 enum만 이름 기반 직렬화 후보로 지원한다. 커스텀 생성자·값 변환·별칭은 추정하지 않는다. */
    private List<String> enumValues(Unit unit,String type){
        List<Type> found=scopedTypes(unit,unit.resolve(type));if(found==null||found.size()!=1)return Collections.emptyList();
        Type declaration=found.get(0);if(declaration.c.getKind()!=Tree.Kind.ENUM||!declaration.c.getModifiers().getAnnotations().isEmpty()||!declaration.c.getImplementsClause().isEmpty())return Collections.emptyList();
        List<String> out=new ArrayList<>();
        for(Tree member:declaration.c.getMembers()){
            if(!(member instanceof VariableTree))return Collections.emptyList();
            VariableTree value=(VariableTree)member;
            if(!(value.getInitializer() instanceof NewClassTree)||!variableType(value).equals(declaration.c.getSimpleName().toString())||!value.getModifiers().getAnnotations().isEmpty())return Collections.emptyList();
            NewClassTree init=(NewClassTree)value.getInitializer();
            if(init.getClassBody()!=null||!init.getArguments().isEmpty()||!value.getName().toString().matches("[A-Za-z_][A-Za-z0-9_]{0,39}"))return Collections.emptyList();
            out.add(value.getName().toString());if(out.size()>128)return Collections.emptyList();
        }
        return out;
    }
    /** enum에는 임의 문자열 대신 실제 선언 이름 중 첫 후보를 선택한다. */
    private Object scalarOrEnum(Unit unit,String type){Object value=resolvedScalar(unit,type);if(value!=null)return value;List<String> names=enumValues(unit,type);return names.isEmpty()?null:names.get(0);}
    /** 쿼리 배열은 한 단계의 직접 스칼라 또는 enum 원소만 허용한다. */
    private String queryElement(Unit unit,String type){
        if(type.endsWith("[]"))return type.substring(0,type.length()-2);
        int i=type.indexOf('<');if(i>0&&type.endsWith(">")&&Arrays.asList("java.util.List","java.util.Set","java.util.Collection").contains(unit.resolve(type.substring(0,i))))return type.substring(i+1,type.length()-1).trim();
        return null;
    }
    /** 같은 이름을 반복하는 표준 Query 표현에 맞춰 한 원소의 합성 배열을 생성한다. */
    private Object querySample(Unit unit,String type){String element=queryElement(unit,type);if(element==null)return scalarOrEnum(unit,type);Object value=scalarOrEnum(unit,element);return value==null?null:Collections.singletonList(value);}
    /** OpenAPI 선언 후보는 검증된 스칼라/enum 및 단일 배열로만 표현한다. */
    private WireShape parameterShape(Unit unit,String type,String location){
        List<String> names=enumValues(unit,type);
        if(!names.isEmpty())return WireShape.enumeration(names);
        if(location.equals("multipart")&&unit.resolve(type).equals("org.springframework.web.multipart.MultipartFile"))return WireShape.binary();
        if(Arrays.asList("query","body","form","multipart").contains(location)){
            String element=queryElement(unit,type);
            if(element!=null&&scalarOrEnum(unit,element)!=null)return WireShape.array(parameterShape(unit,element,"scalar"));
        }
        return resolvedScalar(unit,type)!=null?WireShape.scalar(unit.resolve(type)):WireShape.unknown(type);
    }

    /** 구체 타입으로 해석한 제약을 동일한 검증 경로에 적용한다. */
    private ValidationSamples.Result validateSample(VariableTree field,Unit unit,Object value,String type){
        ValidationSamples.Result result=ValidationSamples.generate(field,unit::name,value,type);
        if(enumValues(unit,type).isEmpty()||value==null)return result;
        if(result.constraints.stream().allMatch(c->c.equals("NotNull")))return new ValidationSamples.Result(result.limits,value,result.constraints,"");
        return new ValidationSamples.Result(result.limits,null,result.constraints,"enum 복합 제약 미해결");
    }
    /** 동일 이름의 사용자 타입을 java.lang 스칼라로 간주하지 않는다. */
    private Object resolvedScalar(Unit unit,String type){
        String resolved=unit.resolve(type);
        if(resolved.equals("java.math.BigDecimal"))return new java.math.BigDecimal("1.25");
        if(resolved.equals("java.math.BigInteger"))return java.math.BigInteger.ONE;
        if(type.indexOf('.')<0&&!type.matches("byte|short|int|long|float|double|boolean")&&!resolved.equals(type)&&!resolved.equals("java.lang."+type))return null;
        return scalarValue(type);
    }
    /** JSON 및 URL 생성에 동일한 타입별 합성값을 제공한다. */
    private static Object scalarValue(String ty){String t=ty.replace("java.lang.","");String value=scalar(t);if(value==null)return null;if(t.matches("boolean|Boolean"))return Boolean.TRUE;if(t.matches("byte|short|int|long|Byte|Short|Integer|Long"))return 1;if(t.matches("float|double|Float|Double"))return 1.25d;return value;}
    /** 합성 요청에는 실제 소스 기본값 대신 무해한 타입별 예시를 사용한다. */
    private static String scalar(String t){if(t.matches("byte|short|int|long|Byte|Short|Integer|Long"))return "1";if(t.matches("boolean|Boolean"))return "true";if(t.matches("float|double|Float|Double"))return "1.25";if(t.matches("String|java.lang.String"))return "sample";return null;}
    /** 경로 리터럴·문자열 연결·명시적 static final String 상수만 평가한다. */
    private List<String> paths(Type type,AnnotationTree a){
        if(a==null)return Collections.singletonList("");ExpressionTree e=arg(a,"path");if(e==null)e=arg(a,"value");if(e==null)return Collections.singletonList("");
        if(values(e).isEmpty())return Collections.singletonList("");List<String> out=new ArrayList<>();for(ExpressionTree v:values(e)){String value=routeConstant(type,v,new HashSet<>(),0);
            if(!RouteSafety.safe(value,512))return Collections.emptyList();
            if(!out.contains(value))out.add(value);}
        return out;
    }
    /** 대상 실행 없이 문자열 상수만 재귀 해석한다. 순환·비상수·복수 타입은 거부한다. */
    private String routeConstant(Type type,ExpressionTree e,Set<String> active,int depth){
        return routeConstant(type,e,active,depth,null,null);
    }
    /** 문자열 값을 사용 위치에서 해석하며, 가려진 필드로 돌아가지 않는다. */
    private String sourceString(Type type,MethodTree method,ExpressionTree expression){
        return routeConstant(type,expression,new HashSet<>(),0,lexicalIndex(type,method),strings(method));
    }
    private String routeConstant(Type type,ExpressionTree e,Set<String> active,int depth,MethodLexicalIndex lexical,StaticStrings locals){
        if(e==null||depth>16)return null;
        String value=locals==null?literal(e):locals.get(e);
        if(value!=null)return value;
        if(e instanceof ParenthesizedTree)return routeConstant(type,((ParenthesizedTree)e).getExpression(),active,depth+1,lexical,locals);
        if(e instanceof BinaryTree&&e.getKind()==Tree.Kind.PLUS){
            BinaryTree b=(BinaryTree)e;
            String left=routeConstant(type,b.getLeftOperand(),active,depth+1,lexical,locals);
            String right=routeConstant(type,b.getRightOperand(),active,depth+1,lexical,locals);
            return left==null||right==null||left.length()+right.length()>512?null:left+right;
        }
        if(lexical!=null){
            ExpressionTree root=e;
            while(root instanceof MemberSelectTree)root=((MemberSelectTree)root).getExpression();
            if(root instanceof IdentifierTree&&(lexical.localReference((IdentifierTree)root)
                    ||e instanceof MemberSelectTree&&lexical.typeShadowed(root.toString())))return null;
        }
        Type owner=type;String name;
        if(e instanceof IdentifierTree){
            name=e.toString();
            if(!declarations.shadowsValue(type,name)){
                String imported=declarations.importedValueOwner(type.u,name,"");
                List<Type> candidates=scopedTypes(type.u,imported);
                if(candidates.size()==1)owner=candidates.get(0);
            }
        }else if(e instanceof MemberSelectTree){
            MemberSelectTree member=(MemberSelectTree)e;name=member.getIdentifier();
            String qualifier=declaredTypes.resolve(type.u,member.getExpression().toString(),declaredTypes.lexicalTypes(type,null,Collections.emptyMap()),0);
            List<Type> candidates=scopedTypes(type.u,qualifier);if(candidates.size()!=1)return null;
            owner=candidates.get(0);
        }else return null;
        String key=owner.u.file.relativePath+":"+owner.localName+":"+name;if(!active.add(key))return null;
        try{for(Tree node:owner.c.getMembers())if(node instanceof VariableTree){VariableTree v=(VariableTree)node;Set<io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier> flags=v.getModifiers().getFlags();if(v.getName().contentEquals(name)&&variableType(v).matches("String|java\\.lang\\.String")&&flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.STATIC)&&flags.contains(io.javaapplicationanalyzer.analysis.syntax.Syntax.Modifier.FINAL))return routeConstant(owner,v.getInitializer(),active,depth+1);}return null;}finally{active.remove(key);}
    }
    private static ExpressionTree arg(AnnotationTree a,String key){return AnnotationValues.argument(a,key);}
    private static List<? extends ExpressionTree> values(ExpressionTree e){return AnnotationValues.elements(e);}
    /** 문자열 리터럴 외의 표현식은 평가하지 않는다. */
    private static String literal(ExpressionTree e){return e instanceof LiteralTree&&((LiteralTree)e).getValue() instanceof String?(String)((LiteralTree)e).getValue():null;}
    /** 원문 예외 메시지 대신 안전한 분석 한계와 조치만 기록한다. */
    private static void note(SemanticResult r,String code,String path,String reason){r.diagnostics.add(new io.javaapplicationanalyzer.model.Diagnostic(code,path,Confidence.PARTIAL,reason,"소스 선언 및 미지원 패턴을 수동 확인하세요."));}
}
