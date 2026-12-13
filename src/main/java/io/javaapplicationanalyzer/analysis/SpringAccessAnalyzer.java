package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Type;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.*;
import java.util.*;
import java.util.function.Function;

/** 직접 Spring Security Bean 선언의 순서와 URL 인가 후보를 분석한다.
 * Bean 생성, SpEL 평가, 실제 필터 등록 및 대상 코드 실행은 하지 않는다. */
final class SpringAccessAnalyzer {
    static final String HTTP="org.springframework.security.config.annotation.web.builders.HttpSecurity";
    static final String CHAIN="org.springframework.security.web.SecurityFilterChain";
    static final String BEAN="org.springframework.context.annotation.Bean";
    static final String ORDER="org.springframework.core.annotation.Order";
    static final String METHOD="org.springframework.http.HttpMethod";
    static final String WEB_CUSTOMIZER="org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer";
    static final String CUSTOMIZER="org.springframework.security.config.Customizer";
    static final String LEGACY_ADAPTER="org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter";
    static final String MVC_CONFIGURER="org.springframework.web.servlet.config.annotation.WebMvcConfigurer";
    static final String INTERCEPTOR_REGISTRY="org.springframework.web.servlet.config.annotation.InterceptorRegistry";
    static final String HANDLER_INTERCEPTOR="org.springframework.web.servlet.HandlerInterceptor";
    static final String FILTER_REGISTRATION="org.springframework.boot.web.servlet.FilterRegistrationBean";
    static final String BOOT_APPLICATION="org.springframework.boot.autoconfigure.SpringBootApplication";
    static final String SERVLET_SCAN="org.springframework.boot.web.servlet.ServletComponentScan";
    static final String WEB_FILTER=".servlet.annotation.WebFilter";
    private static final String LIMIT="정적 선언 후보; 실제 Bean 활성·필터·Gateway·서블릿 경로 및 매처 구현 미확인";
    private final Settings settings;
    private final JavaDeclarationIndex declarations;
    private final Set<String> modules=new HashSet<>();
    private final List<Chain> chains=new ArrayList<>();
    private final Map<String,Set<String>> methodSecurity=new HashMap<>();
    private final Set<String> ambiguousMethodSecurity=new HashSet<>();
    private final Map<String,String> rolePrefixes=new HashMap<>();
    private final Set<String> ambiguousRolePrefixes=new HashSet<>();
    private final Map<String,String> keyFilters=new HashMap<>();
    private final Map<String,Set<String>> requiredFilterInputs=new HashMap<>();
    private final Set<String> uncertainFilterScope=new HashSet<>();
    private final Map<String,String> filterGuardLocations=new HashMap<>();
    private final Set<String> skippedFilters=new HashSet<>();
    private final Set<String> ambiguousFilters=new HashSet<>();
    private final RequestCredentials filterCredentials=new RequestCredentials();
    private final Set<MethodTree> csrfDeclarations=Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>());
    private final Set<String> expectedCsrf=new TreeSet<>();
    private boolean csrfEnumerationComplete=true;
    private final List<Ignoring> ignoring=new ArrayList<>();
    private final Map<String,List<Registration>> registrations=new HashMap<>();
    private final List<ImplicitRegistration> implicitRegistrations=new ArrayList<>();
    private final Map<String,Set<String>> bootPackages=new HashMap<>(),servletPackages=new HashMap<>();
    private final Set<String> servletFilterTypes=new HashSet<>();
    private enum FilterType { NONE, ONCE, SERVLET, UNRESOLVED }
    private final Map<Type,FilterType> filterTypes=new IdentityHashMap<>();
    /** WebSecurityCustomizer의 실제 필터 제외 선언. 미지원 구문은 안전하게 보류한다. */
    private static final class Ignoring {String scope,file,loc,id;boolean unknown,conditional;List<String> paths=Collections.emptyList();}
    /** 등록된 필터/인터셉터의 경로와 검증 구현을 서로 독립적으로 확인한다. */
    private static final class Registration {
        final String scope,file,loc,type,id;
        final List<String> paths,excluded;
        final boolean conditional;
        Registration(String scope,String file,String loc,String type,List<String> paths,List<String> excluded,boolean conditional,int ordinal){
            this.scope=scope;this.file=file;this.loc=loc;this.type=type;this.paths=paths;this.excluded=excluded;this.conditional=conditional;
            this.id=StableId.of("ACCESS",file,loc,type,"registration",Integer.toString(ordinal));
        }
    }
    private static final class RegisteredAccess {
        static final RegisteredAccess NONE=new RegisteredAccess();
        final Set<String> inputs=new LinkedHashSet<>();
        boolean keyVerified,unknown;
    }
    private static final class ImplicitRegistration {
        final String file,loc,type,ownerPackage;
        final List<String> paths;
        final boolean servlet,conditional,declaredFilter;
        ImplicitRegistration(String file,String loc,String type,String ownerPackage,List<String> paths,boolean servlet,boolean conditional,boolean declaredFilter){
            this.file=file;this.loc=loc;this.type=type;this.ownerPackage=ownerPackage;this.paths=paths;
            this.servlet=servlet;this.conditional=conditional;this.declaredFilter=declaredFilter;
        }
    }
    /** 발견된 빌드 파일의 경계만 사용하며 실제 의존성은 평가하지 않는다. */
    SpringAccessAnalyzer(Settings settings,Inventory inventory,JavaDeclarationIndex declarations){
        this.settings=settings;this.declarations=declarations;modules.add("");
        for(SourceFile f:inventory.files)if(Arrays.asList("pom.xml","build.gradle","build.gradle.kts").contains(f.path().getFileName().toString()))modules.add(parent(f.relativePath));
    }
    /** 상대 경로의 상위 디렉터리만 반환한다. */
    private static String parent(String p){int i=p.lastIndexOf('/');return i<0?"":p.substring(0,i);}
    /** 가장 가까운 모듈 경계와 테스트/일반 소스 세트를 분리한다. */
    private String scope(String path){String p=parent(path);while(!modules.contains(p)&&!p.isEmpty())p=parent(p);return p+"|"+(path.startsWith("src/test/")||path.contains("/src/test/")?"test":"main");}
    /** 필터 체인 및 인가 규칙의 선언 근거를 분리하여 보존한다. */
    private static final class Chain {
        String loc,id,scope;io.javaapplicationanalyzer.model.FindingScope declaration;Integer order;boolean unknownOrder,unsupported,conditional,csrfDisabled,csrfSeen,built,authSeen,scopeSeen;
        RuleSiteFact csrfSite;
        final Set<String> mechanisms=new LinkedHashSet<>();
        boolean filterUnresolved;
        final Set<String> filterTypes=new LinkedHashSet<>(),inputs=new LinkedHashSet<>();
        final Set<String> sharedFilterPositions=new HashSet<>();
        final Map<String,String> filterInputEvidence=new LinkedHashMap<>();
        final Map<String,String> filterCandidateEvidence=new LinkedHashMap<>();
        List<String> paths=Collections.emptyList();List<Rule> rules=new ArrayList<>();List<String> notes=new ArrayList<>();SemanticEntry issue;
    }
    /** 단일 인가 조건과 결과, 선언 위치를 보존한다. */
    private static final class Rule {
        final String method,decision,permission,loc;final List<String> paths;final boolean any;
        Rule(String m,List<String> p,boolean a,String d,String permission,String l){method=m;paths=p;any=a;decision=d;this.permission=permission;loc=l;}
    }
    /** 체인형 AST를 실제 선언 순서로 펼친다. 임의 함수나 지나치게 깊은 호출은 거부한다. */
    private static List<MethodInvocationTree> calls(ExpressionTree expr,String root){
        List<MethodInvocationTree> out=new ArrayList<>();while(expr instanceof MethodInvocationTree){if(out.size()>=128)return null;MethodInvocationTree c=(MethodInvocationTree)expr;if(!(c.getMethodSelect() instanceof MemberSelectTree))return null;out.add(c);expr=((MemberSelectTree)c.getMethodSelect()).getExpression();}
        if(!(expr instanceof IdentifierTree)||!((IdentifierTree)expr).getName().contentEquals(root))return null;Collections.reverse(out);return out;
    }
    /** calls에서 검증한 멤버 선택 호출의 이름을 반환한다. */
    private static String name(MethodInvocationTree c){return ((MemberSelectTree)c.getMethodSelect()).getIdentifier().toString();}
    /** 표준 어노테이션의 선언 이름을 정확하게 비교한다. */
    private static AnnotationTree ann(ModifiersTree mods,String fq,Function<String,String> resolve){for(AnnotationTree a:mods.getAnnotations())if(resolve.apply(a.getAnnotationType().toString()).equals(fq))return a;return null;}
    /** 실행 없이 AST에 존재하는 리터럴 값만 반환한다. */
    private static Object literal(ExpressionTree e){return e instanceof LiteralTree?((LiteralTree)e).getValue():null;}
    /** 단일 value 또는 명시 value 속성의 정수 리터럴만 해석한다. */
    private static Object annotationValue(AnnotationTree a){if(a==null||a.getArguments().size()!=1)return null;ExpressionTree e=a.getArguments().get(0);if(e instanceof AssignmentTree){AssignmentTree x=(AssignmentTree)e;if(!x.getVariable().toString().equals("value"))return null;e=x.getExpression();}if(e instanceof UnaryTree&&e.getKind()==Tree.Kind.UNARY_MINUS){Object value=literal(((UnaryTree)e).getExpression());if(value instanceof Integer)return -((Integer)value);}return literal(e);}
    /** 표준 Bean 반환 타입과 HttpSecurity 파라미터가 명시된 메서드만 분석한다. */
    void collect(Type owner,Function<String,String> resolve,Function<Tree,String> loc){
        ClassTree type=owner.c;
        String path=owner.u.file.relativePath,className=owner.fq;
        FilterType kind=filterType(owner,Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>()));
        collectMethodSecurity(type,scope(path),resolve);
        collectKeyFilter(owner,scope(path),kind,resolve);
        collectMvcInterceptors(type,path,resolve,loc);
        collectImplicitFilters(type,path,className,kind,resolve,loc);
        if(type.getExtendsClause()!=null&&resolve.apply(type.getExtendsClause().toString()).equals(LEGACY_ADAPTER))
            collectLegacy(type,path,className,resolve,loc);
        Set<String> fields=new HashSet<>();for(Tree t:type.getMembers())if(t instanceof VariableTree)fields.add(((VariableTree)t).getName().toString());
        for(Tree t:type.getMembers())if(t instanceof MethodTree){MethodTree m=(MethodTree)t;
            if(m.getReturnType()==null||ann(m.getModifiers(),BEAN,resolve)==null)continue;
            String returnType=resolve.apply(m.getReturnType().toString());
            if(FILTER_REGISTRATION.equals(resolve.apply(TypeEnvironment.raw(m.getReturnType().toString())))){
                collectServletFilter(type,m,path,resolve,loc);
                continue;
            }
            if(returnType.equals("org.springframework.security.config.core.GrantedAuthorityDefaults")){
                collectRolePrefix(type,m,scope(path),resolve);
                continue;
            }
            if(returnType.equals(WEB_CUSTOMIZER)){collectIgnoring(type,m,path,resolve,loc);continue;}
            if(!returnType.equals(CHAIN))continue;
            Chain c=new Chain();c.scope=scope(path);c.loc=loc.apply(m);List<String> paramTypes=new ArrayList<>();for(VariableTree parameter:m.getParameters())paramTypes.add(parameter.getType().toString());c.declaration=DeclarationScope.of(path,className,m);c.id=StableId.of("ACCESS",path,type.getSimpleName().toString(),m.getName().toString(),String.join(",",paramTypes));chains.add(c);
            csrfDeclarations.add(m);if(!expectedCsrf.add(csrfSite(c,RuleSiteFact.State.UNRESOLVED).id))csrfEnumerationComplete=false;
            AnnotationTree order=ann(m.getModifiers(),ORDER,resolve);Object n=annotationValue(order);if(n instanceof Integer)c.order=(Integer)n;else if(order!=null||ann(type.getModifiers(),ORDER,resolve)!=null)c.unknownOrder=true;
            c.conditional=condition(type.getModifiers(),resolve)||condition(m.getModifiers(),resolve);
            Set<String> names=new HashSet<>(fields);List<VariableTree> params=new ArrayList<>();for(VariableTree p:m.getParameters()){names.add(p.getName().toString());if(resolve.apply(p.getType().toString()).equals(HTTP))params.add(p);}
            if(params.size()!=1||m.getBody()==null){c.unsupported=true;continue;}
            String root=params.get(0).getName().toString();List<? extends StatementTree> statements=m.getBody().getStatements();
            for(int i=0;i<statements.size();i++){
                StatementTree st=statements.get(i);boolean returns=st instanceof ReturnTree;if(c.built||returns&&i!=statements.size()-1){c.unsupported=true;break;}
                ExpressionTree expr=returns?((ReturnTree)st).getExpression():st instanceof ExpressionStatementTree?((ExpressionStatementTree)st).getExpression():null;
                List<MethodInvocationTree> seq=calls(expr,root);if(seq==null||seq.isEmpty()){c.unsupported=true;break;}
                for(int j=0;j<seq.size();j++){
                    MethodInvocationTree call=seq.get(j);String method=name(call);List<? extends ExpressionTree> a=call.getArguments();boolean ok=false;
                    if(method.equals("build")&&a.isEmpty()&&returns&&j==seq.size()-1){c.built=true;ok=true;}
                    else if(method.equals("securityMatcher")&&!c.scopeSeen){c.scopeSeen=true;List<String> ps=patterns(a);if(ps!=null){c.paths=ps;ok=true;}}
                    else if(method.equals("authorizeHttpRequests")&&!c.authSeen&&a.size()==1){c.authSeen=true;ok=authorization(c,a.get(0),resolve,loc,names);}
                    else if(method.equals("csrf")&&a.size()==1&&!c.csrfSeen){c.csrfSeen=true;
                        if(disable(a.get(0))){c.csrfDisabled=true;c.notes.add("CSRF 비활성 선언 / "+loc.apply(call));ok=true;}
                        else if(defaults(a.get(0),resolve,names)){c.notes.add("CSRF 기본 설정 선언 / "+loc.apply(call));ok=true;}
                    }
                    else if(Arrays.asList("cors","logout").contains(method)&&a.size()==1&&defaults(a.get(0),resolve,names)){c.notes.add(method+" 기본 설정 선언 / "+loc.apply(call));ok=true;}
                    else if(Arrays.asList("addFilterBefore","addFilterAfter","addFilterAt").contains(method)&&a.size()==2
                            &&a.get(0) instanceof NewClassTree&&a.get(1) instanceof MemberSelectTree){
                        NewClassTree filter=(NewClassTree)a.get(0);
                        MemberSelectTree orderType=(MemberSelectTree)a.get(1);
                        if(filter.getClassBody()==null&&orderType.getIdentifier().equals("class")
                                &&resolve.apply(orderType.getExpression().toString()).startsWith("org.springframework.security.web.")){
                            c.filterTypes.add(resolve.apply(filter.getIdentifier().toString()));
                            if(method.equals("addFilterAt")&&!c.sharedFilterPositions.add(resolve.apply(orderType.getExpression().toString())))
                                c.filterUnresolved=true;
                            ok=true;
                        }
                    }
                    else if(a.size()==1){
                        String mechanism=mechanism(method,a.get(0),resolve,names);
                        if(mechanism!=null){c.mechanisms.add(mechanism);c.notes.add(method+" 인증 선언 / "+loc.apply(call));ok=true;}
                    }
                    // 미지원 DSL은 건너뛰지 않는다. 선행 설정이 결과를 바꿀 수 있다.
                    if(!ok){c.unsupported=true;break;}
                }if(c.unsupported)break;
            }if(!c.built||!c.authSeen)c.unsupported=true;
        }
    }
    /** Boot에서의 자동 등록 근거와 등록 가능성만 확인되는 선언을 구분한다. */
    private void collectImplicitFilters(ClassTree type,String path,String name,FilterType filter,Function<String,String> resolve,Function<Tree,String> loc){
        String scope=scope(path),pkg=packageOf(name);
        boolean conditional=condition(type.getModifiers(),resolve);
        AnnotationTree boot=ann(type.getModifiers(),BOOT_APPLICATION,resolve);
        if(!conditional&&boot!=null&&AnnotationValues.argument(boot,"scanBasePackages")==null
                &&AnnotationValues.argument(boot,"scanBasePackageClasses")==null)
            bootPackages.computeIfAbsent(scope,k->new LinkedHashSet<>()).add(pkg);
        AnnotationTree servlet=ann(type.getModifiers(),SERVLET_SCAN,resolve);
        if(!conditional&&servlet!=null&&servlet.getArguments().isEmpty())servletPackages.computeIfAbsent(scope,k->new LinkedHashSet<>()).add(pkg);
        if(filter==FilterType.ONCE||filter==FilterType.SERVLET)servletFilterTypes.add(scope+"|"+name);
        AnnotationTree web=ann(type.getModifiers(),"jakarta"+WEB_FILTER,resolve);
        if(web==null)web=ann(type.getModifiers(),"javax"+WEB_FILTER,resolve);
        if(web!=null){
            ExpressionTree value=AnnotationValues.argument(web,"value"),paths=AnnotationValues.argument(web,"urlPatterns");
            List<String> pattern=value!=null&&paths!=null||AnnotationValues.argument(web,"servletNames")!=null?null:
                    servletPatterns(AnnotationValues.elements(value==null?paths:value));
            implicitRegistrations.add(new ImplicitRegistration(path,loc.apply(web),name,pkg,pattern,true,conditional,true));
        }else if(filter!=FilterType.NONE&&!type.getModifiers().getFlags().contains(Modifier.ABSTRACT)
                &&ann(type.getModifiers(),"org.springframework.stereotype.Component",resolve)!=null){
            implicitRegistrations.add(new ImplicitRegistration(path,loc.apply(type),name,pkg,Collections.emptyList(),false,
                    conditional||filter==FilterType.UNRESOLVED,true));
        }
        for(Tree member:type.getMembers())if(member instanceof MethodTree){
            MethodTree m=(MethodTree)member;
            if(m.getReturnType()==null||ann(m.getModifiers(),BEAN,resolve)==null)continue;
            String declared=resolve.apply(TypeEnvironment.raw(m.getReturnType().toString()));
            boolean contract=filterContract(declared);
            String implementation=declared;
            if(m.getBody()!=null&&m.getBody().getStatements().size()==1&&m.getBody().getStatements().get(0) instanceof ReturnTree){
                String found=constructedType(((ReturnTree)m.getBody().getStatements().get(0)).getExpression(),resolve);
                if(!found.isEmpty())implementation=found;
            }
            if(!contract&&m.getBody()==null)continue;
            implicitRegistrations.add(new ImplicitRegistration(path,loc.apply(m),implementation,pkg,Collections.emptyList(),false,
                    conditional||condition(m.getModifiers(),resolve),contract));
        }
    }
    private static boolean filterContract(String type){
        return Arrays.asList("jakarta.servlet.Filter","javax.servlet.Filter","org.springframework.web.filter.OncePerRequestFilter",
                "org.springframework.web.filter.GenericFilterBean").contains(type);
    }
    /** 상위 타입은 공통 색인의 모듈 가시성과 선언 충돌 판정을 따른다. */
    private FilterType filterType(Type owner,Set<Type> active){
        FilterType cached=filterTypes.get(owner);
        if(cached!=null)return cached;
        if(active.size()>=32||!active.add(owner))return FilterType.UNRESOLVED;
        FilterType result=filterParent(owner,owner.c.getExtendsClause(),active);
        for(Tree contract:owner.c.getImplementsClause()){
            FilterType candidate=filterParent(owner,contract,active);
            if(candidate==FilterType.ONCE||candidate==FilterType.SERVLET&&result!=FilterType.ONCE||result==FilterType.NONE)result=candidate;
        }
        active.remove(owner);
        filterTypes.put(owner,result);
        return result;
    }
    private FilterType filterParent(Type owner,Tree parent,Set<Type> active){
        if(parent==null)return FilterType.NONE;
        String name=owner.u.resolve(TypeEnvironment.raw(parent.toString()));
        List<Type> candidates=declarations.lookup(owner.u,name);
        if(candidates.size()==1)return filterType(candidates.get(0),active);
        if(!candidates.isEmpty())return FilterType.UNRESOLVED;
        if(name.equals("org.springframework.web.filter.OncePerRequestFilter"))return FilterType.ONCE;
        if(filterContract(name))return FilterType.SERVLET;
        if(name.equals("Object")||PlatformTypeHierarchy.contains(name))return FilterType.NONE;
        return FilterType.UNRESOLVED;
    }
    private static String packageOf(String name){int split=name.lastIndexOf('.');return split<0?"":name.substring(0,split);}
    private static boolean scanned(Set<String> packages,String target){return packages.stream().anyMatch(p->p.isEmpty()||target.equals(p)||target.startsWith(p+"."));}
    /** 직접 구형 어댑터의 선형 설정도 동일한 체인·규칙 순서로 연결한다. */
    private void collectLegacy(ClassTree type,String path,String className,Function<String,String> resolve,Function<Tree,String> loc){
        for(Tree member:type.getMembers())if(member instanceof MethodTree){
            MethodTree method=(MethodTree)member;
            if(!method.getName().equals("configure")||method.getParameters().size()!=1
                    ||!resolve.apply(method.getParameters().get(0).getType().toString()).equals(HTTP))continue;
            Chain chain=new Chain();
            chain.scope=scope(path);chain.loc=loc.apply(method);
            chain.declaration=DeclarationScope.of(path,className,method);
            chain.id=StableId.of("ACCESS",path,className,"configure",HTTP);
            chain.conditional=condition(type.getModifiers(),resolve)||condition(method.getModifiers(),resolve);
            AnnotationTree order=ann(type.getModifiers(),ORDER,resolve);
            Object ordinal=annotationValue(order);
            if(ordinal instanceof Integer)chain.order=(Integer)ordinal;
            else if(order!=null)chain.unknownOrder=true;
            chains.add(chain);
            csrfDeclarations.add(method);
            if(!expectedCsrf.add(csrfSite(chain,RuleSiteFact.State.UNRESOLVED).id))csrfEnumerationComplete=false;
            chain.unsupported=!legacyRules(chain,method,resolve,loc);
        }
    }
    private static boolean legacyRules(Chain chain,MethodTree method,Function<String,String> resolve,Function<Tree,String> loc){
        if(method.getBody()==null)return false;
        String root=method.getParameters().get(0).getName();
        for(StatementTree statement:method.getBody().getStatements()){
            if(!(statement instanceof ExpressionStatementTree))return false;
            List<MethodInvocationTree> sequence=calls(((ExpressionStatementTree)statement).getExpression(),root);
            if(sequence==null)return false;
            boolean authorizing=false;
            for(int i=0;i<sequence.size();i++){
                MethodInvocationTree call=sequence.get(i);
                String operation=name(call);
                List<? extends ExpressionTree> arguments=call.getArguments();
                if(operation.equals("and")&&arguments.isEmpty()){authorizing=false;continue;}
                if(authorizing){
                    if(i+1>=sequence.size()||chain.rules.size()>=128
                            ||!appendRule(chain,call,sequence.get(++i),resolve,loc,Collections.singleton(root),true))return false;
                    continue;
                }
                if(operation.equals("authorizeRequests")&&arguments.isEmpty()&&!chain.authSeen){chain.authSeen=true;authorizing=true;continue;}
                if(operation.equals("antMatcher")&&arguments.size()==1&&!chain.scopeSeen){
                    List<String> matchers=patterns(arguments);
                    if(matchers==null)return false;
                    chain.scopeSeen=true;chain.paths=matchers;continue;
                }
                if(operation.equals("csrf")&&arguments.isEmpty()&&!chain.csrfSeen&&i+1<sequence.size()
                        &&name(sequence.get(i+1)).equals("disable")&&sequence.get(i+1).getArguments().isEmpty()){
                    chain.csrfSeen=true;chain.csrfDisabled=true;i++;continue;
                }
                String authentication=arguments.isEmpty()?defaultMechanism(operation):null;
                if(authentication==null)return false;
                chain.mechanisms.add(authentication);
            }
        }
        return chain.authSeen&&!chain.rules.isEmpty();
    }
    /** 직접 등록 구문에서 확인한 경로만 연결하고 분기나 동적 경로는 보류한다. */
    private void collectMvcInterceptors(ClassTree type,String path,Function<String,String> resolve,Function<Tree,String> loc){
        if(type.getImplementsClause().stream().noneMatch(t->resolve.apply(t.toString()).equals(MVC_CONFIGURER)))return;
        for(Tree member:type.getMembers())if(member instanceof MethodTree){
            MethodTree method=(MethodTree)member;
            if(!method.getName().equals("addInterceptors")||method.getParameters().size()!=1||method.getBody()==null
                    ||!resolve.apply(method.getParameters().get(0).getType().toString()).equals(INTERCEPTOR_REGISTRY))continue;
            String root=method.getParameters().get(0).getName();
            boolean conditional=condition(type.getModifiers(),resolve)||condition(method.getModifiers(),resolve);
            for(StatementTree statement:method.getBody().getStatements()){
                List<MethodInvocationTree> sequence=statement instanceof ExpressionStatementTree
                        ?calls(((ExpressionStatementTree)statement).getExpression(),root):null;
                if(sequence==null||sequence.isEmpty()){
                    addRegistration(path,loc.apply(statement),"",null,Collections.emptyList(),conditional);
                    continue;
                }
                MethodInvocationTree call=sequence.get(0);
                if(!name(call).equals("addInterceptor")){
                    addRegistration(path,loc.apply(statement),"",null,Collections.emptyList(),conditional);
                    continue;
                }
                String registered=call.getArguments().size()==1?constructedType(call.getArguments().get(0),resolve):"";
                List<String> includes=new ArrayList<>(),excludes=new ArrayList<>();
                boolean known=true;
                for(MethodInvocationTree modifier:sequence.subList(1,sequence.size())){
                    String operation=name(modifier);
                    List<String> found=patterns(modifier.getArguments());
                    if(operation.equals("order")&&modifier.getArguments().size()==1&&literal(modifier.getArguments().get(0)) instanceof Integer)continue;
                    if(found!=null&&operation.equals("addPathPatterns"))includes.addAll(found);
                    else if(found!=null&&operation.equals("excludePathPatterns"))excludes.addAll(found);
                    else known=false;
                }
                addRegistration(path,loc.apply(statement),registered,known?includes:null,known?excludes:Collections.emptyList(),conditional);
            }
        }
    }
    /** 명시 FilterRegistrationBean의 서블릿 URL 매핑을 같은 경로 모델로 변환한다. */
    private void collectServletFilter(ClassTree type,MethodTree method,String path,Function<String,String> resolve,Function<Tree,String> loc){
        if(method.getBody()==null)return;
        List<? extends StatementTree> statements=method.getBody().getStatements();
        if(statements.isEmpty())return;
        String registration="";
        String filter="";
        boolean known=false;
        boolean enabled=true;
        List<String> includes=new ArrayList<>();
        StatementTree first=statements.get(0);
        if(first instanceof VariableTree){
            VariableTree variable=(VariableTree)first;
            registration=variable.getName();
            filter=registeredFilter(variable.getInitializer(),resolve);
            known=filter!=null&&statements.get(statements.size()-1) instanceof ReturnTree
                    &&identifier(((ReturnTree)statements.get(statements.size()-1)).getExpression(),registration);
        } else if(statements.size()==1&&first instanceof ReturnTree){
            filter=registeredFilter(((ReturnTree)first).getExpression(),resolve);
            known=filter!=null;
        }
        for(int i=1;known&&i<statements.size()-1;i++){
            StatementTree statement=statements.get(i);
            List<MethodInvocationTree> sequence=statement instanceof ExpressionStatementTree
                    ?calls(((ExpressionStatementTree)statement).getExpression(),registration):null;
            if(sequence==null||sequence.size()!=1){known=false;break;}
            MethodInvocationTree call=sequence.get(0);
            List<? extends ExpressionTree> args=call.getArguments();
            switch(name(call)){
                case "setFilter":
                    if(args.size()==1&&filter.isEmpty())filter=constructedType(args.get(0),resolve);
                    else known=false;
                    break;
                case "addUrlPatterns":
                    List<String> patterns=servletPatterns(args);
                    if(patterns==null)known=false;
                    else includes.addAll(patterns);
                    break;
                case "setOrder":known=args.size()==1&&literal(args.get(0)) instanceof Integer;break;
                case "setEnabled":
                    Object value=args.size()==1?literal(args.get(0)):null;
                    known=value instanceof Boolean;
                    if(known)enabled=(Boolean)value;
                    break;
                default:known=false;
            }
        }
        if(known&&!enabled)return;
        boolean conditional=condition(type.getModifiers(),resolve)||condition(method.getModifiers(),resolve);
        addRegistration(path,loc.apply(method),filter==null?"":filter,known?includes:null,Collections.emptyList(),conditional);
    }
    private static List<String> servletPatterns(List<? extends ExpressionTree> arguments){
        if(arguments.isEmpty()||arguments.size()>128)return null;
        List<String> patterns=new ArrayList<>();
        for(ExpressionTree argument:arguments){
            Object value=literal(argument);
            if(!(value instanceof String))return null;
            String pattern=(String)value;
            if(!pattern.startsWith("/")||pattern.length()>255||pattern.contains("//")||pattern.contains("..")
                    ||!pattern.matches("[A-Za-z0-9_./-]+\\*?"))return null;
            if(pattern.endsWith("/*"))pattern+="*";
            else if(pattern.endsWith("*")||pattern.equals("/"))return null;
            patterns.add(pattern);
        }
        return patterns;
    }
    private static String registeredFilter(ExpressionTree expression,Function<String,String> resolve){
        if(!(expression instanceof NewClassTree))return null;
        NewClassTree constructor=(NewClassTree)expression;
        if(constructor.getClassBody()!=null||!resolve.apply(TypeEnvironment.raw(constructor.getIdentifier().toString())).equals(FILTER_REGISTRATION))return null;
        if(constructor.getArguments().isEmpty())return "";
        return constructor.getArguments().size()==1?constructedType(constructor.getArguments().get(0),resolve):null;
    }
    private static String constructedType(ExpressionTree expression,Function<String,String> resolve){
        if(!(expression instanceof NewClassTree))return "";
        NewClassTree constructor=(NewClassTree)expression;
        return constructor.getClassBody()==null?resolve.apply(TypeEnvironment.raw(constructor.getIdentifier().toString())):"";
    }
    private void addRegistration(String file,String loc,String type,List<String> paths,List<String> excluded,boolean conditional){
        String scope=scope(file);
        List<Registration> group=registrations.computeIfAbsent(scope,k->new ArrayList<>());
        group.add(new Registration(scope,file,loc,type,paths,excluded,conditional,group.size()));
    }
    /** 상속된 필터의 실제 재정의를 찾고 실패 경로에서 요청 전달이 중단되는지 확인한다. */
    private void collectKeyFilter(Type owner,String scope,FilterType filter,Function<String,String> resolve){
        if(owner.c.getImplementsClause().stream().anyMatch(t->resolve.apply(t.toString()).equals(HANDLER_INTERCEPTOR)))
            collectKeyInterceptor(owner.c,scope,owner.fq,resolve);
        if(filter!=FilterType.ONCE)return;
        String id=scope+"|"+owner.fq;
        MethodTree filterMethod=null,excludeMethod=null;
        Type guardOwner=owner;
        Set<Type> seen=Collections.newSetFromMap(new IdentityHashMap<Type,Boolean>());
        for(Type current=owner;current!=null&&seen.size()<32&&seen.add(current);){
            if(filterMethod==null){filterMethod=filterMethod(current,"doFilterInternal",3);if(filterMethod!=null)guardOwner=current;}
            if(excludeMethod==null)excludeMethod=filterMethod(current,"shouldNotFilter",1);
            Tree parent=current.c.getExtendsClause();
            if(parent==null)break;
            String name=current.u.resolve(TypeEnvironment.raw(parent.toString()));
            List<Type> parents=declarations.lookup(current.u,name);
            if(parents.size()!=1)break;
            current=parents.get(0);
        }
        if(excludeMethod!=null){
            List<? extends StatementTree> body=excludeMethod.getBody()==null?Collections.emptyList():excludeMethod.getBody().getStatements();
            if(body.size()==1&&returnsBoolean(body.get(0),true)){skippedFilters.add(id);return;}
            if(body.size()!=1||!returnsBoolean(body.get(0),false))uncertainFilterScope.add(id);
        }
        if(filterMethod==null||filterMethod.getBody()==null)return;
        List<? extends VariableTree> args=filterMethod.getParameters();
        List<? extends StatementTree> body=filterMethod.getBody().getStatements();
        if(body.size()!=2||!(body.get(0) instanceof IfTree)||!(body.get(1) instanceof ExpressionStatementTree))return;
        IfTree guard=(IfTree)body.get(0);
        if(guard.getElseStatement()!=null||!(guard.getThenStatement() instanceof BlockTree))return;
        List<? extends StatementTree> rejected=((BlockTree)guard.getThenStatement()).getStatements();
        if(rejected.size()!=2||!(rejected.get(0) instanceof ExpressionStatementTree)||!(rejected.get(1) instanceof ReturnTree))return;
        ExpressionTree rejection=((ExpressionStatementTree)rejected.get(0)).getExpression();
        MethodInvocationTree error=singleCall(rejection,args.get(1).getName(),"sendError",1);
        if(error==null)error=singleCall(rejection,args.get(1).getName(),"setStatus",1);
        MethodInvocationTree pass=singleCall(((ExpressionStatementTree)body.get(1)).getExpression(),args.get(2).getName(),"doFilter",2);
        if(error==null||!Integer.valueOf(401).equals(literal(error.getArguments().get(0)))
                ||pass==null||!identifier(pass.getArguments().get(0),args.get(0).getName())
                ||!identifier(pass.getArguments().get(1),args.get(1).getName()))return;
        ExpressionTree test=PathValueSemantics.unwrap(guard.getCondition());
        if(test instanceof UnaryTree&&test.getKind()==Tree.Kind.LOGICAL_COMPLEMENT){
            collectKeyCheck(((UnaryTree)test).getExpression(),args.get(0).getName(),id);
        }else{
            Set<String> inputs=new LinkedHashSet<>();
            requiredForPass(test,args.get(0).getName(),inputs,0);
            if(!inputs.isEmpty())requiredFilterInputs.put(id,inputs);
        }
        if(keyFilters.containsKey(id)||requiredFilterInputs.containsKey(id))filterGuardLocations.put(id,guardOwner.u.loc(filterMethod));
    }
    /** OR로 연결된 누락 거부 조건의 각 입력은 통과에 필요하다. */
    private static void requiredForPass(ExpressionTree expression,String request,Set<String> inputs,int depth){
        ExpressionTree test=PathValueSemantics.unwrap(expression);
        if(depth>=16||!(test instanceof BinaryTree))return;
        BinaryTree comparison=(BinaryTree)test;
        if(test.getKind()==Tree.Kind.CONDITIONAL_OR){
            requiredForPass(comparison.getLeftOperand(),request,inputs,depth+1);
            requiredForPass(comparison.getRightOperand(),request,inputs,depth+1);
        }else if(test.getKind()==Tree.Kind.EQUAL_TO){
            ExpressionTree left=PathValueSemantics.unwrap(comparison.getLeftOperand());
            ExpressionTree right=PathValueSemantics.unwrap(comparison.getRightOperand());
            String input=left!=null&&left.getKind()==Tree.Kind.NULL_LITERAL?guardInput(right,request)
                    :right!=null&&right.getKind()==Tree.Kind.NULL_LITERAL?guardInput(left,request):null;
            if(input!=null)inputs.add(input);
        }
    }
    private static MethodTree filterMethod(Type owner,String name,int arity){
        for(MethodTree method:owner.namedMethods(name)){
            List<? extends VariableTree> args=method.getParameters();
            if(args.size()!=arity||method.getModifiers().getFlags().contains(Modifier.STATIC))continue;
            String request=owner.u.resolve(args.get(0).getType().toString());
            String servlet=request.startsWith("jakarta.")?"jakarta.servlet.":"javax.servlet.";
            if(!request.equals(servlet+"http.HttpServletRequest"))continue;
            if(arity==1||owner.u.resolve(args.get(1).getType().toString()).equals(servlet+"http.HttpServletResponse")
                    &&owner.u.resolve(args.get(2).getType().toString()).equals(servlet+"FilterChain"))return method;
        }
        return null;
    }
    private void collectKeyInterceptor(ClassTree type,String scope,String className,Function<String,String> resolve){
        for(Tree member:type.getMembers())if(member instanceof MethodTree){
            MethodTree method=(MethodTree)member;
            List<? extends VariableTree> args=method.getParameters();
            if(!method.getName().equals("preHandle")||args.size()!=3||method.getBody()==null||method.getReturnType()==null
                    ||!method.getReturnType().toString().equals("boolean"))continue;
            String request=resolve.apply(args.get(0).getType().toString());
            String prefix=request.startsWith("jakarta.")?"jakarta.servlet.http.":"javax.servlet.http.";
            if(!request.equals(prefix+"HttpServletRequest")||!resolve.apply(args.get(1).getType().toString()).equals(prefix+"HttpServletResponse")
                    ||!resolve.apply(args.get(2).getType().toString()).equals("java.lang.Object"))continue;
            List<? extends StatementTree> body=method.getBody().getStatements();
            ExpressionTree proof=interceptorKeyCheck(body,args.get(1).getName());
            if(proof!=null)collectKeyCheck(proof,args.get(0).getName(),scope+"|"+className);
        }
    }
    /** false 결과는 DispatcherServlet의 핸들러 호출을 차단한다. */
    private static ExpressionTree interceptorKeyCheck(List<? extends StatementTree> body,String response){
        if(body.size()==1&&body.get(0) instanceof ReturnTree)return ((ReturnTree)body.get(0)).getExpression();
        if(body.size()!=2||!(body.get(0) instanceof IfTree)||!returnsBoolean(body.get(1),true))return null;
        IfTree guard=(IfTree)body.get(0);
        if(guard.getElseStatement()!=null)return null;
        StatementTree rejection=guard.getThenStatement();
        if(rejection instanceof BlockTree){
            List<? extends StatementTree> rejected=((BlockTree)rejection).getStatements();
            if(rejected.size()==1)rejection=rejected.get(0);
            else if(rejected.size()==2&&rejected.get(0) instanceof ExpressionStatementTree){
                MethodInvocationTree error=singleCall(((ExpressionStatementTree)rejected.get(0)).getExpression(),response,"sendError",1);
                if(error==null||!Integer.valueOf(401).equals(literal(error.getArguments().get(0))))return null;
                rejection=rejected.get(1);
            }
        }
        ExpressionTree condition=PathValueSemantics.unwrap(guard.getCondition());
        return condition instanceof UnaryTree&&condition.getKind()==Tree.Kind.LOGICAL_COMPLEMENT&&returnsBoolean(rejection,false)
                ?((UnaryTree)condition).getExpression():null;
    }
    private static boolean returnsBoolean(StatementTree statement,boolean value){
        return statement instanceof ReturnTree&&Boolean.valueOf(value).equals(literal(((ReturnTree)statement).getExpression()));
    }
    private void collectKeyCheck(ExpressionTree expression,String request,String id){
        ExpressionTree comparison=PathValueSemantics.unwrap(expression);
        if(!(comparison instanceof MethodInvocationTree))return;
        MethodInvocationTree equals=(MethodInvocationTree)comparison;
        if(!(equals.getMethodSelect() instanceof MemberSelectTree)||!name(equals).equals("equals")||equals.getArguments().size()!=1)return;
        Object expected=literal(((MemberSelectTree)equals.getMethodSelect()).getExpression());
        if(!(expected instanceof String)||((String)expected).isEmpty())return;
        String input=guardInput(equals.getArguments().get(0),request);
        if(input==null)return;
        filterCredentials.remember(expected);
        if(keyFilters.putIfAbsent(id,input)!=null)ambiguousFilters.add(id);
    }
    private static String guardInput(ExpressionTree argument,String request){
        MethodInvocationTree key=singleCall(argument,request,"getHeader",1);
        String location="header";
        if(key==null){key=singleCall(argument,request,"getParameter",1);location="query";}
        if(key==null)return null;
        Object wire=literal(key.getArguments().get(0));
        return wire instanceof String&&((String)wire).matches("[A-Za-z][A-Za-z0-9_.-]{0,59}")&&WireNamePolicy.safe((String)wire)?location+"."+wire:null;
    }
    void protectCredentials(List<SemanticEntry> rows){
        for(SemanticEntry row:rows)row.credentials.shareProtectedValues(filterCredentials);
    }
    private static boolean identifier(ExpressionTree tree,String name){return tree instanceof IdentifierTree&&((IdentifierTree)tree).getName().equals(name);}
    private static MethodInvocationTree singleCall(ExpressionTree tree,String receiver,String method,int length){
        List<MethodInvocationTree> sequence=calls(tree,receiver);
        if(sequence==null||sequence.size()!=1)return null;
        MethodInvocationTree call=sequence.get(0);
        return name(call).equals(method)&&call.getArguments().size()==length?call:null;
    }
    private void collectRolePrefix(ClassTree type,MethodTree method,String scope,Function<String,String> resolve){
        if(!condition(type.getModifiers(),resolve)&&!condition(method.getModifiers(),resolve)&&method.getBody()!=null
                &&method.getBody().getStatements().size()==1&&method.getBody().getStatements().get(0) instanceof ReturnTree){
            ExpressionTree value=((ReturnTree)method.getBody().getStatements().get(0)).getExpression();
            if(value instanceof NewClassTree){
                NewClassTree constructor=(NewClassTree)value;
                if(resolve.apply(constructor.getIdentifier().toString()).equals("org.springframework.security.config.core.GrantedAuthorityDefaults")
                        &&constructor.getArguments().size()==1){
                    Object candidate=literal(constructor.getArguments().get(0));
                    if(candidate instanceof String&&((String)candidate).matches("[A-Z_]{0,20}")
                            &&rolePrefixes.putIfAbsent(scope,(String)candidate)==null)return;
                }
            }
        }
        ambiguousRolePrefixes.add(scope);
    }
    /** 직접 설정된 방식만 선택한다. 헤더·쿠키·HTTPS 유무는 인증 근거가 아니다. */
    private static String mechanism(String method,ExpressionTree configuration,Function<String,String> resolve,Set<String> names){
        if(method.equals("authenticationProvider")&&configuration instanceof NewClassTree){
            NewClassTree provider=(NewClassTree)configuration;
            if(provider.getClassBody()!=null||provider.getArguments().size()!=1)return null;
            String type=resolve.apply(provider.getIdentifier().toString());
            if(type.equals("org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider"))return "JWT";
            if(type.equals("org.springframework.security.oauth2.server.resource.authentication.OpaqueTokenAuthenticationProvider"))return "Opaque token";
        }
        if(defaults(configuration,resolve,names)){
            return defaultMechanism(method);
        }
        if(!(configuration instanceof LambdaExpressionTree))return null;
        LambdaExpressionTree lambda=(LambdaExpressionTree)configuration;
        if(lambda.getParameters().size()!=1||!(lambda.getBody() instanceof ExpressionTree))return null;
        List<MethodInvocationTree> sequence=calls((ExpressionTree)lambda.getBody(),lambda.getParameters().get(0).getName());
        if(sequence==null||sequence.size()!=1)return null;
        MethodInvocationTree custom=sequence.get(0);
        if(custom.getArguments().size()!=1)return null;
        if(method.equals("oauth2ResourceServer")){
            ExpressionTree detail=custom.getArguments().get(0);
            if(name(custom).equals("jwt")&&(defaults(detail,resolve,names)||configures(detail,"decoder")))return "OAuth 2.0 (JWT)";
            if(name(custom).equals("opaqueToken")&&(defaults(detail,resolve,names)||configures(detail,"introspector")))return "OAuth 2.0 (opaque token)";
        }
        if(method.equals("oauth2Login")&&name(custom).equals("userInfoEndpoint")&&custom.getArguments().get(0) instanceof LambdaExpressionTree){
            LambdaExpressionTree endpoint=(LambdaExpressionTree)custom.getArguments().get(0);
            if(endpoint.getParameters().size()==1&&endpoint.getBody() instanceof ExpressionTree){
                List<MethodInvocationTree> nested=calls((ExpressionTree)endpoint.getBody(),endpoint.getParameters().get(0).getName());
                if(nested!=null&&nested.size()==1&&name(nested.get(0)).equals("oidcUserService")&&nested.get(0).getArguments().size()==1)return "OpenID Connect";
            }
        }
        return null;
    }
    private static String defaultMechanism(String method){
        switch(method){
            case "httpBasic":return "HTTP Basic";
            case "formLogin":return "Session";
            case "saml2Login":return "SSO (SAML 2.0)";
            case "x509":return "mTLS (X.509)";
            case "oauth2Login":return "OAuth 2.0 로그인";
            default:return null;
        }
    }
    private static boolean configures(ExpressionTree expression,String method){
        if(!(expression instanceof LambdaExpressionTree))return false;
        LambdaExpressionTree lambda=(LambdaExpressionTree)expression;
        if(lambda.getParameters().size()!=1||!(lambda.getBody() instanceof ExpressionTree))return false;
        List<MethodInvocationTree> sequence=calls((ExpressionTree)lambda.getBody(),lambda.getParameters().get(0).getName());
        return sequence!=null&&sequence.size()==1&&name(sequence.get(0)).equals(method)&&sequence.get(0).getArguments().size()==1
                &&!(sequence.get(0).getArguments().get(0) instanceof LiteralTree);
    }

    private void collectMethodSecurity(ClassTree type,String scope,Function<String,String> resolve){
        AnnotationTree modern=ann(type.getModifiers(),"org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity",resolve);
        AnnotationTree legacy=ann(type.getModifiers(),"org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity",resolve);
        if(modern==null&&legacy==null)return;
        if(condition(type.getModifiers(),resolve)||modern!=null&&legacy!=null||methodSecurity.containsKey(scope)){
            ambiguousMethodSecurity.add(scope);return;
        }
        AnnotationTree declaration=modern==null?legacy:modern;
        Set<String> enabled=new HashSet<>();
        for(String flag:Arrays.asList("prePostEnabled","securedEnabled","jsr250Enabled")){
            ExpressionTree value=AnnotationValues.argument(declaration,flag);
            if(value!=null&&!(literal(value) instanceof Boolean))ambiguousMethodSecurity.add(scope);
            if(Boolean.TRUE.equals(literal(value))||value==null&&modern!=null&&flag.equals("prePostEnabled"))enabled.add(flag);
        }
        methodSecurity.put(scope,enabled);
    }
    private static RuleSiteFact csrfSite(Chain chain,RuleSiteFact.State state){return new RuleSiteFact("API_CSRF_DISABLED",chain.id,"DECLARATION",chain.loc,state);}
    /** Direct chain declarations are the unit of this rule, including ones whose body is not supported.
     * Audit the full source unit for legacy adapters, unrecognized chain factories and CSRF calls
     * outside collected declarations. Such syntax must not silently yield a zero denominator. */
    void auditCsrf(List<JavaDeclarationIndex.Type> types){
        Set<JavaDeclarationIndex.Unit> visited=Collections.newSetFromMap(new IdentityHashMap<JavaDeclarationIndex.Unit,Boolean>());
        for(JavaDeclarationIndex.Type type:types)if(visited.add(type.u))new TreeScanner<Void,Boolean>(){
            @Override public Void scan(Tree node,Boolean inside){if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();if(node instanceof MemberReferenceTree&&((MemberReferenceTree)node).getName().equals("csrf")&&!Boolean.TRUE.equals(inside))csrfEnumerationComplete=false;return super.scan(node,inside);}
            @Override public Void visitClass(ClassTree node,Boolean inside){
                Tree parent=node.getExtendsClause();if(parent!=null&&parent.toString().endsWith("WebSecurityConfigurerAdapter"))csrfEnumerationComplete=false;
                return super.visitClass(node,false);
            }
            @Override public Void visitMethod(MethodTree method,Boolean inside){
                boolean collected=csrfDeclarations.contains(method);
                if(!collected){Tree returns=method.getReturnType();if(returns!=null&&returns.toString().endsWith("SecurityFilterChain"))csrfEnumerationComplete=false;
                    for(VariableTree parameter:method.getParameters())if(parameter.getType()!=null&&parameter.getType().toString().endsWith("HttpSecurity"))csrfEnumerationComplete=false;
                }
                return super.visitMethod(method,collected);
            }
            @Override public Void visitMethodInvocation(MethodInvocationTree call,Boolean inside){
                Tree select=call.getMethodSelect();String method=select instanceof MemberSelectTree?((MemberSelectTree)select).getIdentifier().toString():select.toString();
                if(method.equals("csrf")&&!Boolean.TRUE.equals(inside))csrfEnumerationComplete=false;
                return super.visitMethodInvocation(call,inside);
            }
        }.scan(type.u.tree,false);
    }
    RuleScopeProof csrfProof(boolean inputComplete){return new RuleScopeProof("API_CSRF_DISABLED","SPRING_SECURITY_CHAIN_DECLARATIONS",expectedCsrf,inputComplete&&csrfEnumerationComplete);}
    /** 표준 WebSecurityCustomizer의 직접 ignoring().requestMatchers(...) 람다를 수집한다.
     * 기타 사용자 정의 구성은 실제 필터 제외 범위를 확인할 수 없으므로 해당 모듈의 연결을 보류한다. */
    private void collectIgnoring(ClassTree type,MethodTree m,String path,Function<String,String> resolve,Function<Tree,String> loc){
        Ignoring item=new Ignoring();item.scope=scope(path);item.file=path;item.loc=loc.apply(m);item.id=StableId.of("ACCESS",path,type.getSimpleName().toString(),m.getName().toString(),"webCustomizer");
        item.conditional=condition(type.getModifiers(),resolve)||condition(m.getModifiers(),resolve);item.unknown=true;ignoring.add(item);
        if(m.getBody()==null||m.getBody().getStatements().size()!=1||!(m.getBody().getStatements().get(0) instanceof ReturnTree))return;
        ExpressionTree expression=((ReturnTree)m.getBody().getStatements().get(0)).getExpression();if(!(expression instanceof LambdaExpressionTree))return;
        LambdaExpressionTree lambda=(LambdaExpressionTree)expression;if(lambda.getParameters().size()!=1||!(lambda.getBody() instanceof ExpressionTree))return;
        List<MethodInvocationTree> seq=calls((ExpressionTree)lambda.getBody(),lambda.getParameters().get(0).getName().toString());
        if(seq==null||seq.size()!=2||!name(seq.get(0)).equals("ignoring")||!seq.get(0).getArguments().isEmpty()||!name(seq.get(1)).equals("requestMatchers"))return;
        List<String> ps=patterns(seq.get(1).getArguments());if(ps==null)return;item.paths=ps;item.unknown=false;
    }
    /** 조건부 활성 여부는 평가하지 않으며 조건 원문을 복제하지 않는다. */
    private static boolean condition(ModifiersTree mods,Function<String,String> resolve){for(AnnotationTree a:mods.getAnnotations()){String n=resolve.apply(a.getAnnotationType().toString());if(n.equals("org.springframework.context.annotation.Profile")||n.equals("org.springframework.context.annotation.Conditional")||n.startsWith("org.springframework.boot.autoconfigure.condition."))return true;}return false;}
    /** 같은 이름의 필드나 인자가 정적 타입 참조를 가릴 수 있으므로 먼저 제외한다. */
    private static boolean typeReference(ExpressionTree e,String fq,Function<String,String> resolve,Set<String> names){String n=e.toString();return !names.contains(n.split("\\.",2)[0])&&resolve.apply(n).equals(fq);}
    /** 표준 Customizer.withDefaults의 무인자 선언만 인식한다. */
    private static boolean defaults(ExpressionTree e,Function<String,String> resolve,Set<String> names){if(!(e instanceof MethodInvocationTree))return false;MethodInvocationTree m=(MethodInvocationTree)e;return m.getMethodSelect() instanceof MemberSelectTree&&m.getArguments().isEmpty()&&name(m).equals("withDefaults")&&typeReference(((MemberSelectTree)m.getMethodSelect()).getExpression(),CUSTOMIZER,resolve,names);}
    /** 직접 람다 파라미터의 disable 호출만 인식하며 사용자 메서드는 평가하지 않는다. */
    private static boolean disable(ExpressionTree e){if(!(e instanceof LambdaExpressionTree))return false;LambdaExpressionTree l=(LambdaExpressionTree)e;if(l.getParameters().size()!=1||!(l.getBody() instanceof ExpressionTree))return false;List<MethodInvocationTree> seq=calls((ExpressionTree)l.getBody(),l.getParameters().get(0).getName().toString());return seq!=null&&seq.size()==1&&name(seq.get(0)).equals("disable")&&seq.get(0).getArguments().isEmpty();}
    /** 직접 람다만 처리한다. 미지원 선행 매처를 건너뛰고 후속 허용 규칙을 선택하지 않는다. */
    private static boolean authorization(Chain c,ExpressionTree e,Function<String,String> resolve,Function<Tree,String> loc,Set<String> names){
        if(!(e instanceof LambdaExpressionTree))return false;LambdaExpressionTree l=(LambdaExpressionTree)e;if(l.getParameters().size()!=1)return false;String root=l.getParameters().get(0).getName().toString();Set<String> visible=new HashSet<>(names);visible.add(root);
        List<ExpressionTree> expressions=new ArrayList<>();if(l.getBody() instanceof ExpressionTree)expressions.add((ExpressionTree)l.getBody());else if(l.getBody() instanceof BlockTree){for(StatementTree s:((BlockTree)l.getBody()).getStatements()){if(!(s instanceof ExpressionStatementTree))return false;expressions.add(((ExpressionStatementTree)s).getExpression());}}else return false;
        for(ExpressionTree expr:expressions){List<MethodInvocationTree> seq=calls(expr,root);if(seq==null||seq.isEmpty()||seq.size()%2!=0)return false;
            for(int i=0;i<seq.size();i+=2)
                if(c.rules.size()>=128||!appendRule(c,seq.get(i),seq.get(i+1),resolve,loc,visible,false))return false;
        }return !c.rules.isEmpty();
    }
    private static boolean appendRule(Chain chain,MethodInvocationTree match,MethodInvocationTree action,
                                      Function<String,String> resolve,Function<Tree,String> loc,Set<String> visible,boolean legacy){
        if(!chain.rules.isEmpty()&&chain.rules.get(chain.rules.size()-1).any)return false;
        List<? extends ExpressionTree> args=match.getArguments();
        boolean any=name(match).equals("anyRequest")&&args.isEmpty();
        String method="";
        List<String> paths=Collections.emptyList();
        if(!any){
            if(!name(match).equals(legacy?"antMatchers":"requestMatchers")||args.isEmpty())return false;
            if(args.get(0) instanceof MemberSelectTree){
                MemberSelectTree verb=(MemberSelectTree)args.get(0);
                if(!typeReference(verb.getExpression(),METHOD,resolve,visible)
                        ||!verb.getIdentifier().matches("GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE"))return false;
                method=verb.getIdentifier();
                args=args.subList(1,args.size());
            }
            paths=patterns(args);
            if(paths==null)return false;
        }
        String decision=decision(action);
        if(decision==null)return false;
        chain.rules.add(new Rule(method,paths,any,decision,permission(name(action),action.getArguments()),loc.apply(match)));
        return true;
    }
    /** 역할·권한 식별자는 보수적 안전 형식만 기록하며 그 외 리터럴은 보호 처리한다. */
    private static String decision(MethodInvocationTree a){String n=name(a);List<? extends ExpressionTree> args=a.getArguments();if(Arrays.asList("permitAll","denyAll","authenticated","fullyAuthenticated","anonymous","rememberMe").contains(n)&&args.isEmpty())return n;if(!Arrays.asList("hasRole","hasAnyRole","hasAuthority","hasAnyAuthority").contains(n)||args.isEmpty()||!n.startsWith("hasAny")&&args.size()!=1)return null;List<String> labels=new ArrayList<>();for(ExpressionTree e:args){Object value=literal(e);if(!(value instanceof String))return null;String v=(String)value;labels.add(v.matches("[A-Za-z][A-Za-z0-9_.:-]{0,39}")&&!JavaSourceAnalyzer.safeDescription(v).isEmpty()?v:"[보호 처리]");}return n+" ("+String.join(", ",labels)+")";}
    private static String permission(String operation,List<? extends ExpressionTree> arguments){
        List<String> names=new ArrayList<>();
        for(ExpressionTree argument:arguments){
            Object value=literal(argument);
            if(!(value instanceof String))return "";
            String name=role((String)value,operation.endsWith("Role"));
            if(name.isEmpty())return "";
            names.add(name);
        }
        return names.isEmpty()?operation:joinAlternatives(names);
    }
    private static String role(String name,boolean prefix){
        if(!name.matches("[A-Za-z][A-Za-z0-9_.:-]{0,39}")||JavaSourceAnalyzer.safeDescription(name).isEmpty())return "";
        return prefix?"@"+name:name;
    }
    private static String joinAlternatives(List<String> names){
        return names.size()==1?names.get(0):"("+String.join(" OR ",names)+")";
    }
    /** 활성 메서드 보안에 전달할 안전한 정적 조건. 미지원 SpEL은 해석하지 않는다. */
    static String methodPermission(AnnotationTree annotation,String name){
        ExpressionTree value=AnnotationValues.argument(annotation,"value");
        if(name.endsWith(".DenyAll"))return "denyAll";
        if(name.endsWith(".PermitAll"))return "permitAll";
        if(name.endsWith(".Secured")||name.endsWith(".RolesAllowed")){
            List<? extends ExpressionTree> values=value instanceof NewArrayTree?((NewArrayTree)value).getInitializers():Collections.singletonList(value);
            if(values==null||values.isEmpty())return "";
            List<String> names=new ArrayList<>();
            for(ExpressionTree item:values){Object v=literal(item);if(!(v instanceof String))return "";String safe=role((String)v,name.endsWith(".RolesAllowed"));if(safe.isEmpty())return "";names.add(safe);}
            return joinAlternatives(names);
        }
        Object expression=literal(value);
        return expression instanceof String?new PermissionExpression((String)expression).parse():"";
    }
    /** 리터럴 인가 연산자와 괄호만 받아 실제 AND/OR 우선순위를 유지한다. */
    private static final class PermissionExpression {
        private static final java.util.regex.Pattern ATOM=java.util.regex.Pattern.compile(
                "(hasAnyRole|hasRole|hasAnyAuthority|hasAuthority)\\s*\\(\\s*('[-A-Za-z0-9_.:]+'(?:\\s*,\\s*'[-A-Za-z0-9_.:]+')*)\\s*\\)");
        final String text;int pos;
        PermissionExpression(String text){this.text=text;}
        String parse(){
            if(text.length()>512)return "";
            String result=expression(false,0);
            return result!=null&&pos==text.length()?result:"";
        }
        private String expression(boolean and,int depth){
            if(depth>12)return null;
            String left=and?term(depth):expression(true,depth+1);
            if(left==null)return null;
            while(and?(take("&&")||take("and")):(take("||")||take("or"))){
                String right=and?term(depth):expression(true,depth+1);
                if(right==null)return null;
                left="("+left+(and?" AND ":" OR ")+right+")";
            }
            return left;
        }
        private String term(int depth){
            if(take("(")){String inside=expression(false,depth+1);return inside!=null&&take(")")?inside:null;}
            if(take("isAuthenticated()"))return "authenticated";
            if(take("permitAll()"))return "permitAll";
            if(take("denyAll()"))return "denyAll";
            java.util.regex.Matcher match=ATOM.matcher(text);match.region(pos,text.length());
            if(!match.lookingAt())return null;
            pos=match.end();
            List<String> names=new ArrayList<>();
            for(String arg:match.group(2).split("\\s*,\\s*")){
                String safe=role(arg.substring(1,arg.length()-1),match.group(1).endsWith("Role"));
                if(safe.isEmpty())return null;
                names.add(safe);
            }
            if(!match.group(1).startsWith("hasAny")&&names.size()!=1)return null;
            return joinAlternatives(names);
        }
        private boolean take(String token){
            while(pos<text.length()&&Character.isWhitespace(text.charAt(pos)))pos++;
            if(!text.startsWith(token,pos))return false;
            int end=pos+token.length();
            if(Character.isLetter(token.charAt(0))&&Character.isLetter(token.charAt(token.length()-1))&&end<text.length()
                    &&Character.isJavaIdentifierPart(text.charAt(end)))return false;
            pos=end;return true;
        }
    }
    /** 정확 경로와 말단 이중 별표만 처리하며 변수·정규식·인코딩은 보류한다. */
    private static List<String> patterns(List<? extends ExpressionTree> args){if(args.isEmpty()||args.size()>128)return null;List<String> out=new ArrayList<>();for(ExpressionTree e:args){Object value=literal(e);if(!(value instanceof String))return null;String p=(String)value;String base=p.endsWith("/**")?p.substring(0,p.length()-3):p;if(p.length()>256||!p.startsWith("/")||!base.matches("[A-Za-z0-9_./-]*")||base.contains("//")||base.contains(".."))return null;out.add(p);}return out;}
    private enum Match{YES,NO,UNKNOWN}
    /** URI 템플릿은 값을 상상하지 않는다. 가변 부분이 겹치는 정확 경로는 미확인으로 둔다. */
    private static Match path(String pattern,String route){
        if(!route.startsWith("/")||!route.matches("[A-Za-z0-9_./{}-]+")||route.contains("//")||route.contains(".."))return Match.UNKNOWN;
        boolean prefix=pattern.endsWith("/**");String base=prefix?pattern.substring(0,pattern.length()-3):pattern;if(prefix&&base.isEmpty())return Match.YES;
        if(!route.contains("{")){if(prefix)return route.equals(base)||route.startsWith(base+"/")?Match.YES:Match.NO;if(route.equals(base))return Match.YES;if(route.equals(base+"/")||base.equals(route+"/"))return Match.UNKNOWN;return Match.NO;}
        String[] p=base.split("/",-1),r=route.split("/",-1);boolean unknown=false;for(int i=0;i<Math.min(p.length,r.length);i++){if(r[i].contains("{")||r[i].contains("}")){if(!r[i].matches("\\{[A-Za-z_][A-Za-z0-9_]*\\}"))return Match.UNKNOWN;unknown=true;}else if(!p[i].equals(r[i]))return Match.NO;}if(prefix&&r.length<p.length||!prefix&&p.length!=r.length)return Match.NO;return unknown?Match.UNKNOWN:prefix?Match.YES:Match.NO;
    }
    /** 보안 설정의 경로 식별자는 안전한 범위만 보여 주고 원문 비밀 후보는 복제하지 않는다. */
    private static String displayPatterns(List<String> ps){List<String> safe=new ArrayList<>();for(String p:ps)safe.add(JavaSourceAnalyzer.safeDescription(p).isEmpty()?"[보호 처리]":p);return String.join(", ",safe);}
    /** 복수 리터럴 매처는 OR 조건이며 미해결 가능성을 보존한다. */
    private static Match matches(List<String> ps,String route){boolean unknown=false;for(String p:ps){Match m=path(p,route);if(m==Match.YES)return m;unknown|=m==Match.UNKNOWN;}return unknown?Match.UNKNOWN:Match.NO;}
    /** Method 및 경로를 동시에 비교하며 ANY는 특정 Method로 확정하지 않는다. */
    private static Match rule(Rule r,SemanticEntry api){if(!r.method.isEmpty()&&!api.get("METHOD").equals(r.method)){if(!api.get("METHOD").equals("ANY"))return Match.NO;return r.any||matches(r.paths,api.get("PATH"))!=Match.NO?Match.UNKNOWN:Match.NO;}return r.any?Match.YES:matches(r.paths,api.get("PATH"));}
    /** 명시 순서가 없는 체인은 마지막 우선순위 후보로 취급한다. */
    private static int orderValue(Chain c){return c.order==null?Integer.MAX_VALUE:c.order;}
    /** 공개 체인은 등록된 별도 검증까지 확인해야 전체 허용으로 해석할 수 있다. */
    private RegisteredAccess registeredAccess(SemanticEntry api,String scope){
        List<Registration> group=registrations.get(scope);
        if(group==null)return RegisteredAccess.NONE;
        RegisteredAccess result=new RegisteredAccess();
        String route=api.get("PATH");
        for(Registration registration:group){
            Match include=registration.paths==null?Match.UNKNOWN:registration.paths.isEmpty()?Match.YES:matches(registration.paths,route);
            Match exclude=matches(registration.excluded,route);
            if(include==Match.NO||exclude==Match.YES)continue;
            String id=registration.scope+"|"+registration.type;
            if(skippedFilters.contains(id))continue;
            String input=ambiguousFilters.contains(id)?null:keyFilters.get(id);
            boolean applies=include==Match.YES&&exclude==Match.NO&&!registration.conditional&&!uncertainFilterScope.contains(id);
            Set<String> required=requiredFilterInputs.getOrDefault(id,Collections.emptySet());
            boolean found=applies&&input!=null;
            if(found){result.inputs.add(input);result.keyVerified=true;}
            else {
                result.unknown=true;
                if(applies)result.inputs.addAll(required);
            }
            String guard=filterGuardLocations.get(id);
            api.add("ACCESS_DETAIL",(found?"경로에 등록된 API Key 검증 / "+input:!required.isEmpty()?(applies?"필수 인증 입력 / ":"인증 입력 후보 / ")+String.join(", ",required)+" / 실제 검증 미확정"
                    :"등록된 필터·인터셉터 적용·검증 미해결")+" / "+registration.loc+(guard==null?"":" / "+guard));
            api.evidence(registration.file,registration.loc);
            api.relatedAccess.put(registration.id,registration.loc);
        }
        return result;
    }
    /** 동일 모듈·소스 세트에서만 후보를 연결하며 순서·활성 조건 미해결 시 확정하지 않는다. */
    void link(List<SemanticEntry> rows){
        for(ImplicitRegistration candidate:implicitRegistrations){
            String scope=scope(candidate.file);
            if(skippedFilters.contains(scope+"|"+candidate.type))continue;
            if(!candidate.declaredFilter&&!servletFilterTypes.contains(scope+"|"+candidate.type))continue;
            Set<String> packages=(candidate.servlet?servletPackages:bootPackages).getOrDefault(scope,Collections.emptySet());
            boolean conditional=candidate.conditional||!scanned(packages,candidate.ownerPackage);
            addRegistration(candidate.file,candidate.loc,candidate.type,candidate.paths,Collections.emptyList(),conditional);
        }
        for(Chain chain:chains)for(String filter:chain.filterTypes){
            String id=chain.scope+"|"+filter;
            if(skippedFilters.contains(id))continue;
            String input=ambiguousFilters.contains(id)?null:keyFilters.get(id);
            boolean conditional=uncertainFilterScope.contains(id);
            Map<String,String> evidence=conditional?chain.filterCandidateEvidence:chain.filterInputEvidence;
            if(input==null){
                chain.filterUnresolved=true;
                if(!ambiguousFilters.contains(id))for(String required:requiredFilterInputs.getOrDefault(id,Collections.emptySet()))
                    evidence.put(required,filterGuardLocations.get(id));
            }else{
                if(conditional)chain.filterUnresolved=true;
                else{
                    chain.inputs.add(input);
                    chain.mechanisms.add("API Key");
                }
                evidence.put(input,filterGuardLocations.get(id));
            }
        }
        Map<String,List<Chain>> grouped=new HashMap<>();List<SemanticEntry> declarations=new ArrayList<>();
        for(List<Registration> group:registrations.values())for(Registration registration:group){
            SemanticEntry row=new SemanticEntry(registration.id,"UNLINKED","데이터·호출 흐름");
            row.evidence(registration.file,registration.loc);
            row.confidence=Confidence.PARTIAL;
            row.put("MANUAL_YN","Y");
            row.add("ACCESS_DETAIL","필터·인터셉터 등록 선언 / "+registration.loc);
            declarations.add(row);
        }
        Map<String,List<Ignoring>> ignoredByScope=new HashMap<>();
        for(Ignoring item:ignoring){ignoredByScope.computeIfAbsent(item.scope,k->new ArrayList<>()).add(item);SemanticEntry row=new SemanticEntry(item.id,"UNLINKED","데이터·호출 흐름");row.evidence(item.file,item.loc);row.confidence(Confidence.PARTIAL);row.put("MANUAL_YN","Y");row.add("ACCESS_DETAIL","WebSecurityCustomizer 선언 / "+LIMIT);if(item.conditional)row.add("ACCESS_DETAIL","조건부 Bean 선언 / 실제 활성 미확인");if(item.unknown)row.add("DIAGNOSTICS","필터 제외 설정 미지원 구조 — 관련 API 연결 보류");else row.add("ACCESS_DETAIL","필터 제외 경로 선언 / "+displayPatterns(item.paths));declarations.add(row);}

        for(Chain c:chains){c.csrfSite=csrfSite(c,!settings.enabled("API_CSRF_DISABLED")?RuleSiteFact.State.DISABLED:c.unsupported?RuleSiteFact.State.UNRESOLVED:RuleSiteFact.State.EVALUATED);grouped.computeIfAbsent(c.scope,k->new ArrayList<>()).add(c);SemanticEntry row=new SemanticEntry(c.id,"UNLINKED","데이터·호출 흐름");row.evidence(c.declaration.file,c.loc);row.confidence(Confidence.PARTIAL);row.put("MANUAL_YN","Y");row.add("ACCESS_DETAIL","SecurityFilterChain Bean 선언 / 순서 "+(c.unknownOrder?"미해결":c.order==null?"기본":c.order)+" / "+LIMIT);if(c.scopeSeen&&!c.paths.isEmpty())row.add("ACCESS_DETAIL","체인 경로 선언 / "+displayPatterns(c.paths));if(c.conditional)row.add("ACCESS_DETAIL","조건부 Bean 선언 / 실제 활성 미확인");if(c.unsupported)row.add("DIAGNOSTICS","인가 체인 미지원 구조 — 후속 규칙 연결 보류");for(Rule r:c.rules)row.add("ACCESS_DETAIL","인가 선언 "+(r.any?"anyRequest":"리터럴 매처 "+displayPatterns(r.paths))+" / "+(r.method.isEmpty()?"전체 Method":r.method)+" / "+r.decision+" / "+r.loc);for(String n:c.notes)row.add("ACCESS_DETAIL",n);row.ruleSites.put(c.csrfSite.id,c.csrfSite);declarations.add(row);
            if(c.csrfDisabled&&settings.enabled("API_CSRF_DISABLED")){c.issue=SecurityRules.candidateEntry("API_CSRF_DISABLED",c.loc,c.id,c.declaration);c.issue.add("CONTEXT","필터 체인 선언 범위 / 세션·Cookie 인증 및 실제 적용 미확인");SecurityRules.link(row,c.issue);}
        }
        for(SemanticEntry api:rows){if(!api.get("ROW_TYPE").equals("API")||api.items("EVIDENCE").isEmpty())continue;String source=api.items("EVIDENCE").get(0).replaceFirst(":[0-9?]+$", "");String apiScope=scope(source);boolean blocked=false;
            String methodPermission=appliedMethodPermission(api,apiScope);
            RegisteredAccess registered=registeredAccess(api,apiScope);
            access(api,null,null,methodPermission,!api.methodPermissions.isEmpty()&&methodPermission.isEmpty(),registered);
            for(Ignoring item:ignoredByScope.getOrDefault(apiScope,Collections.emptyList())){Match match=item.unknown?Match.UNKNOWN:matches(item.paths,api.get("PATH"));if(match==Match.NO)continue;
                blocked=true;api.add("ACCESS_DETAIL",(match==Match.YES&&!item.conditional?"필터 제외 선언 후보":"필터 제외 설정 조건·매처 미해결")+" / "+item.id+" / "+item.loc+" / 인가 규칙 연결 보류 / "+LIMIT);api.evidence(item.file,item.loc);api.relatedAccess.put(item.id,item.loc);}
            // 필터 제외가 가능한 경로에는 뒤쪽 인가 규칙을 선택하지 않는다.
            if(blocked){access(api,null,null,methodPermission,true,registered);continue;}
            List<Chain> candidates=grouped.get(apiScope);if(candidates==null)continue;
            List<Chain> possible=new ArrayList<>();for(Chain c:candidates)if(!c.scopeSeen||c.paths.isEmpty()||matches(c.paths,api.get("PATH"))!=Match.NO)possible.add(c);
            if(possible.isEmpty()){api.add("ACCESS_DETAIL","수집된 직접 체인과 경로 일치 후보 없음 / 보안 미적용 확정 금지");continue;}
            possible.sort(Comparator.comparingInt(c->c.order==null?Integer.MAX_VALUE:c.order));boolean ambiguous=possible.stream().anyMatch(c->c.unknownOrder)||possible.size()>1&&orderValue(possible.get(0))==orderValue(possible.get(1));
            // 순서 충돌이 있으면 실제 첫 체인을 임의로 선택하지 않는다.
            if(ambiguous){
                api.add("ACCESS_DETAIL","복수 필터 체인 순서 미해결 / "+LIMIT);
                for(Chain candidate:possible)filterInputs(api,candidate,false);
                access(api,null,null,methodPermission,true,registered);
                continue;
            }
            Chain c=possible.get(0);
            if(c.unsupported||c.conditional||c.scopeSeen&&matches(c.paths,api.get("PATH"))!=Match.YES){
                api.add("ACCESS_DETAIL","선행 필터 체인 조건·매처·구조 미해결 / "+c.loc+" / 후속 규칙 연결 보류");
                filterInputs(api,c,false);
                access(api,null,null,methodPermission,true,registered);
                continue;
            }
            filterInputs(api,c,true);
            if(c.filterUnresolved){
                access(api,c,null,methodPermission,true,registered);
                continue;
            }
            api.add("ACCESS_DETAIL","필터 체인 경로 후보 / "+c.id+" / "+c.loc+" / "+LIMIT);api.evidence(c.declaration.file,c.loc);api.relatedAccess.put(c.id,c.loc);api.ruleSites.merge(c.csrfSite.id,c.csrfSite,RuleSiteFact::merge);for(String n:c.notes)api.add("ACCESS_DETAIL",n);
            if(c.issue!=null&&Arrays.asList("POST","PUT","PATCH","DELETE","ANY").contains(api.get("METHOD")))SecurityRules.link(api,c.issue);
            boolean done=false;
            for(Rule r:c.rules){
                Match match=rule(r,api);
                if(match==Match.NO)continue;
                done=true;
                if(match==Match.UNKNOWN){
                    api.add("ACCESS_DETAIL","선행 인가 매처 미해결 / "+r.loc+" / 후속 규칙 연결 보류");
                    access(api,c,null,methodPermission,true,registered);
                    break;
                }
                api.add("ACCESS_DETAIL","최초 인가 규칙 후보 / "+r.decision+" / "+(r.any?"anyRequest":displayPatterns(r.paths))+" / "+(r.method.isEmpty()?"전체 Method":r.method)+" / "+r.loc+" / "+LIMIT);
                api.add("EVIDENCE",r.loc);
                api.accessDeclaration=r.decision;
                if(r.decision.equals("permitAll")||r.decision.equals("anonymous")){
                    if(registered.unknown)api.accessDeclaration="";
                    else if(!c.inputs.isEmpty()||!registered.inputs.isEmpty())api.accessDeclaration="authenticated";
                }
                api.accessDeclarationEvidence=r.loc;
                api.accessDeclarationScope=c.declaration;
                access(api,c,r,methodPermission,!api.methodPermissions.isEmpty()&&methodPermission.isEmpty(),registered);
                break;
            }
            if(!done){
                api.add("ACCESS_DETAIL","직접 인가 규칙 일치 후보 없음 / 실제 접근 가능 여부 미확인");
                access(api,c,null,methodPermission,true,registered);
            }
        }rows.addAll(declarations);
    }
    /** 필터가 읽는 입력은 인증 결과 및 체인의 적용 확실성과 별도로 보존한다. */
    private static void filterInputs(SemanticEntry api,Chain chain,boolean applies){
        chain.filterInputEvidence.forEach((name,location)->filterInput(api,chain,applies,name,location));
        chain.filterCandidateEvidence.forEach((name,location)->filterInput(api,chain,false,name,location));
    }
    private static void filterInput(SemanticEntry api,Chain chain,boolean applies,String name,String location){
        api.add("ACCESS_DETAIL",(applies?"필수 인증 입력 / ":"인증 입력 후보 / ")+name
                +" / "+chain.loc+(location==null?"":" / "+location));
        api.relatedAccess.put(chain.id,chain.loc);
    }
    private String appliedMethodPermission(SemanticEntry api,String scope){
        if(api.methodPermissions.isEmpty()||ambiguousMethodSecurity.contains(scope))return "";
        Set<String> active=methodSecurity.getOrDefault(scope,Collections.emptySet());
        String selected="permitAll";
        boolean seen=false;
        for(Map.Entry<String,String> entry:api.methodPermissions.entrySet()){
            String name=entry.getKey();
            String flag=name.endsWith(".Secured")?"securedEnabled":name.contains(".annotation.security.")?"jsr250Enabled":"prePostEnabled";
            if(!active.contains(flag))continue;
            if(entry.getValue().isEmpty())return "";
            selected=combine(selected,entry.getValue());
            seen=true;
        }
        return seen?selected:"";
    }
    private static String combine(String first,String second){
        if(first.equals("denyAll")||second.equals("denyAll"))return "denyAll";
        if(first.equals("permitAll")||first.equals(second))return second;
        if(second.equals("permitAll"))return first;
        return "("+first+" AND "+second+")";
    }
    private void access(SemanticEntry api,Chain chain,Rule rule,String method,boolean unknown,RegisteredAccess registered){
        if(api.apiBoundary==null)return;
        unknown|=registered.unknown;
        String scope=chain==null?scope(api.apiBoundary.location):chain.scope;
        if(method.indexOf('@')>=0&&ambiguousRolePrefixes.contains(scope)){method="";unknown=true;}
        method=renderRoles(method,rolePrefixes.getOrDefault(scope,"ROLE_"));
        String chainPermission=rule==null?"":renderRoles(rule.permission,"ROLE_");
        String permission=rule==null?method:method.isEmpty()?chainPermission:combine(chainPermission,method);
        Set<String> inputs=new LinkedHashSet<>(registered.inputs);
        Set<String> mechanisms=new LinkedHashSet<>();
        if(chain!=null){
            inputs.addAll(chain.inputs);
            if(chain.filterUnresolved)inputs.addAll(chain.filterInputEvidence.keySet());
            mechanisms.addAll(chain.mechanisms);
        }
        if(registered.keyVerified)mechanisms.add("API Key");
        if(!inputs.isEmpty()){
            if(permission.isEmpty()||permission.equals("permitAll"))permission="authenticated";
        }
        if(unknown&&!permission.equals("denyAll"))permission=method.isEmpty()?"":method+" / 판단 불가";
        boolean open=rule!=null&&"permitAll".equals(permission)&&!unknown;
        String authentication=open?"인증 불필요":String.join(" / ",mechanisms);
        boolean manual=unknown||!open&&!permission.isEmpty()||!authentication.isEmpty()&&!open;
        boolean csrfReview=chain!=null&&chain.issue!=null&&chain.csrfDisabled&&chain.mechanisms.contains("Session")
                &&Arrays.asList("POST","PUT","PATCH","DELETE").contains(api.get("METHOD"));
        switch(permission){
            case "permitAll":permission=open?"전체 허용":"";break;
            case "denyAll":permission="접근 차단";break;
            case "authenticated":permission="인증 사용자";break;
            case "fullyAuthenticated":permission="완전 인증 사용자";break;
            case "anonymous":permission="익명 사용자";break;
            case "rememberMe":permission="Remember-me 인증";break;
            default:break;
        }
        api.apiBoundary=api.apiBoundary.access(authentication,permission,manual,csrfReview,inputs);
        for(String input:inputs){
            int separator=input.indexOf('.');
            api.credentials.add(input.substring(0,separator),input.substring(separator+1));
        }
    }
    private static String renderRoles(String condition,String prefix){
        java.util.regex.Matcher marker=java.util.regex.Pattern.compile("@([A-Za-z][A-Za-z0-9_.:-]{0,39})").matcher(condition);
        StringBuffer result=new StringBuffer();
        while(marker.find()){
            String name=marker.group(1);
            marker.appendReplacement(result,java.util.regex.Matcher.quoteReplacement(name.startsWith(prefix)?name:prefix+name));
        }
        return marker.appendTail(result).toString();
    }
}
