package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;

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
    private static final String LIMIT="정적 선언 후보; 실제 Bean 활성·필터·Gateway·서블릿 경로 및 매처 구현 미확인";
    private final Settings settings;
    private final Set<String> modules=new HashSet<>();
    private final List<Chain> chains=new ArrayList<>();
    private final Set<MethodTree> csrfDeclarations=Collections.newSetFromMap(new IdentityHashMap<MethodTree,Boolean>());
    private final Set<String> expectedCsrf=new TreeSet<>();
    private boolean csrfEnumerationComplete=true;
    private final List<Ignoring> ignoring=new ArrayList<>();
    /** WebSecurityCustomizer의 실제 필터 제외 선언. 미지원 구문은 안전하게 보류한다. */
    private static final class Ignoring {String scope,file,loc,id;boolean unknown,conditional;List<String> paths=Collections.emptyList();}
    /** 발견된 빌드 파일의 경계만 사용하며 실제 의존성은 평가하지 않는다. */
    SpringAccessAnalyzer(Settings settings,Inventory inventory){
        this.settings=settings;modules.add("");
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
        List<String> paths=Collections.emptyList();List<Rule> rules=new ArrayList<>();List<String> notes=new ArrayList<>();SemanticEntry issue;
    }
    /** 단일 인가 조건과 결과, 선언 위치를 보존한다. */
    private static final class Rule {
        final String method,decision,loc;final List<String> paths;final boolean any;
        Rule(String m,List<String> p,boolean a,String d,String l){method=m;paths=p;any=a;decision=d;loc=l;}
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
    void collect(ClassTree type,String path,String className,Function<String,String> resolve,Function<Tree,String> loc){
        Set<String> fields=new HashSet<>();for(Tree t:type.getMembers())if(t instanceof VariableTree)fields.add(((VariableTree)t).getName().toString());
        for(Tree t:type.getMembers())if(t instanceof MethodTree){MethodTree m=(MethodTree)t;
            if(m.getReturnType()==null||ann(m.getModifiers(),BEAN,resolve)==null)continue;
            String returnType=resolve.apply(m.getReturnType().toString());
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
                    else if(Arrays.asList("httpBasic","formLogin","cors","logout").contains(method)&&a.size()==1&&defaults(a.get(0),resolve,names)){c.notes.add(method+" 기본 설정 선언 / "+loc.apply(call));ok=true;}
                    // 미지원 DSL은 건너뛰지 않는다. 선행 설정이 결과를 바꿀 수 있다.
                    if(!ok){c.unsupported=true;break;}
                }if(c.unsupported)break;
            }if(!c.built||!c.authSeen)c.unsupported=true;
        }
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
        boolean anySeen=false;for(ExpressionTree expr:expressions){List<MethodInvocationTree> seq=calls(expr,root);if(seq==null||seq.isEmpty()||seq.size()%2!=0)return false;
            for(int i=0;i<seq.size();i+=2){if(anySeen||c.rules.size()>=128)return false;MethodInvocationTree match=seq.get(i),action=seq.get(i+1);List<? extends ExpressionTree> args=match.getArguments();boolean any=name(match).equals("anyRequest")&&args.isEmpty();String method="";List<String> ps=Collections.emptyList();
                if(any)anySeen=true;else if(name(match).equals("requestMatchers")&&!args.isEmpty()){
                    if(args.get(0) instanceof MemberSelectTree){MemberSelectTree m=(MemberSelectTree)args.get(0);if(!typeReference(m.getExpression(),METHOD,resolve,visible)||!m.getIdentifier().toString().matches("GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE"))return false;method=m.getIdentifier().toString();args=args.subList(1,args.size());}
                    ps=patterns(args);if(ps==null)return false;
                }else return false;
                String decision=decision(action);if(decision==null)return false;c.rules.add(new Rule(method,ps,any,decision,loc.apply(match)));
            }
        }return !c.rules.isEmpty();
    }
    /** 역할·권한 식별자는 보수적 안전 형식만 기록하며 그 외 리터럴은 보호 처리한다. */
    private static String decision(MethodInvocationTree a){String n=name(a);List<? extends ExpressionTree> args=a.getArguments();if(Arrays.asList("permitAll","denyAll","authenticated","fullyAuthenticated","anonymous","rememberMe").contains(n)&&args.isEmpty())return n;if(!Arrays.asList("hasRole","hasAnyRole","hasAuthority","hasAnyAuthority").contains(n)||args.isEmpty()||!n.startsWith("hasAny")&&args.size()!=1)return null;List<String> labels=new ArrayList<>();for(ExpressionTree e:args){Object value=literal(e);if(!(value instanceof String))return null;String v=(String)value;labels.add(v.matches("[A-Za-z][A-Za-z0-9_.:-]{0,39}")&&!JavaSourceAnalyzer.safeDescription(v).isEmpty()?v:"[보호 처리]");}return n+" ("+String.join(", ",labels)+")";}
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
    /** 동일 모듈·소스 세트에서만 후보를 연결하며 순서·활성 조건 미해결 시 확정하지 않는다. */
    void link(List<SemanticEntry> rows){
        Map<String,List<Chain>> grouped=new HashMap<>();List<SemanticEntry> declarations=new ArrayList<>();
        Map<String,List<Ignoring>> ignoredByScope=new HashMap<>();
        for(Ignoring item:ignoring){ignoredByScope.computeIfAbsent(item.scope,k->new ArrayList<>()).add(item);SemanticEntry row=new SemanticEntry(item.id,"UNLINKED","데이터·호출 흐름");row.evidence(item.file,item.loc);row.confidence(Confidence.PARTIAL);row.put("MANUAL_YN","Y");row.add("ACCESS_DETAIL","WebSecurityCustomizer 선언 / "+LIMIT);if(item.conditional)row.add("ACCESS_DETAIL","조건부 Bean 선언 / 실제 활성 미확인");if(item.unknown)row.add("DIAGNOSTICS","필터 제외 설정 미지원 구조 — 관련 API 연결 보류");else row.add("ACCESS_DETAIL","필터 제외 경로 선언 / "+displayPatterns(item.paths));declarations.add(row);}

        for(Chain c:chains){c.csrfSite=csrfSite(c,!settings.enabled("API_CSRF_DISABLED")?RuleSiteFact.State.DISABLED:c.unsupported?RuleSiteFact.State.UNRESOLVED:RuleSiteFact.State.EVALUATED);grouped.computeIfAbsent(c.scope,k->new ArrayList<>()).add(c);SemanticEntry row=new SemanticEntry(c.id,"UNLINKED","데이터·호출 흐름");row.evidence(c.declaration.file,c.loc);row.confidence(Confidence.PARTIAL);row.put("MANUAL_YN","Y");row.add("ACCESS_DETAIL","SecurityFilterChain Bean 선언 / 순서 "+(c.unknownOrder?"미해결":c.order==null?"기본":c.order)+" / "+LIMIT);if(c.scopeSeen&&!c.paths.isEmpty())row.add("ACCESS_DETAIL","체인 경로 선언 / "+displayPatterns(c.paths));if(c.conditional)row.add("ACCESS_DETAIL","조건부 Bean 선언 / 실제 활성 미확인");if(c.unsupported)row.add("DIAGNOSTICS","인가 체인 미지원 구조 — 후속 규칙 연결 보류");for(Rule r:c.rules)row.add("ACCESS_DETAIL","인가 선언 "+(r.any?"anyRequest":"리터럴 매처 "+displayPatterns(r.paths))+" / "+(r.method.isEmpty()?"전체 Method":r.method)+" / "+r.decision+" / "+r.loc);for(String n:c.notes)row.add("ACCESS_DETAIL",n);row.ruleSites.put(c.csrfSite.id,c.csrfSite);declarations.add(row);
            if(c.csrfDisabled&&settings.enabled("API_CSRF_DISABLED")){c.issue=SecurityRules.candidateEntry("API_CSRF_DISABLED",c.loc,c.id,c.declaration);c.issue.add("CONTEXT","필터 체인 선언 범위 / 세션·Cookie 인증 및 실제 적용 미확인");SecurityRules.link(row,c.issue);}
        }
        for(SemanticEntry api:rows){if(!api.get("ROW_TYPE").equals("API")||api.items("EVIDENCE").isEmpty())continue;String source=api.items("EVIDENCE").get(0).replaceFirst(":[0-9?]+$", "");String apiScope=scope(source);boolean blocked=false;
            for(Ignoring item:ignoredByScope.getOrDefault(apiScope,Collections.emptyList())){Match match=item.unknown?Match.UNKNOWN:matches(item.paths,api.get("PATH"));if(match==Match.NO)continue;
                blocked=true;api.add("ACCESS_DETAIL",(match==Match.YES&&!item.conditional?"필터 제외 선언 후보":"필터 제외 설정 조건·매처 미해결")+" / "+item.id+" / "+item.loc+" / 인가 규칙 연결 보류 / "+LIMIT);api.evidence(item.file,item.loc);api.relatedAccess.put(item.id,item.loc);}
            // 필터 제외가 가능한 경로에는 뒤쪽 인가 규칙을 선택하지 않는다.
            if(blocked)continue;
            List<Chain> candidates=grouped.get(apiScope);if(candidates==null)continue;
            List<Chain> possible=new ArrayList<>();for(Chain c:candidates)if(c.unsupported||!c.scopeSeen||matches(c.paths,api.get("PATH"))!=Match.NO)possible.add(c);
            if(possible.isEmpty()){api.add("ACCESS_DETAIL","수집된 직접 체인과 경로 일치 후보 없음 / 보안 미적용 확정 금지");continue;}
            possible.sort(Comparator.comparingInt(c->c.order==null?Integer.MAX_VALUE:c.order));boolean ambiguous=possible.stream().anyMatch(c->c.unknownOrder)||possible.size()>1&&orderValue(possible.get(0))==orderValue(possible.get(1));
            // 순서 충돌이 있으면 실제 첫 체인을 임의로 선택하지 않는다.
            if(ambiguous){api.add("ACCESS_DETAIL","복수 필터 체인 순서 미해결 / "+LIMIT);continue;}
            Chain c=possible.get(0);if(c.unsupported||c.conditional||c.scopeSeen&&matches(c.paths,api.get("PATH"))!=Match.YES){api.add("ACCESS_DETAIL","선행 필터 체인 조건·매처·구조 미해결 / "+c.loc+" / 후속 규칙 연결 보류");continue;}
            api.add("ACCESS_DETAIL","필터 체인 경로 후보 / "+c.id+" / "+c.loc+" / "+LIMIT);api.evidence(c.declaration.file,c.loc);api.relatedAccess.put(c.id,c.loc);api.ruleSites.merge(c.csrfSite.id,c.csrfSite,RuleSiteFact::merge);for(String n:c.notes)api.add("ACCESS_DETAIL",n);
            if(c.issue!=null&&Arrays.asList("POST","PUT","PATCH","DELETE","ANY").contains(api.get("METHOD")))SecurityRules.link(api,c.issue);
            boolean done=false;for(Rule r:c.rules){Match m=rule(r,api);if(m==Match.NO)continue;done=true;if(m==Match.UNKNOWN){api.add("ACCESS_DETAIL","선행 인가 매처 미해결 / "+r.loc+" / 후속 규칙 연결 보류");break;}api.add("ACCESS_DETAIL","최초 인가 규칙 후보 / "+r.decision+" / "+(r.any?"anyRequest":displayPatterns(r.paths))+" / "+(r.method.isEmpty()?"전체 Method":r.method)+" / "+r.loc+" / "+LIMIT);api.add("EVIDENCE",r.loc);api.accessDeclaration=r.decision;api.accessDeclarationEvidence=r.loc;api.accessDeclarationScope=c.declaration;break;}if(!done)api.add("ACCESS_DETAIL","직접 인가 규칙 일치 후보 없음 / 실제 접근 가능 여부 미확인");
        }rows.addAll(declarations);
    }
}
