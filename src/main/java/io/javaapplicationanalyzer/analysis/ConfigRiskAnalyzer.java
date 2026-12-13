package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.config.Yaml;
import io.javaapplicationanalyzer.model.*;

import java.io.*;
import java.util.*;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;

/** Spring 설정의 명시적 위험 선언만 수집한다. 유효 프로필이나 실제 실행 설정은 추론하지 않는다. */
public final class ConfigRiskAnalyzer {
    private final Settings settings;
    private static final Set<String> DEBUG = new HashSet<>(Arrays.asList("debug", "spring.jpa.show-sql"));
    private static final Set<String> ERROR = new HashSet<>(Arrays.asList("server.error.include-stacktrace", "server.error.include-message", "server.error.include-binding-errors"));
    private static final Set<String> TLS = new HashSet<>(Arrays.asList("feign.httpclient.disable-ssl-validation", "spring.cloud.openfeign.httpclient.disable-ssl-validation"));
    /** 기존 정책의 활성 규칙과 파일 크기 제한을 사용한다. */
    public ConfigRiskAnalyzer(Settings settings) { this.settings = Objects.requireNonNull(settings); }
    /** 지원되는 설정 파일에서 키·위험 유형·상대경로만 출력하며 값 원문은 보존하지 않는다. */
    List<SemanticEntry> analyzeSemantic(Inventory inventory,List<Diagnostic> diagnostics){return scanSemantic(inventory,diagnostics).entries;}
    static final class Scan {
        final List<SemanticEntry> entries;
        final List<RuleSiteFact> sites;
        final Map<String,RuleScopeProof> proofs;
        final Map<String,List<String>> endpoints;
        final AnalysisCoverage.Entry coverage;
        Scan(List<SemanticEntry> entries,List<RuleSiteFact> sites,Map<String,RuleScopeProof> proofs,AnalysisCoverage.Entry coverage,
             Map<String,List<String>> endpoints){
            this.entries=entries;this.sites=FrozenValues.list(sites);this.proofs=FrozenValues.map(proofs);this.coverage=coverage;
            this.endpoints=endpoints;
        }
    }
    private enum Form { SCALAR, EMPTY, NULL, LIST, OBJECT, UNSUPPORTED }

    /** 원문은 이 분석에서만 사용한다. 형식과 미확정 여부를 보존하고, 스칼라 비교는 실제 스칼라에만 적용한다. */
    private static final class Declaration {
        final SourceFile file;
        final String key, line;
        final int ordinal;
        final Form form;
        final String raw; // SCALAR 및 EMPTY에서만 존재하며 사용자 정의 규칙도 같은 값을 본다.
        final boolean dynamic, actuatorWildcard, actuatorListResolved;

        Declaration(SourceFile file, String key, Object value, String line) {
            this.file = file;
            this.key = key;
            this.line = line;
            this.ordinal = 0;
            if (value instanceof String || value instanceof Boolean || value instanceof Long) {
                raw = value.toString();
                form = raw.trim().isEmpty() ? Form.EMPTY : Form.SCALAR;
            } else {
                raw = null;
                form = value == null ? Form.NULL : value instanceof Map ? Form.OBJECT
                        : value instanceof List ? Form.LIST : Form.UNSUPPORTED;
            }
            dynamic = raw != null && interpolated(raw);
            List<?> exposure = form == Form.LIST && key.equals("management.endpoints.web.exposure.include")
                    ? (List<?>) value : null;
            actuatorWildcard = exposure != null && exposure.stream().anyMatch(v -> v instanceof String && ((String) v).trim().equals("*"));
            actuatorListResolved = exposure != null && exposure.stream().allMatch(v -> v instanceof String
                    && ((String) v).trim().matches("[A-Za-z0-9_-]+|\\*"));
        }

        Declaration(Declaration original, int ordinal) {
            this.file = original.file;
            this.key = original.key;
            this.line = original.line;
            this.ordinal = ordinal;
            this.form = original.form;
            this.raw = original.raw;
            this.dynamic = original.dynamic;
            this.actuatorWildcard = original.actuatorWildcard;
            this.actuatorListResolved = original.actuatorListResolved;
        }

        String staticScalar() { return form == Form.SCALAR && !dynamic ? raw.trim() : null; }
    }

    private static boolean interpolated(String value) { return value.contains("${") || value.contains("#{"); }
    /** Applicability is identified independently of value evaluation or finding emission. */
    private static final class Target {
        final Declaration declaration;final String rule;final Settings.SecurityRule custom;
        Target(Declaration declaration,String rule,Settings.SecurityRule custom){this.declaration=declaration;this.rule=rule;this.custom=custom;}
        String symbol(){return StableId.of("CONFIG_DECLARATION",declaration.file.relativePath,declaration.key);}
        String ordinal(){return Integer.toString(declaration.ordinal);}
        String evidence(){return declaration.file.relativePath+" / "+declaration.line+(custom==null?" / "+declaration.key:"");}
        String id(){return StableId.of("RULE_SITE",rule,symbol(),ordinal());}
    }
    Scan scanSemantic(Inventory inventory,List<Diagnostic> diagnostics){
        List<Declaration> declarations=new ArrayList<>();
        boolean discoveryComplete=inventory.diagnostics.stream().noneMatch(d->d.confidence==Confidence.PARTIAL||d.confidence==Confidence.UNRESOLVED||d.confidence==Confidence.UNSUPPORTED);
        long total=0;
        List<String> parsedPaths=new ArrayList<>();
        Set<String> partialPaths=new HashSet<>();
        for(SourceFile file:inventory.files){
            if(!file.kind.equals("CONFIG"))continue;
            String name=file.path().getFileName().toString();
            if(!name.matches("(?:application|bootstrap)(?:-[A-Za-z0-9_-]+)?\\.(?:properties|ya?ml)")){
                // The supported static Spring file scope is explicit. Other configuration files
                // cannot establish a whole project denominator.
                discoveryComplete=false;
                continue;
            }
            if((total+=file.bytes)>16L*1024*1024){note(diagnostics,file,"설정 전체 크기 한도 초과");discoveryComplete=false;continue;}
            List<Declaration> fileDeclarations=new ArrayList<>();
            try{
                String input=read(file);
                if(name.endsWith(".properties")){
                    Map<String,List<String>> values=new TreeMap<>();
                    Properties properties=new Properties(){@Override public synchronized Object put(Object key,Object value){values.computeIfAbsent(String.valueOf(key),k->new ArrayList<>()).add(String.valueOf(value));return super.put(key,value);}};
                    try { properties.load(new StringReader(input)); }
                    catch (IllegalArgumentException invalidEscape) {
                        note(diagnostics, file, "설정 구문·인코딩·지원 문법 제한");
                        discoveryComplete = false;
                        continue;
                    }
                    for(Map.Entry<String,List<String>> entry:values.entrySet()){
                        if(entry.getValue().size()>1){note(diagnostics,file,"중복 설정 선언; 실제 유효값 미확인");partialPaths.add(file.relativePath);}
                        for(String value:entry.getValue())fileDeclarations.add(new Declaration(file,entry.getKey(),value,"라인 미확인"));
                    }
                }else{
                    Yaml.Document doc=Yaml.parse(input);
                    if(!visit(file,doc,doc.root(),"",fileDeclarations,0)){discoveryComplete=false;partialPaths.add(file.relativePath);}
                }
                declarations.addAll(fileDeclarations);
                parsedPaths.add(file.relativePath);
            }catch(IOException|Yaml.YamlError ex){note(diagnostics,file,"설정 구문·인코딩·지원 문법 제한");discoveryComplete=false;}
        }
        Set<String> configOnly=new TreeSet<>(Arrays.asList("CONFIG_DEBUG","CONFIG_ACTUATOR","CONFIG_TLS","SESSION_COOKIE","SECRET_HARDCODE"));
        for(Settings.SecurityRule rule:settings.securityRules.values())if(rule.kind.equals("config"))configOnly.add(rule.id);
        Map<String,Set<String>> expected=new TreeMap<>();for(String rule:configOnly)expected.put(rule,new TreeSet<>());
        List<Target> targets=new ArrayList<>();
        Map<String,Integer> ordinals=new HashMap<>();
        for(Declaration item:declarations){
            String declarationKey=item.file.relativePath+"\u0000"+item.key;
            int ordinal=ordinals.getOrDefault(declarationKey,0);ordinals.put(declarationKey,ordinal+1);
            Declaration declaration=new Declaration(item,ordinal);
            String builtin=ruleForKey(declaration.key);
            for(Settings.SecurityRule rule:settings.securityRules.values())if(rule.kind.equals("config")&&rule.key.equals(declaration.key))targets.add(new Target(declaration,rule.id,rule));
            if(builtin!=null)targets.add(new Target(declaration,builtin,null));
        }
        // Freeze the independently enumerated target identities before evaluation.
        for(Target target:targets)if(expected.containsKey(target.rule))expected.get(target.rule).add(target.id());
        Map<String,RuleScopeProof> proofs=new TreeMap<>();
        for(Map.Entry<String,Set<String>> item:expected.entrySet())proofs.put(item.getKey(),new RuleScopeProof(item.getKey(),"SUPPORTED_SPRING_CONFIG_DECLARATIONS",item.getValue(),discoveryComplete));
        List<SemanticEntry> entries=new ArrayList<>();List<RuleSiteFact> sites=new ArrayList<>();
        for(Target target:targets) {
            RuleSiteFact site = evaluate(target, entries);
            sites.add(site);
            if (site.state == RuleSiteFact.State.UNRESOLVED) partialPaths.add(target.declaration.file.relativePath);
        }
        Map<String,List<String>> endpoints = endpointCandidates(declarations, partialPaths, diagnostics);
        return new Scan(entries,sites,proofs,StageCoverage.configFiles(inventory,parsedPaths,partialPaths),endpoints);
    }
    /** 명시 포트와 context-path만 후보로 수집한다. 서버 주소나 활성 구성을 합성하지 않는다. */
    private static Map<String,List<String>> endpointCandidates(List<Declaration> declarations, Set<String> partialPaths,
                                                               List<Diagnostic> diagnostics){
        Map<String,List<String>> candidates=new LinkedHashMap<>();
        for(Declaration declaration:declarations){
            if (!endpointKey(declaration.key)) continue;
            String value = declaration.staticScalar();
            switch(declaration.key){
                case "server.port":
                    int port = value != null && value.matches("[0-9]{1,5}") ? Integer.parseInt(value) : 0;
                    if (port == 0 || port > 65535) value = null;
                    break;
                default:
                    if (value != null && ((!value.equals("/") && !value.matches("(?:/[A-Za-z0-9_-]{1,40}){1,8}/?"))
                            || JavaAnalysisSession.safeDescription(value).isEmpty())) value = null;
            }
            if (value == null) {
                partialPaths.add(declaration.file.relativePath);
                String reason = declaration.dynamic ? "치환식"
                        : declaration.form == Form.SCALAR ? "지원 범위에 맞지 않는 스칼라" : declaration.form.name();
                diagnostics.add(new Diagnostic("CONFIG_ENDPOINT_UNRESOLVED", declaration.file.relativePath, Confidence.PARTIAL,
                        declaration.key + " / " + declaration.line + " / " + reason, "실행 환경의 포트 또는 컨텍스트 경로를 확인하세요."));
                value = "미확정";
            }
            String name=declaration.file.path().getFileName().toString();
            int dash=name.indexOf('-'), dot=name.lastIndexOf('.');
            String profile=dash<0?"기본 파일 또는 문서 조건":name.substring(dash+1,dot);
            String safe=JavaAnalysisSession.safeDescription(profile);
            candidates.computeIfAbsent(declaration.file.relativePath,k->new ArrayList<>()).add(
                    declaration.key+"="+value+" / 프로필 "+(safe.isEmpty()?"미확정":safe)+" / "+declaration.line);
        }
        return candidates;
    }
    private static boolean endpointKey(String key) {
        return key.equals("server.port") || key.equals("server.servlet.context-path") || key.equals("server.context-path");
    }
    private static String ruleForKey(String key){
        if(DEBUG.contains(key)||ERROR.contains(key))return "CONFIG_DEBUG";
        if(Arrays.asList("server.servlet.session.cookie.secure","server.servlet.session.cookie.http-only").contains(key))return "SESSION_COOKIE";
        if(TLS.contains(key))return "CONFIG_TLS";
        if(key.equals("management.endpoints.web.exposure.include"))return "CONFIG_ACTUATOR";
        if(key.matches("(?:spring\\.datasource\\.password|spring\\.security\\.user\\.password|spring\\.mail\\.password)"))return "SECRET_HARDCODE";
        return null;
    }
    /** All known keys, including unsupported value shapes, become targets. */
    private boolean visit(SourceFile file,Yaml.Document doc,Object node,String prefix,List<Declaration> declarations,int depth){
        if(depth>32||!(node instanceof Map))return false;
        boolean complete=true;
        for(Map.Entry<?,?> entry:((Map<?,?>)node).entrySet()){
            String key=prefix.isEmpty()?String.valueOf(entry.getKey()):prefix+"."+entry.getKey();Object value=entry.getValue();
            int[] position=doc.position(key);String line=position==null?"라인 미확인":"라인 "+position[0];
            if(value instanceof Map){
                if(endpointKey(key)||ruleForKey(key)!=null||settings.securityRules.values().stream().anyMatch(rule->rule.kind.equals("config")&&rule.key.equals(key))) {
                    declarations.add(new Declaration(file,key,value,line));
                }
                if(!visit(file,doc,value,key,declarations,depth+1))complete=false;
            }else declarations.add(new Declaration(file,key,value,line));
        }
        return complete;
    }
    private RuleSiteFact evaluate(Target target,List<SemanticEntry> entries){
        Declaration d=target.declaration;
        boolean enabled=settings.enabled(target.rule);
        boolean resolved=d.raw!=null&&!d.dynamic,risk=false;
        if (target.custom == null && target.rule.equals("CONFIG_ACTUATOR")) {
            // 확정된 와일드카드와 나머지 목록의 미확정 근거를 모두 보존한다.
            if (d.form == Form.LIST) {
                risk = d.actuatorWildcard;
                resolved = d.actuatorListResolved;
            } else if (d.raw != null) {
                risk = Arrays.asList(d.raw.trim().split("\\s*,\\s*")).contains("*");
            }
        }
        if(resolved){
            String value = d.raw == null ? null : d.raw.trim().toLowerCase(Locale.ROOT);
            if(target.custom!=null){risk=target.custom.value.equals(d.raw);}
            else if(target.rule.equals("CONFIG_DEBUG")){
                if(DEBUG.contains(d.key)){resolved=value.equals("true")||value.equals("false");risk=value.equals("true");}
                else{resolved=Arrays.asList("always","never","on_param","on-param").contains(value);risk=value.equals("always");}
            }else if(target.rule.equals("SESSION_COOKIE")||target.rule.equals("CONFIG_TLS")){
                resolved=value.equals("true")||value.equals("false");
                risk=value.equals(target.rule.equals("SESSION_COOKIE")?"false":"true");
            }else if(target.rule.equals("SECRET_HARDCODE"))risk=!value.isEmpty();
        }
        RuleSiteFact site=new RuleSiteFact(target.rule,target.symbol(),target.ordinal(),target.evidence(),!enabled?RuleSiteFact.State.DISABLED:resolved?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
        if(!enabled||!risk)return site;
        SemanticEntry issue;
        if(target.custom!=null){
            issue=SecurityRules.customCandidate(target.custom,d.file.relativePath+" / "+d.line,target.rule,FindingScope.file(d.file.relativePath));
            issue.put("CONTEXT","사용자 설정 선언 조건 일치 / 실제 유효 설정 미확인");
        }else{
            FindingScope scope=FindingScope.file(d.file.relativePath);
            if(target.rule.equals("SESSION_COOKIE")){
                boolean httpOnly=d.key.endsWith(".http-only");
                issue=SecurityRules.candidateEntry(target.rule,target.evidence(),d.key,scope,httpOnly?"CWE-1004":"CWE-614",
                        httpOnly?"세션 쿠키 HttpOnly 비활성화 선언 후보":"세션 쿠키 Secure 비활성화 선언 후보");
            }else issue=SecurityRules.candidateEntry(target.rule,target.evidence(),d.key,scope);
            issue.put("CONTEXT","파일 설정 선언 / 활성 프로필·환경변수·외부 설정 우선순위 미확인");
            issue.put("DIAGNOSTICS","설정 값 원문 미출력; 실행 환경에서 실제 유효 설정 검토 필요");
        }
        for(SemanticEntry existing:entries)if(existing.finding!=null&&issue.finding.id.equals(existing.finding.id)){existing.ruleSites.merge(site.id,site,RuleSiteFact::merge);return site;}
        issue.ruleSites.put(site.id,site);entries.add(issue);
        return site;
    }
    /** NOFOLLOW_LINKS와 실제 읽기량 제한을 함께 사용한다. */
    private String read(SourceFile file) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (InputStream in = file.open()) {
            byte[] buffer = new byte[8192]; int n;
            while ((n = in.read(buffer)) != -1) { if (bytes.size() + n > settings.maxFileBytes) throw new IOException("size"); bytes.write(buffer, 0, n); }
        }
        String text = settings.decode(bytes.toByteArray(),file.relativePath);
        return text.startsWith("\uFEFF") ? text.substring(1) : text;
    }
    /** 파싱 실패는 음성 결과가 아닌 부분 분석 진단이다. */
    private static void note(List<Diagnostic> diagnostics, SourceFile f, String reason) {
        diagnostics.add(new Diagnostic("CONFIG_RISK_PARTIAL", f.relativePath, Confidence.PARTIAL, reason, "유효 설정을 직접 확인하세요."));
    }

    public List<Row> analyze(Inventory inventory,List<Diagnostic> diagnostics){return new SemanticGraph(analyzeSemantic(inventory,diagnostics)).project();}
}
