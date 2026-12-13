package io.javaapplicationanalyzer.config;

import io.javaapplicationanalyzer.analysis.SecurityRules;
import io.javaapplicationanalyzer.report.OutputPlan;
import java.io.*;
import java.nio.charset.*;
import java.nio.file.*;
import java.time.LocalDate;
import java.util.*;

/** 계층형 설정과 선언형 정책의 유효성 검사. 임의 코드 실행과 알 수 없는 설정을 거부한다. */
public final class Settings {
    public final Charset encoding;
    public final boolean autoEncoding;
    private final Map<String,String> encodingDecisions=new TreeMap<>();
    public final boolean includeTests;
    public final int maxFileBytes,maxDepth,maxCallDepth,maxPathsPerEntry;
    public final List<String> exclude,sources;
    private final Set<Path> configurationFiles;
    private final Map<String,String> valueSources;
    public final Map<String,String> dictionary,severity;
    public final Set<String> disabled,locked;
    public final List<ExceptionRule> exceptions;
    public final List<PrivacyRule> privacyRules;
    public final List<TransformRule> transforms;
    public final Map<String,SecurityRule> securityRules;
    public final String baseUrl,profile,failOn,reportLanguage;
    public final OutputPlan output;
    /** 검증된 기본값을 분석기 직접 호출에도 사용한다. */
    public static Settings defaults(){return new Settings(new LinkedHashMap<>(),Collections.emptyList(),Collections.emptyMap());}
    private Settings(Map<String,Object> raw,List<String> sources,Map<String,String> cli){
        this(raw,sources,cli,Collections.emptySet(),Collections.emptyMap());
    }
    private Settings(Map<String,Object> raw,List<String> sources,Map<String,String> cli,Set<Path> configurationFiles,Map<String,String> origins){
        this.configurationFiles=configurationFiles.isEmpty()?Collections.emptySet():Collections.unmodifiableSet(new HashSet<>(configurationFiles));
        Map<String,String> sourceByKey=new LinkedHashMap<>(origins);
        if(cli.containsKey("--encoding"))sourceByKey.put("analysis.encoding","CLI");
        if(cli.containsKey("--format"))sourceByKey.put("report.formats","CLI");
        if(cli.containsKey("--report"))sourceByKey.put("report.reports","CLI");
        if(cli.containsKey("--base-url"))sourceByKey.put("api.baseUrl","CLI");
        if(cli.containsKey("--profile"))sourceByKey.put("api.profile","CLI");
        if(cli.containsKey("--fail-on"))sourceByKey.put("security.failOn","CLI");
        valueSources=Collections.unmodifiableMap(sourceByKey);
        keys(raw,"schemaVersion","analysis","report","api","dictionary","privacy","security");if(raw.containsKey("schemaVersion")&&!Long.valueOf(1).equals(raw.get("schemaVersion")))throw invalid();
        Map<String,Object> a=section(raw,"analysis"),r=section(raw,"report"),api=section(raw,"api"),sec=section(raw,"security"),privacy=section(raw,"privacy");keys(a,"encoding","includeTests","exclude","maxFileBytes","maxDepth","maxCallDepth","maxPathsPerEntry");keys(r,"language","formats","reports");keys(api,"baseUrl","profile");keys(sec,"disabledRules","severityOverrides","lockedRules","exceptions","rules");keys(privacy,"rules","transforms");
        String enc=cli.getOrDefault("--encoding",string(a,"encoding","UTF-8"));if(!Arrays.asList("UTF-8","MS949","EUC-KR","AUTO").contains(enc.toUpperCase(Locale.ROOT)))throw invalid();autoEncoding=enc.equalsIgnoreCase("AUTO");encoding=Charset.forName(autoEncoding?"UTF-8":enc);
        includeTests=bool(a,"includeTests",false);maxFileBytes=integer(a,"maxFileBytes",10485760,1,10485760);maxDepth=integer(a,"maxDepth",128,1,128);maxCallDepth=integer(a,"maxCallDepth",32,1,64);maxPathsPerEntry=integer(a,"maxPathsPerEntry",1000,1,1000);
        exclude=Collections.unmodifiableList(strings(a,"exclude"));for(String glob:exclude)new RelativeGlob(glob);
        reportLanguage=string(r,"language","ko");if(!Arrays.asList("ko","en").contains(reportLanguage))throw invalid();
        // 사용자 정책은 정확한 선언 조건만 허용한다. 코드·정규식·와일드카드는 실행하지 않는다.
        List<PrivacyRule> pr=new ArrayList<>();List<TransformRule> tr=new ArrayList<>();Set<String> policyIds=new HashSet<>(),conditions=new HashSet<>();
        for(Object item:list(privacy,"rules")){PrivacyRule x=new PrivacyRule(map(item));if(!policyIds.add(x.id)||!conditions.add(x.field+"|"+x.type+"|"+x.context+"|"+x.kind))throw invalid();pr.add(x);}
        conditions.clear();for(Object item:list(privacy,"transforms")){TransformRule x=new TransformRule(map(item));if(!policyIds.add(x.id)||!conditions.add(x.owner+"|"+x.method+"|"+x.inputType+"|"+x.invocation))throw invalid();tr.add(x);}
        if(pr.size()>1000||tr.size()>1000)throw invalid();privacyRules=Collections.unmodifiableList(pr);transforms=Collections.unmodifiableList(tr);
        output=new OutputPlan(cli.getOrDefault("--format",joined(r,"formats","xlsx,json,postman,openapi")),cli.getOrDefault("--report",joined(r,"reports","all")));
        baseUrl=cli.getOrDefault("--base-url",string(api,"baseUrl",""));profile=cli.getOrDefault("--profile",string(api,"profile",""));if(!validProfile(profile))throw invalid();failOn=cli.getOrDefault("--fail-on","").toUpperCase(Locale.ROOT);if(!Arrays.asList("","CRITICAL","HIGH","MEDIUM","LOW").contains(failOn))throw invalid();
        dictionary=Collections.unmodifiableMap(stringMap(section(raw,"dictionary")));for(Map.Entry<String,String> e:dictionary.entrySet())if(!e.getKey().matches("[A-Za-z0-9_]{1,64}")||!e.getValue().matches("[가-힣A-Za-z0-9 ()·_-]{1,60}"))throw invalid();
        Map<String,SecurityRule> custom=new LinkedHashMap<>();
        for(Object item:list(sec,"rules")){SecurityRule rule=new SecurityRule(map(item));if(!policyIds.add(rule.id)||custom.put(rule.id,rule)!=null||SecurityRules.exists(rule.id))throw invalid();}
        if(custom.size()>256)throw invalid();securityRules=Collections.unmodifiableMap(custom);
        disabled=Collections.unmodifiableSet(new LinkedHashSet<>(strings(sec,"disabledRules")));locked=Collections.unmodifiableSet(new LinkedHashSet<>(strings(sec,"lockedRules")));severity=Collections.unmodifiableMap(stringMap(section(sec,"severityOverrides")));for(String id:disabled)rule(id);for(String id:locked)rule(id);for(Map.Entry<String,String> e:severity.entrySet()){rule(e.getKey());if(rank(e.getValue())<1)throw invalid();}if(!Collections.disjoint(disabled,locked))throw lockConflict();for(String id:locked)if(severity.containsKey(id)&&rank(severity.get(id))<rank(defaultSeverity(id)))throw lockConflict();
        List<ExceptionRule> xs=new ArrayList<>();Set<String> ids=new HashSet<>();for(Object v:list(sec,"exceptions")){ExceptionRule e=new ExceptionRule(map(v));rule(e.rule);if(!ids.add(e.id))throw invalid();if(locked.contains(e.rule))throw lockConflict();xs.add(e);}exceptions=Collections.unmodifiableList(xs);this.sources=Collections.unmodifiableList(new ArrayList<>(sources));
    }
    /** 루트 및 명시 설정만 읽는다. 하위 계층은 잠긴 규칙을 해제할 수 없다. */
    public static Settings load(Path root,Map<String,String> cli)throws IOException{Map<String,Object> merged=new LinkedHashMap<>();List<String> sources=new ArrayList<>();Path global=cli.containsKey("--global-config")?Paths.get(cli.get("--global-config")):Paths.get(System.getProperty("user.home","."),".jaa","config.yml");List<Path> files=Arrays.asList(global,root.resolve("jaa.yml"),cli.containsKey("--config")?Paths.get(cli.get("--config")):null);String[] labels={"GLOBAL","ROOT","EXPLICIT"};
        Set<Path> loadedFiles=new HashSet<>();
        Map<String,String> valueSources=new LinkedHashMap<>();
        for(int i=0;i<files.size();i++){
            Path p=files.get(i);if(p==null)continue;boolean explicit=(i==0&&cli.containsKey("--global-config"))||i==2;
            if(!Files.exists(p,LinkOption.NOFOLLOW_LINKS)&&!explicit)continue;
            Map<String,Object> next=map(Yaml.parse(read(p)).root()),prevSec=section(merged,"security"),nextSec=section(next,"security");
            collectSources(next,"",labels[i],valueSources);
            Set<String> locks=new LinkedHashSet<>(strings(prevSec,"lockedRules"));
            Settings previous=new Settings(merged,sources,Collections.emptyMap());
            for(String id:locks){
                if(strings(nextSec,"disabledRules").contains(id))throw lockConflict();
                String newLevel=stringMap(section(nextSec,"severityOverrides")).get(id);
                if(newLevel!=null&&rank(newLevel)<rank(previous.severity(id)))throw lockConflict();
                for(Object v:list(nextSec,"exceptions"))if(id.equals(map(v).get("rule")))throw lockConflict();
                // 잠긴 사용자 규칙의 조건/가이드 교체 또는 삭제도 잠금 위반이다.
                if(previous.securityRules.containsKey(id)&&nextSec.containsKey("rules")){
                    SecurityRule old=previous.securityRules.get(id);boolean same=false;
                    for(Object v:list(nextSec,"rules")){SecurityRule candidate=new SecurityRule(map(v));if(candidate.id.equals(id)&&candidate.fingerprint().equals(old.fingerprint()))same=true;}
                    if(!same)throw lockConflict();
                }
            }
            if(next.containsKey("security")){locks.addAll(strings(nextSec,"lockedRules"));nextSec.put("lockedRules",new ArrayList<>(locks));}
            merge(merged,next);sources.add(labels[i]);new Settings(merged,sources,Collections.emptyMap());
            loadedFiles.add(p.toAbsolutePath().normalize());
        }
        return new Settings(merged,sources,cli,loadedFiles,valueSources);
    }
    private static void collectSources(Map<String,Object> overlay,String prefix,String source,Map<String,String> values){
        for(Map.Entry<String,Object> entry:overlay.entrySet()){
            String key=prefix+entry.getKey();
            values.put(key,source);
            if(entry.getValue() instanceof Map)collectSources(map(entry.getValue()),key+".",source,values);
            if(key.equals("security.exceptions"))for(Object item:list(overlay,"exceptions"))
                values.put(key+"."+string(map(item),"id",""),source);
            if(key.equals("security.lockedRules"))for(String id:strings(overlay,"lockedRules"))values.putIfAbsent(key+"."+id,source);
        }
    }
    /** 실제로 읽은 JAA 제어 파일을 대상 애플리케이션의 구성과 구분한다. */
    public boolean isConfigurationFile(Path file){
        return !configurationFiles.isEmpty()&&configurationFiles.contains(file.toAbsolutePath().normalize());
    }
    /** 설정 파일은 크기와 모든 경로 요소의 링크를 검사한 후 제한적으로 읽는다. */
    private static byte[] read(Path p)throws IOException{
        Path absolute=p.toAbsolutePath().normalize();
        java.nio.file.attribute.BasicFileAttributes attrs=Files.readAttributes(absolute,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!attrs.isRegularFile()||attrs.size()>Yaml.MAX_BYTES)throw invalid();
        io.javaapplicationanalyzer.model.SourceFile source=new io.javaapplicationanalyzer.model.SourceFile(absolute,"CONFIG","CONFIG",attrs.size(),attrs);
        try(InputStream in=source.open();ByteArrayOutputStream out=new ByteArrayOutputStream()){
            byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1){if(out.size()+n>Yaml.MAX_BYTES)throw invalid();out.write(b,0,n);}return out.toByteArray();
        }
    }
    /** 스칼라/리스트 교체, 맵 키별 합성, 예외 ID별 교체. */
    @SuppressWarnings("unchecked") private static void merge(Map<String,Object> base,Map<String,Object> overlay){for(Map.Entry<String,Object> e:overlay.entrySet()){Object old=base.get(e.getKey()),v=e.getValue();if(old instanceof Map&&v instanceof Map){Map<String,Object> copy=new LinkedHashMap<>((Map<String,Object>)old);merge(copy,(Map<String,Object>)v);base.put(e.getKey(),copy);}else if(e.getKey().equals("exceptions")&&old instanceof List&&v instanceof List){Map<String,Object> ids=new LinkedHashMap<>();Set<String> local=new HashSet<>();for(Object item:(List<?>)old)ids.put(string(map(item),"id",""),item);for(Object item:(List<?>)v){String id=string(map(item),"id","");if(!local.add(id))throw invalid();ids.put(id,item);}base.put(e.getKey(),new ArrayList<>(ids.values()));}else base.put(e.getKey(),v);}}
    /** 규칙 적용 전 사용 여부를 판단한다. */
    public boolean enabled(String id){return !disabled.contains(id);}
    /** 위험도 재정의는 검증된 카탈로그에만 적용된다. */
    public String severity(String id){return severity.getOrDefault(id,defaultSeverity(id));}
    public String defaultSeverity(String id){SecurityRule custom=securityRules.get(id);return custom==null?SecurityRules.severity(id):custom.severity;}
    /** 민감값 없는 설정 요약. 절대 경로, 서버 주소 및 사유 원문을 출력하지 않는다. */
    public String summary(){return "설정 출처 "+sources+" / encoding="+(autoEncoding?"AUTO":encoding.name())+" / includeTests="+includeTests+" / exclude="+exclude.size()+" / profile="+(profile.isEmpty()?"미설정":"지정됨")+" / 비활성="+disabled+" / 잠금="+locked+" / 예외="+exceptions.size()+(securityRules.isEmpty()?"":" / 사용자 보안 규칙="+securityRules.size())+(privacyRules.isEmpty()&&transforms.isEmpty()?"":" / 사용자 분류="+privacyRules.size()+" / 사용자 보호 모델="+transforms.size());}
    /** 실행에 적용한 공개 설정과 선택 계층. 주소·사용자 조건·예외 사유 원문은 내보내지 않는다. */
    public Map<String,Object> effectivePublicSettings(){
        Map<String,Object> result=new LinkedHashMap<>();
        effective(result,"analysis.encoding",autoEncoding?"AUTO":encoding.name());
        effective(result,"analysis.includeTests",includeTests);
        effective(result,"analysis.exclude",Collections.singletonMap("count",exclude.size()));
        effective(result,"analysis.maxFileBytes",maxFileBytes);
        effective(result,"analysis.maxDepth",maxDepth);
        effective(result,"analysis.maxCallDepth",maxCallDepth);
        effective(result,"analysis.maxPathsPerEntry",maxPathsPerEntry);
        effective(result,"report.language",reportLanguage);
        effective(result,"report.formats",new TreeSet<>(output.formats));
        effective(result,"report.reports",new TreeSet<>(output.reports));
        effective(result,"api.baseUrl",baseUrl.isEmpty()?"UNSET":"REDACTED");
        effective(result,"api.profile",profile.isEmpty()?"UNSET":"REDACTED");
        effective(result,"dictionary",Collections.singletonMap("count",dictionary.size()));
        effective(result,"privacy.rules",Collections.singletonMap("count",privacyRules.size()));
        effective(result,"privacy.transforms",Collections.singletonMap("count",transforms.size()));
        effective(result,"security.failOn",failOn);
        effective(result,"security.disabledRules",new TreeSet<>(disabled));
        effective(result,"security.rules",new TreeSet<>(securityRules.keySet()));
        effective(result,"security.lockedRules",new TreeSet<>(locked));
        for(String id:new TreeSet<>(locked))effective(result,"security.lockedRules."+id,true);
        for(Map.Entry<String,String> override:new TreeMap<>(severity).entrySet())
            effective(result,"security.severityOverrides."+override.getKey(),override.getValue());
        for(ExceptionRule exception:exceptions){
            Map<String,Object> policy=new LinkedHashMap<>();
            policy.put("rule",exception.rule);
            policy.put("type",exception.type);
            if(exception.expires!=null)policy.put("expiresAt",exception.expires.toString());
            effective(result,"security.exceptions."+exception.id,policy);
        }
        return Collections.unmodifiableMap(result);
    }
    private void effective(Map<String,Object> result,String key,Object value){
        Map<String,Object> entry=new LinkedHashMap<>();
        entry.put("value",value);
        entry.put("source",valueSources.getOrDefault(key,"DEFAULT"));
        result.put(key,entry);
    }
    /** 유효 설정의 결정적 식별자. 원본 비밀·경로·예외 사유는 출력하지 않는다. */
    public String fingerprint(){
        List<String> parts=new ArrayList<>();Collections.addAll(parts,"config-v1",autoEncoding?"AUTO":encoding.name(),Boolean.toString(includeTests),Integer.toString(maxFileBytes),Integer.toString(maxDepth),Integer.toString(maxCallDepth),Integer.toString(maxPathsPerEntry),baseUrl,profile,failOn);
        if(!reportLanguage.equals("ko"))parts.add("report-language="+reportLanguage);
        parts.add(io.javaapplicationanalyzer.model.StableId.of("LIST",exclude.toArray(new String[0])));
        parts.add(io.javaapplicationanalyzer.model.StableId.of("LIST",new TreeSet<>(output.formats).toArray(new String[0])));parts.add(io.javaapplicationanalyzer.model.StableId.of("LIST",new TreeSet<>(output.reports).toArray(new String[0])));
        for(Map<String,String> map:Arrays.asList(dictionary,severity)){List<String> items=new ArrayList<>();for(Map.Entry<String,String> e:new TreeMap<>(map).entrySet()){items.add(e.getKey());items.add(e.getValue());}parts.add(io.javaapplicationanalyzer.model.StableId.of("MAP",items.toArray(new String[0])));}
        for(Set<String> values:Arrays.asList(disabled,locked))parts.add(io.javaapplicationanalyzer.model.StableId.of("SET",new TreeSet<>(values).toArray(new String[0])));
        for(PrivacyRule r:privacyRules)parts.add(io.javaapplicationanalyzer.model.StableId.of("PRIVACY",r.id,r.field,r.type,r.context,r.kind));
        for(TransformRule r:transforms)parts.add(io.javaapplicationanalyzer.model.StableId.of("TRANSFORM",r.id,r.owner,r.method,r.inputType,r.returnType,r.state,r.invocation));
        for(SecurityRule r:securityRules.values())parts.add(r.fingerprint());
        for(ExceptionRule r:exceptions)parts.add(io.javaapplicationanalyzer.model.StableId.of("EXCEPTION",r.id,r.rule,r.method,r.path,r.apiId,r.file,r.className,r.methodSignature,r.findingId,r.sqlId,r.type,r.reason,r.reference,r.registeredBy,r.approvedBy,String.valueOf(r.expires)));
        return io.javaapplicationanalyzer.model.StableId.of("SETTINGS",parts.toArray(new String[0])).substring(9);
    }
    /** 손실 없이 본문을 해석한다. AUTO는 UTF-8 우선, 이후 EUC-KR/MS949의 실제 디코딩 결과를 비교한다.
     *  두 레거시 해석이 다르면 임의로 선택하지 않는다. UTF-8 BOM이 있으면 레거시 재시도를 금지한다.
     */
    public String decode(byte[] bytes,String relativePath)throws IOException {
        if(!autoEncoding)return stripBom(strictDecode(encoding,bytes));
        boolean bom=bytes.length>=3&&(bytes[0]&255)==239&&(bytes[1]&255)==187&&(bytes[2]&255)==191;
        try {String text=stripBom(strictDecode(StandardCharsets.UTF_8,bytes));encodingDecisions.put(relativePath,bom?"UTF-8 BOM":"UTF-8 유효 (우선 후보)");return text;}
        catch(CharacterCodingException ex){if(bom){encodingDecisions.put(relativePath,"UTF-8 BOM 이후 손상");throw ex;}}
        String euc=tryDecode(Charset.forName("EUC-KR"),bytes),ms=tryDecode(Charset.forName("MS949"),bytes);
        if(euc!=null&&ms!=null&&!euc.equals(ms)){encodingDecisions.put(relativePath,"EUC-KR/MS949 해석 충돌");throw new IOException("ambiguous encoding");}
        if(euc==null&&ms==null){encodingDecisions.put(relativePath,"지원 문자셋으로 무손실 해석 불가");throw new IOException("invalid encoding");}
        encodingDecisions.put(relativePath,euc!=null&&ms!=null?"EUC-KR/MS949 동일 해석 후보":euc!=null?"EUC-KR 유효 후보":"MS949 유효 후보");
        return stripBom(euc!=null?euc:ms);
    }
    private static String strictDecode(Charset charset,byte[] bytes)throws CharacterCodingException{return charset.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(bytes)).toString();}
    private static String tryDecode(Charset charset,byte[] bytes){try{return strictDecode(charset,bytes);}catch(CharacterCodingException ex){return null;}}
    private static String stripBom(String text){return text.startsWith("\uFEFF")?text.substring(1):text;}
    /** 원문이 아닌 파일별 후보 선택 근거의 불변 스냅샷을 제공한다. */
    public Map<String,String> encodingDecisions(){return Collections.unmodifiableMap(new TreeMap<>(encodingDecisions));}
    /** 설정 템플릿은 새 파일에만 기록한다. */
    public static void template(Path target)throws IOException{String text="# JAA 로컬 설정 (UTF-8). 분석 원본과 비밀정보를 넣지 마세요.\nschemaVersion: 1\nanalysis:\n  encoding: UTF-8\n  includeTests: false\n  exclude: []\n  maxFileBytes: 10485760\n  maxDepth: 128\n  maxCallDepth: 32\n  maxPathsPerEntry: 1000\nreport:\n  language: ko\n  formats: [xlsx, json, postman, openapi]\n  reports: [all]\napi:\n  baseUrl: ''\n  profile: ''\ndictionary: {}\nprivacy:\n  rules: []\n  transforms: []\nsecurity:\n  rules: []\n  disabledRules: []\n  severityOverrides: {}\n  lockedRules: []\n  exceptions: []\n";Files.write(target,text.getBytes(StandardCharsets.UTF_8),StandardOpenOption.CREATE_NEW);}
    /** 예외는 좁은 대상의 AND 조건이며 날짜는 UTC 기준으로 평가한다. */
    public static final class ExceptionRule {
        public final String id,rule,method,path,apiId,file,className,methodSignature,findingId,sqlId,type,reason,reference,registeredBy,approvedBy;
        public final LocalDate expires;

        /** 대상 조건을 메타데이터와 구분하고, 모호하거나 광범위한 선택자는 설정 단계에서 거부한다. */
        ExceptionRule(Map<String,Object> m){
            keys(m,"id","rule","method","path","apiId","file","className","methodSignature","findingId","sqlId","reason","type","reference","expiresAt","registeredBy","approvedBy");
            id=string(m,"id","");rule=string(m,"rule","");
            method=string(m,"method","");path=string(m,"path","");apiId=string(m,"apiId","");file=string(m,"file","");
            className=string(m,"className","");methodSignature=string(m,"methodSignature","");findingId=string(m,"findingId","");sqlId=string(m,"sqlId","");
            reason=string(m,"reason","");type=string(m,"type","");reference=string(m,"reference","");registeredBy=string(m,"registeredBy","");approvedBy=string(m,"approvedBy","");
            if(!id.matches("[A-Za-z0-9_-]{1,80}")||reason.trim().isEmpty()||!Arrays.asList("false-positive","accepted-risk","intended-behavior").contains(type))throw invalid();
            validateTarget();
            String date=string(m,"expiresAt","");try{expires=date.isEmpty()?null:LocalDate.parse(date);}catch(RuntimeException ex){throw invalid();}
        }
        /** 정책을 적용할 때 해석/정규화하지 않도록 정확한 대상 형식만 허용한다. */
        private void validateTarget(){
            if(method.isEmpty()!=path.isEmpty()||!method.isEmpty()&&!Arrays.asList("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TRACE","ANY").contains(method))throw invalid();
            if(!path.isEmpty()&&(!path.startsWith("/")||path.contains("*")||hasControl(path)))throw invalid();
            if(!file.isEmpty()&&(file.contains("*")||file.contains("?")||file.contains("..")||file.startsWith("/")||file.contains("\\")||file.matches("^[A-Za-z]:.*")||hasControl(file)))throw invalid();
            if(!apiId.isEmpty()&&!apiId.matches("API-[0-9a-f]{64}")||!findingId.isEmpty()&&!findingId.matches("SEC-[0-9a-f]{64}")||!sqlId.isEmpty()&&!sqlId.matches("SQL-[0-9a-f]{64}"))throw invalid();
            if(!className.isEmpty()&&(hasControl(className)||!className.matches("[\\p{javaJavaIdentifierStart}][\\p{javaJavaIdentifierPart}]*(?:\\.[\\p{javaJavaIdentifierStart}][\\p{javaJavaIdentifierPart}]*)*")))throw invalid();
            if(!methodSignature.isEmpty()&&(className.isEmpty()||methodSignature.length()>1024||hasControl(methodSignature)||methodSignature.contains("*")||!methodSignature.matches("(?:<init>|[\\p{javaJavaIdentifierStart}][\\p{javaJavaIdentifierPart}]*)\\([^()]*\\)")))throw invalid();
            if(method.isEmpty()&&apiId.isEmpty()&&file.isEmpty()&&className.isEmpty()&&findingId.isEmpty()&&sqlId.isEmpty())throw invalid();
        }
        private static boolean hasControl(String value){return value.chars().anyMatch(Character::isISOControl);}
        /** 날짜 당일 종료까지 예외를 적용한다. */
        public boolean expired(LocalDate today){return expires!=null&&today.isAfter(expires);}
    }
    /** 기업별 정확한 필드명·스칼라 타입·선택 클래스 문맥에 대한 추가 분류 정책. 법적 판단을 대신하지 않는다. */
    public static final class PrivacyRule {
        public final String id,field,type,context,kind;
        private PrivacyRule(Map<String,Object> m){
            keys(m,"id","field","type","context","kind");id=policyId(m);String name=string(m,"field","");
            if(!name.matches("[\\p{L}\\p{N}_]{1,100}"))throw invalid();field=normalizeField(name);if(field.isEmpty())throw invalid();
            type=scalarType(string(m,"type",""));context=string(m,"context","");kind=string(m,"kind","");
            if(!context.matches("[\\p{L}\\p{N}_$]{0,100}")||!Arrays.asList("PI","CREDIT","SENSITIVE","UNIQUE","AUTH").contains(kind))throw invalid();
        }
        /** NFKC 및 정확한 이름 비교. 부분 문자열을 보호정보로 판정하지 않는다. */
        public boolean matches(String path,String source,String declared,String owner){
            String leaf=path.substring(path.lastIndexOf('.')+1).replace("[]","");
            return type.equals(canonicalType(declared))&&(field.equals(normalizeField(leaf))||field.equals(normalizeField(source)))&&(context.isEmpty()||Arrays.asList(owner.split(" ")).contains(context));
        }
    }
    /** 사용자 선언 보호 모델. 실제 암호화 품질이나 실행 효과를 확인한 결과가 아니다. */
    public static final class TransformRule {
        public final String id,owner,method,inputType,returnType,state,invocation;
        private TransformRule(Map<String,Object> m){
            keys(m,"id","owner","method","inputType","returnType","state","invocation");id=policyId(m);owner=string(m,"owner","");method=string(m,"method","");
            inputType=scalarType(string(m,"inputType",""));returnType=scalarType(string(m,"returnType",""));state=string(m,"state","");invocation=string(m,"invocation","instance");
            if(!owner.matches("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)+")||owner.length()>200||!method.matches("[A-Za-z_$][A-Za-z0-9_$]{0,100}")||!Arrays.asList("ENCRYPTED","DECRYPTED","MASKED","HASHED","TOKENIZED","ENCODED").contains(state)||!Arrays.asList("instance","static").contains(invocation))throw invalid();
        }
        /** 수신 타입, 메서드, 인자 타입, 정적/인스턴스 호출 방식을 모두 대조한다. */
        public boolean matches(String owner,String method,String input,String invocation){return this.owner.equals(owner)&&this.method.equals(method)&&inputType.equals(canonicalType(input))&&this.invocation.equals(invocation);}
    }
    /** 사용자 정의 선언형 위험 후보. Java/정규식/스크립트는 실행하지 않는다. */
    public static final class SecurityRule {
        public final String id,kind,owner,method,invocation,field,type,key,value,severity,reason,impact,fix,alternative,example,check;
        public final int arity;
        private SecurityRule(Map<String,Object> m){
            keys(m,"id","kind","owner","method","invocation","arity","field","type","key","value","severity","reason","impact","fix","alternative","example","check");
            id=string(m,"id","");kind=string(m,"kind","");owner=string(m,"owner","");method=string(m,"method","");invocation=string(m,"invocation","");field=string(m,"field","");type=string(m,"type","");key=string(m,"key","");value=string(m,"value","");
            arity=integer(m,"arity",-1,0,64);severity=string(m,"severity","");
            reason=guidance(m,"reason");impact=guidance(m,"impact");fix=guidance(m,"fix");alternative=guidance(m,"alternative");example=guidance(m,"example");check=guidance(m,"check");
            if(!id.matches("USER_[A-Z][A-Z0-9_]{0,55}")||rank(severity)<1)throw invalid();
            if(kind.equals("method")){
                if(!fq(owner)||!identifier(method)||!Arrays.asList("STATIC","INSTANCE").contains(invocation)||arity<0||m.containsKey("field")||m.containsKey("type")||m.containsKey("key")||m.containsKey("value"))throw invalid();
            }else if(kind.equals("field")){
                if(!fq(owner)||!identifier(field)||!(fq(type)||type.matches("boolean|byte|short|int|long|float|double|char"))||m.containsKey("method")||m.containsKey("arity")||m.containsKey("invocation")||m.containsKey("key")||m.containsKey("value"))throw invalid();
            }else if(kind.equals("config")){
                if(!key.matches("[A-Za-z0-9_.-]{1,160}")||!m.containsKey("value")||value.length()>200||value.chars().anyMatch(Character::isISOControl)||m.containsKey("owner")||m.containsKey("method")||m.containsKey("arity")||m.containsKey("invocation")||m.containsKey("field")||m.containsKey("type"))throw invalid();
            }else throw invalid();
        }
        private static boolean identifier(String text){return text.matches("[A-Za-z_$][A-Za-z0-9_$]{0,99}");}
        private static boolean fq(String text){return text.length()<=200&&text.matches("[A-Za-z_$][A-Za-z0-9_$]*(?:[.][A-Za-z_$][A-Za-z0-9_$]*)+");}
        private static String guidance(Map<String,Object> m,String key){String v=string(m,key,"");if(v.trim().isEmpty()||v.length()>200||v.chars().anyMatch(Character::isISOControl))throw invalid();return v;}
        String fingerprint(){return io.javaapplicationanalyzer.model.StableId.of("USER_RULE",id,kind,owner,method,invocation,Integer.toString(arity),field,type,key,value,severity,reason,impact,fix,alternative,example,check);}
    }
    private static String policyId(Map<String,Object> m){String id=string(m,"id","");if(!id.matches("[A-Za-z0-9_-]{1,80}"))throw invalid();return id;}
    private static String normalizeField(String s){return java.text.Normalizer.normalize(s,java.text.Normalizer.Form.NFKC).toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]","");}
    /** 표준 스칼라의 표기 차이만 정규화한다. 임의 사용자 타입을 단순 이름으로 합치지 않는다. */
    public static String canonicalType(String s){return s.replaceFirst("^java\\.lang\\.","").replaceFirst("^java\\.math\\.","");}
    private static String scalarType(String s){String type=canonicalType(s);if(!type.matches("String|CharSequence|char|Character|boolean|Boolean|byte|Byte|short|Short|int|Integer|long|Long|float|Float|double|Double|BigDecimal|BigInteger|byte\\[\\]|char\\[\\]|java\\.time\\.LocalDate|java\\.time\\.LocalDateTime|java\\.util\\.Date|java\\.sql\\.Date"))throw invalid();return type;}
    private static int rank(String s){return Arrays.asList("INFO","LOW","MEDIUM","HIGH","CRITICAL").indexOf(s);}
    private void rule(String id){if(!SecurityRules.exists(id)&&!securityRules.containsKey(id))throw invalid();}
    private static String joined(Map<String,Object> m,String k,String fallback){return m.containsKey(k)?String.join(",",strings(m,k)):fallback;}
    private static int integer(Map<String,Object> m,String k,int fallback,int min,int max){if(!m.containsKey(k))return fallback;Object v=m.get(k);if(!(v instanceof Long)||(Long)v<min||(Long)v>max)throw invalid();return ((Long)v).intValue();}
    private static boolean bool(Map<String,Object> m,String k,boolean fallback){if(!m.containsKey(k))return fallback;Object v=m.get(k);if(!(v instanceof Boolean))throw invalid();return (Boolean)v;}
    private static String string(Map<String,Object> m,String k,String fallback){if(!m.containsKey(k))return fallback;Object v=m.get(k);if(!(v instanceof String))throw invalid();return (String)v;}
    private static Map<String,String> stringMap(Map<String,Object> m){Map<String,String> out=new LinkedHashMap<>();for(String k:m.keySet())out.put(k,string(m,k,""));return out;}
    private static List<String> strings(Map<String,Object> m,String k){List<String> out=new ArrayList<>();for(Object v:list(m,k)){if(!(v instanceof String))throw invalid();out.add((String)v);}return out;}
    private static List<?> list(Map<String,Object> m,String k){if(!m.containsKey(k))return Collections.emptyList();Object v=m.get(k);if(!(v instanceof List))throw invalid();return (List<?>)v;}
    private static Map<String,Object> section(Map<String,Object> m,String k){return m.containsKey(k)?map(m.get(k)):new LinkedHashMap<>();}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object v){if(!(v instanceof Map))throw invalid();return (Map<String,Object>)v;}
    private static void keys(Map<String,Object> m,String... allowed){Set<String> a=new HashSet<>(Arrays.asList(allowed));if(!a.containsAll(m.keySet()))throw invalid();}
    /** 조직 잠금 충돌은 일반 설정 문법 오류와 구분한다. 설정 원문이나 식별자는 공개하지 않는다. */
    public static final class PolicyLockError extends IllegalArgumentException {
        private static final long serialVersionUID=1L;
        private PolicyLockError(){super("JAA_POLICY_LOCK_CONFLICT");}
    }
    private static PolicyLockError lockConflict(){return new PolicyLockError();}
    /** 오류 메시지에 입력 원문을 포함하지 않는다. */
    /** 비어 있으면 프로필을 지정하지 않은 상태다. */
    public static boolean validProfile(String value){return value!=null&&value.matches("[A-Za-z0-9_.-]{0,80}");}
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("JAA_CONFIG_INVALID");}
}
