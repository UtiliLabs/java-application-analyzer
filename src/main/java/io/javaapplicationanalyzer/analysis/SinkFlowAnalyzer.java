package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.model.FindingScope;
import io.javaapplicationanalyzer.analysis.DataOrigin.HttpRequestFact;
import java.util.*;

/** Business evaluation of resolved sink events. No parser, syntax tree or heap
 * access: only origin facts and declaration/location identity supplied by the
 * common engine. An absent origin does not certify a safe sink. */
final class SinkFlowAnalyzer {
    private SinkFlowAnalyzer(){}
    interface Recorder { void record(DataOrigin origin,String destination,int depth); }
    static final class Site {
        final SemanticEntry entry;
        final String location,methodKey,nodeKind,condition;
        final int nodeOrdinal,callOrdinal,arity;
        final boolean reachable;
        final FindingScope scope;
        private final Recorder recorder;
        Site(SemanticEntry entry,String location,String methodKey,String nodeKind,int nodeOrdinal,int callOrdinal,int arity,FindingScope scope,String condition,boolean reachable,Recorder recorder){
            this.entry=entry;this.location=location;this.methodKey=methodKey;this.nodeKind=nodeKind;this.nodeOrdinal=nodeOrdinal;this.callOrdinal=callOrdinal;this.arity=arity;this.scope=scope;this.condition=condition;this.reachable=reachable;this.recorder=recorder;
        }
        String conditionSuffix(){return condition.isEmpty()?"":" / 조건 "+condition;}
        void record(DataOrigin origin,String destination,int depth){recorder.record(origin,destination,depth);}
    }
    /** Bounded argument evidence: a literal carries only its Java type, not
     * its value. A null origin without such proof is not a known constant. */
    static final class ArgumentEvidence {
        final DataOrigin origin;final String literalType;
        ArgumentEvidence(DataOrigin origin,String literalType){this.origin=origin;this.literalType=literalType;}
        String type(){return origin==null?literalType:origin.type;}
        boolean scalar(){return type()!=null&&(DataOrigin.scalarType(type())||type().equals("byte[]"))&&(origin==null||!origin.localObject());}
        boolean knownPrivacy(){return scalar()&&(origin==null||origin.privacy.stream().noneMatch(p->p.status.equals("U")));}
        boolean knownProtection(){return knownPrivacy()&&(origin==null||!origin.personal||origin.state!=DataOrigin.Protection.UNKNOWN&&!origin.hasPolicy());}
    }
    private static boolean at(List<ArgumentEvidence> args,int i,java.util.function.Predicate<ArgumentEvidence> predicate){return i>=0&&i<args.size()&&predicate.test(args.get(i));}
    private static boolean string(ArgumentEvidence e){return e.scalar()&&Arrays.asList("String","java.lang.String").contains(e.type());}
    /** Coverage is evaluated from the same typed call event as the business
     * rule, not inferred from the absence or presence of a finding. */
    static Map<String,Boolean> coverage(String owner,String method,List<ArgumentEvidence> args){
        Map<String,Boolean> result=new TreeMap<>();SinkCatalog.Kind kind=SinkCatalog.kind(owner,method);
        for(String rule:SinkCatalog.flowRules(owner,method)){
            boolean known=false;int arity=args.size();
            switch(rule){
                case "PRIVACY_LOG":known=arity>0&&args.stream().allMatch(ArgumentEvidence::knownPrivacy);break;
                case "COMMAND_INPUT":known=arity>0&&args.stream().allMatch(SinkFlowAnalyzer::string);break;
                case "SQL_INPUT":known=at(args,0,SinkFlowAnalyzer::string);break;
                case "SSRF_DESTINATION":known=SinkCatalog.urlArgument(owner,method)&&at(args,0,SinkFlowAnalyzer::string);break;
                case "PATH_INPUT":
                    known=at(args,0,a->a.type()!=null&&!((a.origin!=null)&&a.origin.localObject())&&SinkCatalog.pathArgument(kind,owner,method,0,a.type()));
                    if(Arrays.asList("copy","move").contains(method))known=known&&at(args,1,a->a.type()!=null&&SinkCatalog.pathArgument(kind,owner,method,1,a.type()));break;
                case "PRIVACY_FILE":known=at(args,1,a->a.knownProtection()&&SinkCatalog.fileContentArgument(owner,method,1,a.type()));break;
                case "PRIVACY_MESSAGE":case "PRIVACY_CACHE":
                    for(int i=0;i<arity;i++){
                        ArgumentEvidence a=args.get(i);if(!a.knownProtection())continue;
                        SinkCatalog.DataRole role=SinkCatalog.dataRole(owner,method,i,arity,a.type());
                        if(role==(rule.equals("PRIVACY_MESSAGE")?SinkCatalog.DataRole.MESSAGE_BODY:SinkCatalog.DataRole.CACHE_VALUE)){known=true;break;}
                    }break;
                case "PRIVACY_TRANSFER":
                    if(Arrays.asList("org.springframework.web.client.RestTemplate","org.springframework.web.client.RestOperations").contains(owner)&&Arrays.asList("postForObject","postForEntity","put","patchForObject").contains(method)&&arity>=(method.equals("put")?2:3))known=at(args,1,ArgumentEvidence::knownProtection);
                    break;
                default:throw new IllegalArgumentException("unregistered sink rule");
            }
            result.put(rule,known);
        }
        return result;
    }
    static Map<String,Boolean> httpCoverage(HttpRequestFact request){
        Map<String,Boolean> result=new TreeMap<>();
        result.put("SSRF_DESTINATION",!request.scheme.isEmpty()||request.url!=null&&string(new ArgumentEvidence(request.url,null)));
        // A missing body in a supported builder is distinct from an unknown body value.
        result.put("PRIVACY_TRANSFER",!request.hasBody||request.body!=null&&DataOrigin.scalarType(request.body.type)&&new ArgumentEvidence(request.body,null).knownProtection());
        return result;
    }
    static void argument(Settings settings,Site site,DataOrigin origin,SinkCatalog.Kind kind,int argument,String type,String method,int depth){
        if(origin.localObject()){site.entry.add("DIAGNOSTICS","복합 객체 목적지 필드 미해결 / "+site.location);return;}
        String rule=null,location=site.location;if(kind==SinkCatalog.Kind.HTTP&&argument==0&&SinkCatalog.urlArgument(type,method)&&origin.type.matches("String|java\\.lang\\.String"))rule="SSRF_DESTINATION";
        else if(SinkCatalog.sqlArgument(type,method,argument)&&origin.type.matches("String|java\\.lang\\.String"))rule="SQL_INPUT";
        else if(SinkCatalog.pathArgument(kind,type,method,argument,origin.type))rule="PATH_INPUT";
        else if(kind==SinkCatalog.Kind.COMMAND)rule="COMMAND_INPUT";
        if(rule!=null&&settings.enabled(rule)){SemanticEntry issue=SecurityRules.candidateEntry(rule,location,site.methodKey+":"+origin.path+":"+argument+":"+site.nodeKind+":"+site.nodeOrdinal,site.scope);issue.add("REASONS",issue.get("ENTRY_ID")+": 요청 원천 "+origin.path+" / "+type+"."+method+" / 인자 "+(argument+1)+" / "+location);SecurityRules.link(site.entry,issue);}
        if(Arrays.asList(SinkCatalog.Kind.FILE,SinkCatalog.Kind.MESSAGE,SinkCatalog.Kind.CACHE,SinkCatalog.Kind.MAIL).contains(kind)){
            int arity=site.arity;
            SinkCatalog.DataRole role=SinkCatalog.fileContentArgument(type,method,argument,origin.type)?SinkCatalog.DataRole.FILE_CONTENT:SinkCatalog.pathArgument(kind,type,method,argument,origin.type)?SinkCatalog.DataRole.FILE_PATH:SinkCatalog.dataRole(type,method,argument,arity,origin.type);
            site.record(origin,kind+" 호출 인자 / "+role.label+" #"+(argument+1),depth);
            site.entry.add("OTHER_SINKS",origin.path+" / "+origin.protection()+" → "+type+"."+method+" / "+role.label+" / 인자 "+(argument+1)+" / 실제 동작 미확인 / "+location+site.conditionSuffix());
            // 메시지 키·토픽과 캐시 키도 노출 위험이 있을 수 있으나 본문·값 규칙의 결과로 혼합하지 않는다.
            String privacyRule=role==SinkCatalog.DataRole.MESSAGE_BODY?"PRIVACY_MESSAGE":role==SinkCatalog.DataRole.CACHE_VALUE?"PRIVACY_CACHE":null;
            if(privacyRule!=null&&origin.personal&&origin.exposed()&&settings.enabled(privacyRule)){
                SemanticEntry issue=SecurityRules.candidateEntry(privacyRule,location,site.methodKey+":"+origin.path+":"+argument+":"+site.nodeOrdinal,site.scope);
                issue.add("REASONS",issue.get("ENTRY_ID")+": 요청 원천 "+origin.path+" / "+origin.protection()+" / "+role.label+" / "+location+site.conditionSuffix());
                SecurityRules.link(site.entry,issue);
            }
        }
        // 실제 파일 내용 인자는 경로/옵션 인자와 분리한다. 원본·인코딩만 위험 후보이며 실제 파일 저장은 미확인이다.
        if(SinkCatalog.fileContentArgument(type,method,argument,origin.type)&&origin.personal&&origin.plainOrEncoded()&&settings.enabled("PRIVACY_FILE")){
            SemanticEntry issue=SecurityRules.candidateEntry("PRIVACY_FILE",location,site.methodKey+":"+origin.path+":"+argument+":"+site.nodeOrdinal,site.scope);
            issue.add("REASONS",issue.get("ENTRY_ID")+": 요청 원천 "+origin.path+" / "+origin.protection()+" / 파일 내용 인자 / "+location+site.conditionSuffix());
            SecurityRules.link(site.entry,issue);
        }
        if(rule!=null)site.record(origin,type+"."+method+" 위험 인자 후보",depth);
    }
    static void http(Settings settings,Site site,String type,String response,HttpRequestFact request,int depth,boolean local){
        String loc=site.location,destination=httpDestination(type,request.verb,request.address);
        httpEvidence(site,destination,request.scheme,!response.isEmpty());
        if(local&&request.scheme.equals("HTTP")&&settings.enabled("HTTP_CLEAR"))SecurityRules.link(site.entry,SecurityRules.candidateEntry("HTTP_CLEAR",loc,site.methodKey+":request:"+site.callOrdinal,site.scope));
        DataOrigin url=request.url,body=request.body;
        if(url!=null&&url.type.matches("String|java[.]lang[.]String")){site.record(url,"HTTP 목적지 인자 후보",depth);site.entry.add("EXT_OUT",url.path+" / HTTP 목적지 인자 후보 / "+loc+site.conditionSuffix());if(settings.enabled("SSRF_DESTINATION"))SecurityRules.link(site.entry,SecurityRules.candidateEntry("SSRF_DESTINATION",loc,site.methodKey+":"+url.path+":"+site.callOrdinal,site.scope));}
        if(body!=null&&!body.localObject()&&DataOrigin.scalarType(body.type)){if(site.reachable&&body.personalPlaintext())site.entry.put("EXT_CLEAR","Y");site.record(body,"HTTP 본문 인자 후보",depth);site.entry.add("EXT_OUT",body.path+" / "+body.protection()+" → "+destination+" / HTTP 본문 인자 후보 / 실제 송신 미확인 / "+loc+site.conditionSuffix());if(site.reachable&&body.personal&&body.retainsClassification())site.entry.put("EXT_PRIV","Y");if(body.personal&&body.exposed()&&settings.enabled("PRIVACY_TRANSFER"))SecurityRules.link(site.entry,SecurityRules.candidateEntry("PRIVACY_TRANSFER",loc,site.methodKey+":"+body.path+":"+site.callOrdinal,site.scope));}
        else if(request.hasBody)site.entry.add("DIAGNOSTICS","fluent HTTP 본문 원천 또는 객체 직렬화 미해결 / "+loc);
        if(!response.isEmpty())site.entry.add("EXT_IN",destination+" / 선언 BodyHandler "+response+" / 실제 수신 데이터 미확인 / "+loc);
    }
    private static String httpDestination(String client,String verb,String address){
        return client+" / "+(verb.isEmpty()?"HTTP Method 미확인":verb)+" / "+(address.isEmpty()?"주소 미확인":address);
    }
    private static void httpEvidence(Site site,String destination,String scheme,boolean response){
        site.entry.put("EXT_USED","Y");
        site.entry.add("EXTERNAL",destination+" / 요청 송신 후보"+(response?" · 응답 수신 후보":"")+" / 실제 연결·전송 미확인 / "+site.location+site.conditionSuffix());
        if(!scheme.isEmpty())site.entry.add("TRANSPORT",destination+" / "+scheme+" 전송 구간 선언 / TLS 적용·인증·데이터 암호화 미확인 / "+site.location);
    }
    static boolean direct(Settings settings,java.util.function.Supplier<Site> siteFactory,String ty,String name,List<DataOrigin> args,int depth,
            String verb,String scheme,String address){
            boolean log=Arrays.asList("org.slf4j.Logger","org.apache.logging.log4j.Logger","java.util.logging.Logger").contains(ty)&&Arrays.asList("trace","debug","info","warn","error","log","warning","fine","severe").contains(name);
            boolean http=HttpRequestSyntax.restOperations(ty)&&SinkCatalog.kind(ty,name)==SinkCatalog.Kind.HTTP&&!args.isEmpty();
            if(log||http){Site site=siteFactory.get();
                String destination=http?httpDestination(ty+"."+name,verb,address):ty+"."+name;
                if(http){
                    boolean response=!(name.equals("put")||name.equals("delete"));
                    httpEvidence(site,destination,scheme,response);
                    if(response)site.entry.add("EXT_IN",destination+" / 반환 응답 후보 / 실제 수신 필드·값 미확인 / "+site.location);
                }
                for(int i=0;i<args.size();i++){DataOrigin o=args.get(i);if(o==null)continue;if(o.localObject()){site.entry.add("DIAGNOSTICS","복합 객체 로그·HTTP 목적지 필드 미해결 / "+site.location);continue;}String loc=site.location;
                // HTTP URL/메타데이터를 본문 전송으로 오인하지 않는다. 실제 송신 및 로깅 활성 여부는 확인할 수 없다.
                boolean body=http&&i==1&&Arrays.asList("postForObject","postForEntity","put","patchForObject").contains(name)&&args.size()>=(name.equals("put")?2:3);
                if(body&&site.reachable&&o.personalPlaintext())site.entry.put("EXT_CLEAR","Y");
                String role=log?"로그 인자":body?"HTTP 본문 인자 후보":i==0?"HTTP 목적지 인자 후보":"HTTP 기타 인자 후보";
                site.record(o,role,depth);site.entry.add(log?"OTHER_SINKS":"EXT_OUT",o.path+" / "+o.protection()+" → "+destination+" / "+role+" #"+(i+1)+" / "+(log?"실제 로그 출력 미확인":"실제 송신 필드·보호 미확인")+" / "+loc+site.conditionSuffix());
                // 포함 여부 Y는 분류된 원천이 지원되는 목적지 인자에 도달한 정적 근거이다. 평문 여부는 별도 U이다.
                if(site.reachable&&o.personal&&o.retainsClassification()){
                    if(log)site.entry.put("LOG_PRIV","Y");else if(body)site.entry.put("EXT_PRIV","Y");
                }
                if(body&&o.personal&&o.exposed()&&settings.enabled("PRIVACY_TRANSFER")){
                    SemanticEntry issue=SecurityRules.candidateEntry("PRIVACY_TRANSFER",loc,site.methodKey+":"+o.path+":"+i+":"+site.callOrdinal,site.scope);issue.add("REASONS",issue.get("ENTRY_ID")+": "+o.path+" / "+o.protection()+" / HTTP 본문 인자 / "+loc+site.conditionSuffix());SecurityRules.link(site.entry,issue);
                }
                if(log&&o.personal&&settings.enabled("PRIVACY_LOG"))SecurityRules.link(site.entry,SecurityRules.candidateEntry("PRIVACY_LOG",loc,site.methodKey+":"+o.path+":"+site.callOrdinal,site.scope));
            }return true;}
        return false;
    }
}
