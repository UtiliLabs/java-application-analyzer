package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** 알려진 프레임워크/표준 타입과 실제 메서드 선언에 대응하는 목적지 목록이다. */
final class SinkCatalog {
    enum Kind { HTTP, FILE, MESSAGE, CACHE, MAIL, DB, COMMAND, LOG }
    enum DataRole {
        FILE_CONTENT("파일 내용 후보"), FILE_PATH("파일 경로 후보"), MESSAGE_BODY("메시지 본문 후보"), MESSAGE_TOPIC("메시지 토픽 후보"), MESSAGE_KEY("메시지 키 후보"), CACHE_VALUE("캐시 값 후보"), CACHE_KEY("캐시 키 후보"), UNKNOWN("인자 역할 미확인");
        final String label;DataRole(String label){this.label=label;}
    }
    private static final Map<String,Map<String,Kind>> TYPES=new HashMap<>();
    static {
        register("org.springframework.web.client.RestTemplate",Kind.HTTP,"getForObject","getForEntity","postForObject","postForEntity","put","delete","exchange","patchForObject","execute","headForHeaders","optionsForAllow");
        register("org.springframework.web.client.RestOperations",Kind.HTTP,"getForObject","getForEntity","postForObject","postForEntity","put","delete","exchange","patchForObject","execute","headForHeaders","optionsForAllow");
        register("java.net.http.HttpClient",Kind.HTTP,"send","sendAsync");
        register("org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec",Kind.HTTP,"uri");
        register("org.springframework.web.client.RestClient.RequestHeadersUriSpec",Kind.HTTP,"uri");
        register("java.nio.file.Files",Kind.FILE,"readAllBytes","readAllLines","readString","newInputStream","newOutputStream","newBufferedReader","newBufferedWriter","write","writeString","delete","deleteIfExists","copy","move","list","walk");
        register("java.io.FileInputStream",Kind.FILE,"<init>");register("java.io.FileOutputStream",Kind.FILE,"<init>");register("java.io.FileReader",Kind.FILE,"<init>");register("java.io.FileWriter",Kind.FILE,"<init>");
        register("org.springframework.kafka.core.KafkaTemplate",Kind.MESSAGE,"send","sendDefault");
        register("org.springframework.jms.core.JmsTemplate",Kind.MESSAGE,"send","convertAndSend","receive","receiveAndConvert");
        register("org.springframework.amqp.rabbit.core.RabbitTemplate",Kind.MESSAGE,"send","convertAndSend","receive","receiveAndConvert");
        register("org.springframework.mail.javamail.JavaMailSender",Kind.MAIL,"send");register("org.springframework.mail.MailSender",Kind.MAIL,"send");
        register("org.springframework.cache.Cache",Kind.CACHE,"put","putIfAbsent","get","evict","clear");
        register("org.springframework.data.redis.core.ValueOperations",Kind.CACHE,"set","setIfAbsent","get","getAndSet","multiSet","multiGet");
        register("org.springframework.jdbc.core.JdbcTemplate",Kind.DB,"query","queryForObject","queryForList","update","execute","batchUpdate");
        register("org.springframework.jdbc.core.JdbcOperations",Kind.DB,"query","queryForObject","queryForList","update","execute","batchUpdate");
        register("java.sql.Statement",Kind.DB,"execute","executeQuery","executeUpdate","executeLargeUpdate","addBatch");
        register("java.sql.Connection",Kind.DB,"prepareStatement","prepareCall");
        for(String owner:Arrays.asList(JdbcApi.PREPARED,JdbcApi.CALLABLE))
            register(owner,Kind.DB,"execute","executeQuery","executeUpdate","executeLargeUpdate","addBatch","executeBatch","executeLargeBatch");
        register("java.lang.Runtime",Kind.COMMAND,"exec");register("java.lang.ProcessBuilder",Kind.COMMAND,"<init>","command");
        for(String type:Arrays.asList("org.slf4j.Logger","org.apache.logging.log4j.Logger","java.util.logging.Logger"))register(type,Kind.LOG,"trace","debug","info","warn","error","log","warning","fine","severe");
    }
    private SinkCatalog() { }
    /** 동명 사용자 타입은 등록된 완전한 이름에 해당하지 않는다. */
    private static void register(String type,Kind kind,String...methods){Map<String,Kind> names=TYPES.computeIfAbsent(type,k->new HashMap<>());for(String method:methods)names.put(method,kind);}
    /** wildcard import에서만 사용하는 알려진 타입 목록이다. */
    static Set<String> types(){return Collections.unmodifiableSet(TYPES.keySet());}
    /** 실제 호출의 선언 타입 및 메서드가 알려진 경우만 목적지 후보를 반환한다. */
    static Kind kind(String type,String method){Map<String,Kind> names=TYPES.get(type);return names==null?null:names.get(method);}
    static boolean possibleHttpCall(String method){for(Map<String,Kind> methods:TYPES.values())if(methods.get(method)==Kind.HTTP)return true;return false;}
    /** Inventory of bounded request-origin rules. Selection is by declaration
     * signature, never by a finding or the evaluated argument values. */
    static Set<String> flowRules(String type,String method){
        Kind k=kind(type,method);Set<String> rules=new TreeSet<>();
        if(k==null)return rules;
        switch(k){
            case LOG:rules.add("PRIVACY_LOG");break;
            case DB:if(JdbcApi.sqlArgument(type,method))rules.add("SQL_INPUT");break;
            case COMMAND:rules.add("COMMAND_INPUT");break;
            case FILE:
                rules.add("PATH_INPUT");
                if(type.equals("java.nio.file.Files")&&Arrays.asList("write","writeString").contains(method))rules.add("PRIVACY_FILE");break;
            case MESSAGE:if(Arrays.asList("send","sendDefault","convertAndSend").contains(method))rules.add("PRIVACY_MESSAGE");break;
            case CACHE:if(Arrays.asList("put","putIfAbsent","set","setIfAbsent","getAndSet","multiSet").contains(method))rules.add("PRIVACY_CACHE");break;
            case HTTP:
                rules.add("SSRF_DESTINATION");
                if(type.equals("java.net.http.HttpClient")||Arrays.asList("postForObject","postForEntity","put","patchForObject","exchange","execute").contains(method))rules.add("PRIVACY_TRANSFER");break;
            default:break;
        }
        return rules;
    }
    private static final class FlowAuditNames {
        static final Map<String,Set<String>> METHODS=methods();
        static final Map<String,Set<String>> CONSTRUCTORS=constructors();
        private static Map<String,Set<String>> methods(){Map<String,Set<String>> names=new HashMap<>();for(Map.Entry<String,Map<String,Kind>> type:TYPES.entrySet())for(String name:type.getValue().keySet())if(!name.equals("<init>"))names.computeIfAbsent(name,k->new TreeSet<>()).addAll(flowRules(type.getKey(),name));names.computeIfAbsent("retrieve",k->new TreeSet<>()).addAll(Arrays.asList("SSRF_DESTINATION","PRIVACY_TRANSFER"));return freeze(names);}
        private static Map<String,Set<String>> constructors(){Map<String,Set<String>> names=new HashMap<>();for(String type:TYPES.keySet())names.computeIfAbsent(type.substring(type.lastIndexOf('.')+1),k->new TreeSet<>()).addAll(flowRules(type,"<init>"));return freeze(names);}
        private static Map<String,Set<String>> freeze(Map<String,Set<String>> names){names.replaceAll((name,rules)->Collections.unmodifiableSet(rules));return Collections.unmodifiableMap(names);}
    }
    static Set<String> possibleFlowRules(String method){return FlowAuditNames.METHODS.getOrDefault(method,Collections.emptySet());}
    static Set<String> possibleConstructorRules(String syntax){return FlowAuditNames.CONSTRUCTORS.getOrDefault(syntax.substring(syntax.lastIndexOf('.')+1),Collections.emptySet());}
    /** HTTP 목적지가 직접 문자열 인자인 API만 구분한다. HttpClient.send의 HttpRequest는 별도 모델이 필요하다. */
    static boolean urlArgument(String type,String method){return kind(type,method)==Kind.HTTP&&!type.equals("java.net.http.HttpClient");}
    /** 파일 경로 타입과 인자 위치를 함께 확인한다. copy의 스트림 오버로드는 경로로 오인하지 않는다. */
    static boolean pathArgument(Kind kind,String owner,String method,int index,String argumentType){
        if(kind!=Kind.FILE)return false;
        if(owner.equals("java.nio.file.Files"))return argumentType.equals("java.nio.file.Path")&&(index==0||index==1&&Arrays.asList("copy","move").contains(method));
        return index==0&&Arrays.asList("String","java.lang.String","java.io.File").contains(argumentType);
    }
    /** 명시 Files.write/writeString의 스칼라 본문 인자만 판단한다. 컬렉션·스트림의 내용은 미해결이다. */
    static boolean fileContentArgument(String owner,String method,int index,String argumentType){
        return owner.equals("java.nio.file.Files")&&index==1&&(method.equals("write")&&argumentType.equals("byte[]")||method.equals("writeString")&&Arrays.asList("String","java.lang.String").contains(argumentType));
    }
    /** 메시지·캐시의 알려진 스칼라 오버로드에서 내용과 메타데이터를 구분한다.
     *  복합 객체, 프로세서, 헤더, 컬렉션 및 해석하지 못한 오버로드는 확정하지 않는다.
     *  반환값은 실제 전달이 아닌 정적 호출 인자의 역할이다.
     */
    static DataRole dataRole(String owner,String method,int index,int arity,String argumentType){
        boolean scalar=argumentType.replace("java.lang.","").matches("String|boolean|Boolean|byte|Byte|short|Short|int|Integer|long|Long|float|Float|double|Double|char|Character|byte\\[\\]");
        if(!scalar)return DataRole.UNKNOWN;
        if(owner.equals("org.springframework.kafka.core.KafkaTemplate")){
            if(method.equals("send")&&arity>=2&&arity<=5){
                if(index==arity-1)return DataRole.MESSAGE_BODY;
                if(index==0)return DataRole.MESSAGE_TOPIC;
                if(index==arity-2&&arity>=3)return DataRole.MESSAGE_KEY;
            }
            if(method.equals("sendDefault")&&arity>=1&&arity<=4){
                if(index==arity-1)return DataRole.MESSAGE_BODY;
                if(index==arity-2)return DataRole.MESSAGE_KEY;
            }
        }
        // 마지막 스칼라 인자는 후처리기나 CorrelationData 타입일 수 없으므로 제한된 convertAndSend 형태만 지원한다.
        if(owner.equals("org.springframework.jms.core.JmsTemplate")&&method.equals("convertAndSend")&&arity>=1&&arity<=2&&index==arity-1)return DataRole.MESSAGE_BODY;
        if(owner.equals("org.springframework.amqp.rabbit.core.RabbitTemplate")&&method.equals("convertAndSend")&&arity>=1&&arity<=3&&index==arity-1)return DataRole.MESSAGE_BODY;
        if(owner.equals("org.springframework.cache.Cache")){
            if(arity==2&&Arrays.asList("put","putIfAbsent").contains(method))return index==1?DataRole.CACHE_VALUE:DataRole.CACHE_KEY;
            if(index==0&&(method.equals("get")&&(arity==1||arity==2)||method.equals("evict")&&arity==1))return DataRole.CACHE_KEY;
        }
        if(owner.equals("org.springframework.data.redis.core.ValueOperations")){
            if(method.equals("getAndSet")&&arity==2||arity>=2&&arity<=4&&Arrays.asList("set","setIfAbsent").contains(method)){
                if(index==1)return DataRole.CACHE_VALUE;
                if(index==0)return DataRole.CACHE_KEY;
            }
            if(method.equals("get")&&arity==1&&index==0)return DataRole.CACHE_KEY;
        }
        return DataRole.UNKNOWN;
    }
    /** SQL 문자열이 첫 인자인 명시적인 DB API를 구분한다. */
    static boolean sqlArgument(String owner,String method,int index){return index==0&&JdbcApi.sqlArgument(owner,method);}
}
